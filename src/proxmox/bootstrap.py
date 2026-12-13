"""The ``bootstrap`` block of a CT definition: shell scripts that run once, when a CT is created.

``chroot`` runs on the PVE host in the CT's root file system with ``systemd-nspawn`` while the
CT is stopped and NOT booted (the volumes are mounted with ``pct mount``). Then the CT is started
and ``boot`` runs inside it with ``pct exec``. Everything runs on the node over the SSH login
of ``NodeShell`` (root); the package ``systemd-container`` has to be installed there for
``chroot``. The CT is never checked for an address or for internet access: ``pct exec`` is
simply tried until it gets in, unless the ``internet`` block (or ``--bootstrap-internet``) asks
for a check: then the CT has to ping a host before ``boot`` runs, and if it cannot, the user is
asked whether to go on without internet access.

A script is sent on the standard input of ``sh -e`` (never as an argument, see ``proxmox.ssh``),
its output is shown line by line while it runs, and it may run for ``timeout`` seconds.
"""

import logging
import math
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

lazy import requests
lazy from proxmoxer import ResourceException

from proxmox.config import ConfigError
from proxmox.configure import INTERNET_HOST, WAIT_INTERVAL, check_internet
from proxmox.ct_raw import id_map
from proxmox.ct_state import Guest, GuestStatus, PveReader
from proxmox.ct_validation import MAX_SCRIPT_TIMEOUT, PING_HOST, check_variables, render_script
from proxmox.power import start_ct, stop_ct
from proxmox.pve import Api
from proxmox.report import Output, Progress, terminal_line
from proxmox.snapshot import Snapshots, guarded
from proxmox.ssh import STDIN_SCRIPT, Shell, ShellError
from proxmox.tasks import DEFAULT_TIMING, ApplyError, Timing

log = logging.getLogger(__name__)

ENTER_TIMEOUT = 120.0  # seconds that `pct exec` is retried before the CT counts as unreachable
ENTER_POLL_INTERVAL = 1.0  # seconds between two tries of `pct exec`
INTERNET_TIMEOUT = 300  # seconds the CT gets to reach the internet, unless `internet { timeout }` says otherwise
SCRIPT_TIMEOUT = 1800  # seconds a script may run, unless `bootstrap { timeout }` says otherwise
NODE_KILL_GRACE = 10  # seconds after the node's `timeout` has asked a script to stop, before it kills it
NODE_TIMEOUT_STATUS = 124  # the exit status of the node's `timeout` when it stopped the script
LOCAL_TIMEOUT_MARGIN = 30  # seconds the tool waits beyond the script's timeout: the node stops the script first
_MOUNT_PATH = re.compile(r"'([^']+)'")

# The description of the snapshot before a script (see ``bootstrap_ct``): the trace a failed bootstrap leaves.
_SCRIPT_SNAPSHOT = re.compile(
    r"proxmox-cli: before bootstrap (?P<phase>script|boot script) (?P<position>[0-9]+)/(?P<total>[0-9]+)"
)
CHROOT, BOOT = "chroot", "boot"

# Asked when the CT cannot reach the internet; the argument is the reason. True: run the scripts anyway.
ConfirmOffline = Callable[[str], bool]


@dataclass(frozen=True, slots=True)
class InternetCheck:
    """Whether the CT has to reach ``host`` before the ``boot`` scripts run, and for how long to try."""

    check: bool = False
    host: str = INTERNET_HOST
    timeout: float = INTERNET_TIMEOUT  # seconds; 0: look once


@dataclass(frozen=True, slots=True)
class ResumePoint:
    """Where a failed bootstrap stopped: the script that did not finish (1-based) of its phase, and the snapshots."""

    phase: str  # CHROOT or BOOT
    position: int
    total: int
    snapshots: tuple[str, ...]  # every snapshot of a bootstrap script that is still there: the resume removes them

    def __str__(self) -> str:
        """``chroot script 2/3`` / ``boot script 1/2``."""
        return f"{self.phase} script {self.position}/{self.total}"


def find_resume_point(snapshots: Snapshots) -> ResumePoint | None:
    """Where the last bootstrap of the guest failed, from the snapshots it kept; None if it left none.

    Every script is run after a snapshot (``bootstrap script N/M``, ``bootstrap boot script N/M``). One that
    worked has its snapshot removed (nested: all at the end), so what is left is where it stopped: the newest
    of them is the script that failed, and it is run again (with the work of the scripts before it kept).
    This only works for a bootstrap that was run with snapshots; without them nothing says where it stopped.
    """
    found = []
    for entry in snapshots.entries():
        match = _SCRIPT_SNAPSHOT.fullmatch(str(entry.get("description", "")).strip())
        if match:
            phase = CHROOT if match["phase"] == "script" else BOOT
            found.append((entry["name"], phase, int(match["position"]), int(match["total"])))
    if not found:
        return None
    _, phase, position, total = found[-1]  # ``entries`` is oldest first
    return ResumePoint(phase, position, total, tuple(name for name, *_ in found))


def internet_check(block: Mapping[str, Any], *, check: bool | None = None, host: str | None = None) -> InternetCheck:
    """The settings of the ``internet`` block; ``check`` and ``host`` (from the command line) win.

    A diff file is data that someone may have edited, so the values are checked again here:
    the host ends up as an argument of ``ping``.
    """
    body = block.get("internet") or {}
    wanted = body.get("check", False) if check is None else check
    chosen = host if host is not None else body.get("host", INTERNET_HOST)
    timeout = body.get("timeout", INTERNET_TIMEOUT)
    if not isinstance(wanted, bool):
        raise ConfigError(f"bootstrap.internet: check must be true or false, got {wanted!r}")
    if not isinstance(chosen, str) or not PING_HOST.fullmatch(chosen):
        raise ConfigError(f"bootstrap.internet: host must be a host name or address, got {chosen!r}")
    if not _is_number(timeout) or timeout < 0:
        raise ConfigError(f"bootstrap.internet: timeout must be a number of seconds, got {timeout!r}")
    return InternetCheck(wanted, chosen, timeout)


def script_timeout(block: Mapping[str, Any]) -> float:
    """How long each script may run (``bootstrap { timeout }``), checked again like ``internet_check``."""
    timeout = block.get("timeout", SCRIPT_TIMEOUT)
    if not _is_number(timeout) or not 0 < timeout <= MAX_SCRIPT_TIMEOUT:
        raise ConfigError(f"bootstrap: timeout must be 1 - {MAX_SCRIPT_TIMEOUT} seconds, got {timeout!r}")
    return timeout


def _is_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int | float)


def nspawn_command(root: str, *, private_users: tuple[int, int] | None) -> list[str]:
    """``systemd-nspawn`` in ``root``, not booted, without a console, running the script on stdin.

    An unprivileged CT's files belong to the user IDs of its range (``private_users``: first ID
    and count), so the user namespace is given the same range and nothing is changed in the file
    system (``--private-users-ownership=off``).
    """
    command = ["systemd-nspawn", "--quiet", "--register=no", "--pipe", "-D", root]
    if private_users is not None:
        base, count = private_users
        command += [f"--private-users={base}:{count}", "--private-users-ownership=off"]
    return [*command, "/bin/sh", "-e", "-c", STDIN_SCRIPT]


def pct_exec_command(vmid: int) -> list[str]:
    """``pct exec`` into the CT, running the script on stdin."""
    return ["pct", "exec", str(vmid), "--", "/bin/sh", "-e", "-c", STDIN_SCRIPT]


def mounted_root(output: str, vmid: int) -> str:
    """The directory ``pct mount`` printed (``mounted CT 100 in '/var/lib/lxc/100/rootfs'``)."""
    match = _MOUNT_PATH.search(output)
    if match:
        return match.group(1)
    fallback = f"/var/lib/lxc/{vmid}/rootfs"
    log.warning("pct mount %s did not say where it mounted the CT (%r); assuming %s", vmid, output.strip(), fallback)
    return fallback


def bootstrap_ct(
    api: Api,
    shell: Shell | None,
    guest: Guest,
    block: Mapping[str, Any],
    *,
    progress: Progress,
    output: Output | None = None,
    internet: InternetCheck | None = None,
    confirm_offline: ConfirmOffline | None = None,
    enter_timeout: float = ENTER_TIMEOUT,
    timing: Timing = DEFAULT_TIMING,
    snapshots: Snapshots | None = None,
    resume: ResumePoint | None = None,
) -> None:
    """Run the ``chroot`` then the ``boot`` scripts of ``block``; the CT runs afterwards.

    ``resume`` continues a failed bootstrap: it starts with that script (its number is the one of the whole
    block) and skips the ones before it; a ``boot`` point skips the ``chroot`` scripts altogether.

    ``output`` gets each line the scripts print, while they run (default: ``progress``).
    ``snapshots`` (if given) takes a snapshot before every script, see ``snapshot``.
    ``internet`` (default: no check) makes the CT ping a host before ``boot`` runs. If it
    cannot, ``confirm_offline`` is asked (with the reason) whether to run the scripts anyway;
    without it, or if it says no, the ``boot`` scripts do not run.

    Raises ApplyError if a script fails or runs too long (the CT is left as it is), ``pct exec``
    never gets in or the internet check fails and is not overruled, ConfigError if there is no SSH
    login to the node or a setting of the block is invalid.
    """
    if shell is None:
        raise ConfigError(
            "bootstrap runs commands on the PVE node: set PROXMOX_SSH_PUBKEY (the SSH login to the node, as root)"
        )
    shell.ensure_node(guest.node)  # before the CT is changed: the scripts run on the node this login reaches
    variables = check_variables(block.get("variables", {}))  # Python fills them in; the shell only sees the result
    chroot = [render_script(script, variables, f"chroot #{n}") for n, script in enumerate(block.get("chroot", []), 1)]
    boot = [render_script(script, variables, f"boot #{n}") for n, script in enumerate(block.get("boot", []), 1)]
    timeout = script_timeout(block)
    label = guest.label
    shown = output or progress

    def show(line: str) -> None:
        shown(f"  | {terminal_line(line)}")

    chroot_from = boot_from = 1
    if resume is not None:
        counts = {CHROOT: len(chroot), BOOT: len(boot)}
        if resume.total != counts[resume.phase] or resume.position > resume.total:
            raise ApplyError(
                f"cannot resume: the bootstrap stopped at {resume}, but the block has {counts[resume.phase]} "
                f"{resume.phase} script(s) now (--bootstrap runs all of them again)"
            )
        chroot_from, boot_from = (resume.position, 1) if resume.phase == CHROOT else (len(chroot) + 1, resume.position)
    if chroot and chroot_from <= len(chroot):
        current = _current(api, guest)
        if current.status == GuestStatus.RUNNING:
            progress(f"{label} is running; stopping it for the bootstrap (chroot) scripts.")
            stop_ct(api, current, force=False, progress=progress, timing=timing)
        _run_chroot(api, shell, guest, chroot, progress, show, timeout, snapshots, chroot_from)

    start_ct(api, guest.node, guest.vmid, progress=progress, timing=timing)

    if boot:
        _enter(shell, guest, enter_timeout, timing)
        if internet is not None and internet.check:
            _require_internet(shell, guest, internet, confirm_offline, progress, timing)
        progress(f"Bootstrapping {label} ...")
        for position, script in enumerate(boot, start=1):
            if position < boot_from:
                continue
            progress(f"Running boot script {position}/{len(boot)} ...")
            with guarded(snapshots, f"bootstrap boot script {position}/{len(boot)}"):
                _run(shell, pct_exec_command(guest.vmid), script, f"boot script {position}", timeout, show)


def _current(api: Api, guest: Guest) -> Guest:
    current = PveReader(api).find_guest(guest.vmid)
    if current is None:
        raise ApplyError(f"CT {guest.vmid} no longer exists")
    return current


def _private_users(api: Api, shell: Shell, guest: Guest) -> tuple[int, int] | None:
    """The ID range of an unprivileged CT (None: privileged, no user namespace)."""
    try:
        config = api(guest.path("config")).get() or {}
        unprivileged = bool(int(config.get("unprivileged", 0)))
    except (ResourceException, requests.RequestException, ValueError) as exc:
        raise ApplyError(f"cannot read the config of CT {guest.vmid}: {exc}") from exc
    if not unprivileged:
        return None
    try:
        return id_map(shell.read_ct_config(guest.node, guest.vmid), guest.vmid)
    except (ShellError, ValueError) as exc:
        raise ApplyError(str(exc)) from exc


def _run_chroot(
    api: Api,
    shell: Shell,
    guest: Guest,
    scripts: list[str],
    progress: Progress,
    show: Output,
    timeout: float,
    snapshots: Snapshots | None,
    first: int = 1,
) -> None:
    private_users = _private_users(api, shell, guest)
    total = len(scripts)
    if snapshots is None or not snapshots.active():
        root = _mount(shell, guest.vmid)
        failing = True
        try:
            for position, script in enumerate(scripts, start=1):
                if position < first:
                    continue
                progress(f"Running chroot script {position}/{total} in {root} (systemd-nspawn, not booted) ...")
                command = nspawn_command(root, private_users=private_users)
                _run(shell, command, script, f"chroot script {position}", timeout, show)
            failing = False
        finally:
            _release(shell, guest.vmid, failing=failing)  # also after a failed script: a mounted CT cannot be started
        return

    # A mounted CT is locked: a snapshot can be neither taken nor removed while it is mounted. So each script
    # gets its own mount, inside its snapshot. A first mount tells where the CT is mounted.
    root = _mount(shell, guest.vmid)
    _release(shell, guest.vmid, failing=False)
    for position, script in enumerate(scripts, start=1):
        if position < first:
            continue
        progress(f"Running chroot script {position}/{total} in {root} (systemd-nspawn, not booted) ...")
        with guarded(snapshots, f"bootstrap script {position}/{total}"):
            mounted = _mount(shell, guest.vmid)
            failing = True
            try:
                command = nspawn_command(mounted, private_users=private_users)
                _run(shell, command, script, f"chroot script {position}", timeout, show)
                failing = False
            finally:
                _release(shell, guest.vmid, failing=failing)


def _mount(shell: Shell, vmid: int) -> str:
    """``pct mount``: where the CT's file system is now."""
    stdout, stderr, status = shell.run(["pct", "mount", str(vmid)])
    if status != 0:
        raise ApplyError(f"pct mount {vmid} failed: {_last_line(stderr or stdout, status)}")
    return mounted_root(stdout + stderr, vmid)


def _release(shell: Shell, vmid: int, *, failing: bool) -> None:
    """Unmount the CT's volumes after its scripts.

    A failed unmount leaves the CT mounted and therefore locked, so it is an error, unless a script already failed:
    that error is the one raised, and the unmount failure is logged as well (raising here would replace it).
    """
    try:
        _, unmount_error, unmount_status = shell.run(["pct", "unmount", str(vmid)])
        if unmount_status == 0:
            return
        problem = _last_line(unmount_error, unmount_status)
    except ShellError as exc:
        problem = str(exc)
    message = (
        f"pct unmount {vmid} failed: {problem}; the CT stays mounted and locked: run `pct unmount {vmid}` on the node"
    )
    if failing:
        log.error(message)
        return
    raise ApplyError(message)


def _enter(shell: Shell, guest: Guest, timeout: float, timing: Timing) -> None:
    """Try ``pct exec`` until it gets in: no check of the CT's state, address or internet."""
    deadline = timing.monotonic() + timeout
    while True:
        _, stderr, status = shell.run(["pct", "exec", str(guest.vmid), "--", "true"])
        if status == 0:
            return
        if timing.monotonic() >= deadline:
            raise ApplyError(
                f"pct exec cannot get into CT {guest.vmid} after {timeout:g} seconds: {_last_line(stderr, status)}"
            )
        timing.sleep(ENTER_POLL_INTERVAL)


def _require_internet(
    shell: Shell,
    guest: Guest,
    internet: InternetCheck,
    confirm_offline: ConfirmOffline | None,
    progress: Progress,
    timing: Timing,
) -> None:
    """Wait until the CT can ping ``internet.host``; if it cannot, ask whether to go on without."""
    label = guest.label
    deadline = timing.monotonic() + internet.timeout
    last: str | None = None
    while True:
        problem = check_internet(shell.run, guest, internet.host)
        if problem is None:
            progress(f"{label} can reach {internet.host}")
            return
        if problem != last:
            progress(f"Waiting for internet access of {label}: {problem}")
            last = problem
        remaining = deadline - timing.monotonic()
        if remaining <= 0:
            break
        timing.sleep(min(WAIT_INTERVAL, remaining))

    if confirm_offline is not None and confirm_offline(problem):
        log.warning("running the boot scripts without internet access")
        return
    raise ApplyError(
        f"{label} has no internet access after {internet.timeout:g} seconds: {problem}; the boot "
        f"scripts did not run (`proxmox ct apply --bootstrap` runs them again)"
    )


def _run(shell: Shell, command: list[str], script: str, what: str, timeout: float, show: Output) -> None:
    """Run ``script`` with ``command`` (which reads it from stdin), showing its output as it comes.

    The node's ``timeout`` stops the script after ``timeout`` seconds, so nothing keeps running on the node once the
    tool has given up. The tool itself waits a little longer, so a stop by the node is what gets reported. (The
    node's own status 124 is taken for that stop; a script that exits 124 itself is reported the same way.)
    """
    limited = ["timeout", "-k", str(NODE_KILL_GRACE), str(math.ceil(timeout)), *command]
    try:
        _, _, status = shell.run(
            limited, stdin=script.encode("utf-8"), timeout=timeout + LOCAL_TIMEOUT_MARGIN, on_output=show
        )
    except ShellError as exc:
        raise ApplyError(f"bootstrap {what}: {exc}") from exc
    if status == NODE_TIMEOUT_STATUS:
        raise ApplyError(f"bootstrap {what} ran longer than {timeout:g} seconds and was stopped on the node")
    if status != 0:
        raise ApplyError(f"bootstrap {what} failed with exit status {status}")


def _last_line(text: str, status: int) -> str:
    lines = text.strip().splitlines()
    return lines[-1] if lines else f"exit status {status}"
