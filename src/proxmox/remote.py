"""``proxmox ct exec`` / ``ct console``: run a command (or a shell) in a CT.

The command runs through the system's ``ssh`` with the terminal handed over to it, so a shell, ``top``
or an editor work as they do in any SSH session, and the exit status is the command's. Like
``ct configure`` it reaches the CT in one of two ways (``--via``): SSH to an address of the CT
(``ssh``), or ``pct exec`` / ``pct enter`` on the PVE node through SSH to the node (``pct``); ``auto``
takes the first when an SSH server answers in the CT (internal addresses first, see
``configure.find_ssh_address``) and falls back to the second.

The node's login is strict: the agent key that belongs to ``PROXMOX_SSH_PUBKEY`` only (``-i`` with the
public key file and ``IdentitiesOnly``) and a host key that is in ``known_hosts`` already.
"""

import shlex
import subprocess
from collections.abc import Callable, Sequence

from proxmox.config import ConfigError
from proxmox.configure import (
    VIA_PCT,
    NodeLogin,
    Online,
    Target,
    choose_target,
    wait_until_online,
)
from proxmox.ct_state import Guest, GuestStatus, PveReader
from proxmox.plan import PlanError
from proxmox.report import Progress
from proxmox.tasks import DEFAULT_TIMING, Timing

Runner = Callable[[list[str]], int]


def run_local(argv: list[str]) -> int:
    """Run ``argv`` with this process's terminal; its exit status."""
    try:
        return subprocess.run(argv, check=False).returncode
    except OSError as exc:
        raise ConfigError(f"cannot run {argv[0]}: {exc.strerror or exc}") from exc


def build_ssh_argv(target: Target, command: Sequence[str], *, ssh_user: str, ssh_port: int, tty: bool) -> list[str]:
    """The local ``ssh`` command line that runs ``command`` in the CT of ``target`` (empty: a shell)."""
    argv = ["ssh", *(["-t"] if tty else [])]
    if target.via == VIA_PCT:
        login = target.node_login
        if login is None:
            raise ValueError("pct exec needs a login to the node")
        if login.public_key is not None:
            argv += ["-o", "IdentitiesOnly=yes", "-i", str(login.public_key)]
        argv += ["-o", "StrictHostKeyChecking=yes", "-p", str(login.port), "-l", login.user, "--", login.host]
        remote = (
            ["pct", "exec", str(target.guest.vmid), "--", *command]
            if command
            else ["pct", "enter", str(target.guest.vmid)]
        )
        return [*argv, shlex.join(remote)]
    if target.address is None:
        raise ValueError("ssh needs an address")
    argv += ["-p", str(ssh_port), "-l", ssh_user, "--", target.address]
    return [*argv, shlex.join(command)] if command else argv


def run_in_ct(
    reader: PveReader,
    guest: Guest,
    command: Sequence[str],
    *,
    via: str,
    address: str | None,
    ssh_user: str,
    ssh_port: int,
    wait_timeout: float,
    node_login: NodeLogin | None,
    progress: Progress,
    tty: bool,
    runner: Runner = run_local,
    timing: Timing = DEFAULT_TIMING,
    ssh_probe: Callable[[str, int], bool] | None = None,
    check_node: Callable[[str], None] | None = None,
) -> int:
    """Run ``command`` (no command: a shell) in the running CT; the command's exit status.

    Never starts the CT. Raises PlanError if it is not running (or, unless ``via`` is ``pct``, not online
    within ``wait_timeout``) or if ``via`` is ``ssh`` and no SSH server answers; ConfigError for a missing
    login to the node.
    """
    if via == VIA_PCT:
        status = reader.status(guest)
        if status != GuestStatus.RUNNING:
            raise PlanError(
                f"{guest.label} is {status or 'not running'}; start it with `proxmox ct start {guest.vmid}`"
            )
        online = Online(guest, [], [])
    else:
        online = wait_until_online(reader, guest, timeout=wait_timeout, progress=progress, timing=timing)
    target = choose_target(
        reader,
        online,
        address=address,
        via=via,
        ssh_port=ssh_port,
        wait_timeout=wait_timeout,
        node_login=node_login,
        progress=progress,
        timing=timing,
        ssh_probe=ssh_probe,
        check_node=check_node,
    )
    method = f"SSH on {target.address}" if target.via != VIA_PCT else "PCT"
    progress(f"CT {guest.vmid} - {guest.name}: using method {method}")
    return runner(build_ssh_argv(target, command, ssh_user=ssh_user, ssh_port=ssh_port, tty=tty))
