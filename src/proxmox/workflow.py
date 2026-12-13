"""What ``proxmox ct apply`` does after the plan, step by step.

Apply the plan (and once more if something is left), run the ``bootstrap`` block of a new CT,
boot the CT if that is wanted, then configure its inside with pyinfra. Nothing follows an apply
that did not succeed. The command line's choices come in as ``ApplyOptions``; messages go to
``reporter`` (standard error), results are exit statuses.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from proxmox.apply import ApplyResult, apply_plan
from proxmox.bootstrap import ConfirmOffline, ResumePoint, bootstrap_ct, find_resume_point, internet_check
from proxmox.config import ConfigError, Settings
from proxmox.configure import DEFAULT_WAIT_TIMEOUT, INTERNET_HOST, VIA_AUTO, NodeLogin, check_internet, configure
from proxmox.ct import config_digest
from proxmox.ct_state import Guest, GuestKind, GuestStatus, PveReader
from proxmox.guest_types import guest_type
from proxmox.plan import Confirm, plan_desired
from proxmox.plan_model import ACTION_CREATE, Plan
from proxmox.plan_render import bootstrap_lines, describe_change, render_plan
from proxmox.power import start_ct
from proxmox.pve import Api
from proxmox.report import Reporter
from proxmox.selection import Selection
from proxmox.snapshot import SnapshotOptions, Snapshots, guarded
from proxmox.ssh import Shell
from proxmox.tasks import ApplyError


@dataclass(frozen=True, slots=True)
class ApplyOptions:
    """What the command line asks of an apply (see ``proxmox ct --help``)."""

    replan: bool = False  # apply a diff file even if the node changed (plan again), and resume a failed bootstrap
    confirm_replan: Callable[[str], bool] | None = None  # asked before that; None: not at all (--force)
    choose_vmid: Callable[[str, int, int], int] | None = None  # (noun, taken ID, next free ID) -> ID; None: fail
    boot: bool = False  # boot the CT afterwards, whatever `boot` says
    bootstrap: bool = False  # run the bootstrap block for an existing CT too
    bootstrap_internet: bool | None = None  # overrides `bootstrap { internet { check } }`
    configure: Path | None = None  # the infra dir to configure the CT with afterwards
    ping: str | None = None  # the host to ping for internet access
    wait_timeout: float = DEFAULT_WAIT_TIMEOUT  # seconds for the configured CT to be online / answer SSH
    accept_new_host_key: bool = False  # --accept-new-host-key: a new SSH host key of the CT is accepted and saved
    confirm: Confirm = lambda guest: True  # is an existing CT with the same hostname meant?
    confirm_offline: ConfirmOffline | None = None  # run boot scripts without internet?
    # --snapshots off|atomic|nested
    snapshot: SnapshotOptions = field(default_factory=SnapshotOptions)
    select: Selection | None = None  # --hcl: apply only these parts of the diff file (an existing CT only)


@dataclass(frozen=True, slots=True)
class Connection:
    """The node: its API client, its SSH shell (None without an SSH login) and the settings."""

    settings: Settings
    client: Api
    shell: Shell | None


def apply_and_report(plan: Plan, node: Connection, options: ApplyOptions, reporter: Reporter) -> int:
    """Apply (and apply again if something is left), then bootstrap, boot and configure the CT.

    ``boot = true``, ``options.boot`` or ``options.configure`` (which needs a running CT) boot it,
    with the CT ID the apply returned (also known for a CT that was just created).
    """
    snapshots = Snapshots(node.client, options=options.snapshot, progress=reporter, kind=plan.kind)
    return snapshots.run(lambda: _apply_and_follow(plan, node, options, reporter, snapshots))


def _apply_and_follow(
    plan: Plan, node: Connection, options: ApplyOptions, reporter: Reporter, snapshots: Snapshots
) -> int:
    status, vmid = apply_rounds(plan, node, options, reporter, snapshots=snapshots)
    if status != 0 or vmid is None:
        return status
    snapshots.bind(plan.node, vmid)
    bootstrapped = run_bootstrap(plan, node, vmid, options, reporter, snapshots=snapshots)
    wants_running = plan.desired.get("boot") or options.boot or options.configure is not None
    if wants_running and not bootstrapped:
        _boot(node, plan.node, vmid, reporter, snapshots, plan.kind)
    if options.configure is None:
        return status
    reporter(f"\nConfiguring CT {vmid} with {options.configure} ...")
    return configure_ct(
        node,
        reporter,
        infra=options.configure,
        vmid=vmid,
        just_booted=True,
        ping=options.ping or INTERNET_HOST,
        wait_timeout=options.wait_timeout,
        snapshots=snapshots,
        accept_new_host_key=options.accept_new_host_key,
    )


def _boot(
    node: Connection, node_name: str | None, vmid: int, reporter: Reporter, snapshots: Snapshots, kind: str
) -> None:
    """Boot the guest; a snapshot only if that changes something (one that runs is left alone)."""
    guest = PveReader(node.client).find_guest(vmid)
    if guest is not None and guest.status == GuestStatus.RUNNING:
        start_ct(node.client, node_name, vmid, progress=reporter, kind=kind)  # says that it runs already
        return
    with snapshots.around(f"booting the {GuestKind(kind).noun}"):
        start_ct(node.client, node_name, vmid, progress=reporter, kind=kind)


def run_bootstrap(
    plan: Plan,
    node: Connection,
    vmid: int,
    options: ApplyOptions,
    reporter: Reporter,
    snapshots: Snapshots | None = None,
) -> bool:
    """Run the ``bootstrap`` block, if there is one, for a CT that this apply created.

    ``options.bootstrap`` runs it for an existing CT as well. The CT runs afterwards (that is the
    last step of the bootstrap). The scripts are listed again before they run. Returns True if the
    bootstrap ran.
    """
    block = plan.desired.get("bootstrap")
    if block is None:
        if options.bootstrap:
            reporter("--bootstrap: the configuration has no bootstrap block.")
        return False
    resuming = plan.action != ACTION_CREATE and not options.bootstrap and options.replan
    if plan.action != ACTION_CREATE and not options.bootstrap and not options.replan:
        reporter(
            "Not running the bootstrap block: the CT already existed "
            "(--bootstrap runs it anyway, --replan resumes one that failed)."
        )
        return False
    guest = PveReader(node.client).find_guest(vmid)
    if guest is None:
        raise ApplyError(f"cannot bootstrap CT {vmid}: it does not exist")
    earlier = snapshots or Snapshots(node.client, progress=reporter, kind=plan.kind)  # also looks at the old ones
    earlier.bind(guest.node, guest.vmid)
    resume = _resume_point(guest, options, reporter, earlier) if resuming else None
    if resuming and resume is None:
        return False
    internet = internet_check(block, check=options.bootstrap_internet, host=options.ping)
    reporter(f"\nBootstrapping {guest.label} with these scripts (as root on node {guest.node}):")
    reporter("\n".join(bootstrap_lines(block) or ["  (none)"]))
    bootstrap_ct(
        node.client,
        node.shell,
        guest,
        block,
        progress=reporter,
        output=reporter.output,
        internet=internet,
        confirm_offline=options.confirm_offline,
        snapshots=snapshots,
        resume=resume,
    )
    if resume is not None:  # the snapshots of the failed run did their job
        earlier.remove_earlier(resume.snapshots)
    return True


def _resume_point(guest: Guest, options: ApplyOptions, reporter: Reporter, snapshots: Snapshots) -> ResumePoint | None:
    """Where a failed bootstrap of the existing CT stopped (``--replan``), after the question; None if it did not."""
    point = find_resume_point(snapshots)
    if point is None:
        reporter(
            "--replan: no failed bootstrap to resume (it leaves a snapshot before each script, so a bootstrap that "
            "ran with --snapshots off cannot be resumed; --bootstrap runs all scripts again)."
        )
        return None
    reporter(f"The bootstrap of {guest.label} stopped at {point}: it is resumed with that script.")
    if options.confirm_replan is not None and not options.confirm_replan(f"Resume the bootstrap at {point}?"):
        raise ApplyError("not confirmed; the bootstrap was not resumed")
    return point


def apply_rounds(
    plan: Plan, node: Connection, options: ApplyOptions, reporter: Reporter, snapshots: Snapshots | None = None
) -> tuple[int, int | None]:
    """Apply the plan, then plan again and apply what is left; (exit status, CT ID)."""
    result = _apply(
        plan,
        node,
        options.replan,
        options.confirm,
        reporter,
        snapshots,
        options.select,
        options.confirm_replan,
        options.choose_vmid,
    )
    if options.select is not None:
        return _finish_selection(result, options.select, reporter), result.vmid
    if result.executed == 0:
        return 0, result.vmid
    if result.remaining:
        _report_remaining(result, reporter, "", _noun(plan))
        return apply_again(plan, result.vmid, node, options, reporter, snapshots), result.vmid
    reporter(f"\nApplied {result.executed} step(s). {_noun(plan)} {result.vmid} now matches the configuration.")
    return 0, result.vmid


def _noun(plan: Plan) -> str:
    """``CT`` or ``VM``: what the plan is about."""
    return GuestKind(plan.kind).noun


def _finish_selection(result: ApplyResult, select: Selection, reporter: Reporter) -> int:
    """The end of an apply of selected parts (``--hcl``): no second round, what was left out is listed.

    The parts that were selected have to match now; the rest of the diff file is deliberately not applied.
    """
    if result.remaining:
        _report_remaining(result, reporter, "", "CT")  # --hcl is for CTs
        return 1
    if result.executed:
        reporter(f"\nApplied {result.executed} step(s). The selected parts ({select}) of CT {result.vmid} now match.")
    if result.not_applied:
        reporter(f"\nNot applied (not selected by --hcl {select}), CT {result.vmid} still differs here:")
        reporter("\n".join(f"  {describe_change(change)}" for change in result.not_applied))
    return 0


def _apply(
    plan: Plan,
    node: Connection,
    force: bool,
    confirm: Confirm,
    reporter: Reporter,
    snapshots: Snapshots | None,
    select: Selection | None = None,
    confirm_replan: Callable[[str], bool] | None = None,
    choose_vmid: Callable[[str, int, int], int] | None = None,
) -> ApplyResult:
    return apply_plan(
        plan,
        node.client,
        shell=node.shell,
        force=force,
        confirm=confirm,
        progress=reporter,
        color=reporter.color,
        snapshots=snapshots,
        select=select,
        confirm_replan=confirm_replan,
        choose_vmid=choose_vmid,
    )


def _report_remaining(result: ApplyResult, reporter: Reporter, more: str, noun: str) -> None:
    reporter(f"\nApplied {result.executed}{more} step(s), but {noun} {result.vmid} still differs:")
    reporter("\n".join(f"  {describe_change(change)}" for change in result.remaining))


def _changed_since(path: Path, sha256: str) -> str | None:
    """Why the configuration file can no longer be planned again (None: it is as it was)."""
    if not path.is_file():
        return "it is gone"
    try:
        digest = config_digest(path)
    except (ConfigError, OSError) as exc:
        return f"it cannot be read: {exc}"
    return None if digest == sha256 else "it (or a file it includes) changed"


def apply_again(
    plan: Plan,
    vmid: int | None,
    node: Connection,
    options: ApplyOptions,
    reporter: Reporter,
    snapshots: Snapshots | None = None,
) -> int:
    """Plan the same configuration file again after an apply, and apply what is still left.

    Some things only settle once the first round is done (the order of firewall rules, for one),
    so the second plan is made against the node as it is now. This happens once.
    """
    path = Path(plan.config_file)
    if not path.is_file():
        reporter(
            f"\nNot planning again: the configuration file {plan.config_file} was not found "
            "(the first round was applied). Say where it is by applying it directly: "
            f"proxmox {GuestKind(plan.kind).command} apply <path to the configuration file> --plan"
        )
        return 1
    reason = _changed_since(path, plan.config_sha256)
    if reason is not None:
        reporter(f"\nNot planning again: {plan.config_file} changed since the plan was made: {reason}.")
        return 1

    reporter(f"\nPlanning {plan.config_file} again ...")
    kind = guest_type(plan.kind)
    desired = kind.canonicalize(kind.load(path)[0])
    desired["vmid"] = vmid
    second = plan_desired(
        desired,
        PveReader(node.client, node.shell),
        config_path=plan.config_file,
        config_sha256=plan.config_sha256,
        confirm=lambda guest: True,  # the guest was just applied to: the ID says which one it is
        guest_type=kind,
    )
    if not second.ok:
        reporter(render_plan(second, color=reporter.color))
        reporter("error: not applying a plan that cannot be applied")
        return 1
    result = _apply(second, node, False, options.confirm, reporter, snapshots)
    if result.remaining:
        _report_remaining(result, reporter, " more", _noun(plan))
        return 1
    reporter(f"\nApplied {result.executed} more step(s). {_noun(plan)} {result.vmid} now matches the configuration.")
    return 0


def configure_ct(
    node: Connection,
    reporter: Reporter,
    *,
    infra: Path,
    vmid: int | None = None,
    hostname: str | None = None,
    address: str | None = None,
    ssh_user: str = "root",
    ssh_port: int = 22,
    extra: Sequence[str] = (),
    wait_timeout: float = DEFAULT_WAIT_TIMEOUT,
    via: str = VIA_AUTO,
    start_stopped: Callable[[Guest], None] = lambda guest: None,
    just_booted: bool = False,
    ping: str = INTERNET_HOST,
    snapshots: Snapshots | None = None,
    accept_new_host_key: bool = False,
) -> int:
    """Run the configure routine (``proxmox ct configure``) with the given settings.

    A stopped CT is not waited for: ``start_stopped`` is asked whether it may be started (it
    raises if not; by default it may); then it is started. ``just_booted``: the CT was started a moment ago, so the
    cluster may still list it as stopped; it is not asked about and the wait finds out when it runs.
    """
    ssh = node.settings.ssh
    shell = node.shell
    if shell is None:
        reporter(
            "Not checking internet access from the CT: no SSH login to the node is configured (PROXMOX_SSH_PUBKEY)."
        )

    def start(guest: Guest) -> None:
        start_stopped(guest)
        if snapshots is not None:
            snapshots.bind(guest.node, guest.vmid)
        with guarded(snapshots, "booting the CT"):
            start_ct(node.client, guest.node, guest.vmid, progress=reporter)

    return configure(
        infra=infra,
        reader=PveReader(node.client),
        vmid=vmid,
        hostname=hostname,
        address=address,
        ssh_user=ssh_user,
        ssh_port=ssh_port,
        extra=extra,
        wait_timeout=wait_timeout,
        progress=reporter,  # flushed at once: before pyinfra's own output
        via=via,
        node_login=NodeLogin(ssh.host, ssh.user, ssh.port, ssh.public_key) if ssh else None,
        start=None if just_booted else start,
        internet=(lambda guest: check_internet(shell.run, guest, ping)) if shell else None,
        internet_host=ping,
        snapshots=snapshots,
        accept_new_host_key=accept_new_host_key,
        check_node=shell.ensure_node if shell is not None else None,
    )
