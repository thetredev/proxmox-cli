"""Applying a diff file, with the safety of a version control push.

A plan is only applied if the node still looks like it did when the plan was made. If it does
not, nothing happens (like ``git push`` to a remote that moved on) unless ``force`` is given;
then the stored configuration is planned again against the node as it is now and that plan is
applied (like ``git push --force``: the configuration wins). Replaying the stored steps against
a different state could delete or overwrite the wrong things, so they are never replayed then.

The steps are Proxmox API calls, plus raw config lines over SSH and the disk removal of a destroy
step. Calls that start a Proxmox task (creating a CT, resizing a
disk) are waited for; the first failing step stops everything, and nothing is rolled back. An
interrupt (Ctrl-C) stops it as well, and says how far it got.
"""

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from proxmox.config import DEFAULT_ENV_FILE, is_api_token_variable, load_environment
from proxmox.ct_raw import (
    DEVICES_KEY,
    DISK_KEY,
    RAW_KEYS,
    is_device_entry,
    is_own_volume,
    replace_devices,
    replace_raw_options,
)
from proxmox.ct_state import KIND_CT, Guest, GuestKind, PveReader, guest_path
from proxmox.ct_validation import is_cgroup_device_rule
from proxmox.guest_types import GuestType, UnmanagedKindError, guest_type
from proxmox.interrupts import EXIT_INTERRUPTED, exit_status
from proxmox.plan import Confirm, plan_desired
from proxmox.plan_model import (
    ACTION_CREATE,
    METHOD_DESTROY,
    METHOD_SSH,
    OP_ADD,
    OP_REMOVE,
    SECRET_FROM_ENV,
    VMID_PLACEHOLDER,
    Change,
    Plan,
    Step,
    state_digest,
)
from proxmox.plan_render import render_plan, shown
from proxmox.planfile import plan_key_path
from proxmox.pve import Api
from proxmox.report import Progress, redact
from proxmox.selection import Selection
from proxmox.snapshot import Snapshots
from proxmox.ssh import Shell, ShellError
from proxmox.tasks import DEFAULT_TIMING, ApplyError, Timing, api_errors, is_upid, run_task, wait_for_task

__all__ = ["ApplyError", "ApplyInterrupted", "ApplyResult", "StateChangedError", "apply_plan"]

log = logging.getLogger(__name__)

_METHODS = ("POST", "PUT", "DELETE", METHOD_SSH, METHOD_DESTROY)


class ApplyInterrupted(ApplyError):
    """The user interrupted the apply (Ctrl-C) or a termination signal did; the message says which steps ran.

    ``status`` is the exit status the command ends with (130 for Ctrl-C, 128 + the signal number otherwise).
    """

    def __init__(self, message: str, status: int = EXIT_INTERRUPTED) -> None:
        """Keep the exit status with the message."""
        super().__init__(message)
        self.status = status


class StateChangedError(ApplyError):
    """The node changed since the plan was made, so nothing was applied."""

    def __init__(self, lines: list[str]) -> None:
        """Keep the lines that describe what changed on the node, for the message."""
        self.lines = lines
        details = "\n".join(f"  {line}" for line in lines)
        super().__init__(
            "the node changed since the plan was made; nothing was applied "
            f"(--replan plans the configuration again and applies that):\n{details}"
        )


@dataclass(slots=True)
class ApplyResult:
    """What an applied plan did: the guest's ID, how many steps ran and what still differs."""

    vmid: int | None
    executed: int  # how many steps ran
    remaining: list[Change]  # what still differs afterwards (empty: the CT matches the config)
    replanned: bool  # True if --replan planned the configuration again
    not_applied: list[Change] = field(default_factory=list)  # what --hcl left out (changes still to make)


@dataclass(slots=True)
class Drift:
    """How the node differs from the state the plan was made from."""

    lines: list[str]  # what changed (empty: nothing)
    blocked: str | None  # a reason that --replan cannot override
    api_digest: str | None  # Proxmox's current digest of the CT config


def apply_plan(
    plan: Plan,
    api: Api,
    *,
    force: bool,
    confirm: Confirm,
    progress: Progress,
    color: bool = False,
    shell: Shell | None = None,
    timing: Timing = DEFAULT_TIMING,
    snapshots: Snapshots | None = None,
    select: Selection | None = None,
    confirm_replan: Callable[[str], bool] | None = None,
    choose_vmid: Callable[[str, int, int], int] | None = None,
) -> ApplyResult:
    """Apply ``plan`` through ``api`` (a proxmoxer API), reporting what happens to ``progress``.

    ``select`` (``--hcl``): apply only the selected parts of the plan. The plan is planned again against the
    node (which still has to be as it was planned: the drift check is the same) with only those changes, and
    that plan is applied; what was left out is in ``ApplyResult.not_applied``. A plan that creates a CT cannot
    be applied in parts.

    ``confirm_replan`` (if given) is asked before a plan that was made again (``force``, after the node changed) is
    applied, once that plan is shown; without it nothing is asked (``--force``).

    ``choose_vmid`` (if given) is asked for another ID, with ``cluster/nextid``'s answer as the default, when the ID
    of a guest to create is taken (a plan with a fixed ID: before anything is done; one without: when the create
    step finds the ID it was given used meanwhile); without it that is an error.

    ``shell`` is the SSH login to the node, which the raw LXC options need. ``snapshots`` guards every step
    except the creation of the CT (and the destruction of a disk, which a snapshot would keep alive): a
    snapshot is taken first, see ``snapshot``. Raises ApplyError
    (ApplyInterrupted after Ctrl-C) when a step fails or is interrupted.
    """
    if select is not None:
        _check_selection(plan, select)
    elif not plan.ok:
        raise ApplyError("the plan has failed checks and cannot be applied")
    if not plan.steps:
        progress("Nothing to apply: the plan has no steps.")
        return ApplyResult(plan.vmid, 0, [], False)
    try:
        kind = guest_type(plan.kind)
    except UnmanagedKindError as exc:
        raise ApplyError(f"the plan cannot be applied: {exc}") from exc

    reader = PveReader(api, shell)
    if choose_vmid is not None:
        plan = _with_free_vmid(plan, reader, api, kind, choose_vmid, confirm, progress)
    final, replanned = _verified_plan(
        plan, reader, kind, force=force, confirm=confirm, progress=progress, select=select
    )
    if not final.steps:
        progress(
            "Nothing to apply: the node already matches the configuration" + (" (selected parts)." if select else ".")
        )
        return ApplyResult(final.vmid, 0, [], replanned, final.deselected)

    progress(render_plan(final, color=color))
    if (
        replanned
        and confirm_replan is not None
        and not confirm_replan("Apply this plan, made again against the node as it is now?")
    ):
        raise ApplyError("not confirmed; nothing was applied")
    nodes = reader.nodes()
    if final.node not in nodes:
        raise ApplyError(
            f"the plan is for node {final.node!r}, which is not a node of this cluster ({', '.join(nodes)})"
        )
    if shell is not None and _needs_the_guests_node(final):
        shell.ensure_node(final.node)  # before anything changes: the SSH login must reach the guest's node
    vmid = final.vmid if final.vmid is not None else _next_vmid(api, kind.noun)
    while True:
        try:
            steps = _run_steps(
                final, vmid, api, reader, kind, shell, timing, snapshots, select, replanned, confirm, progress
            )
            break
        except _IdTaken as taken:
            if choose_vmid is None:
                raise taken.error from None
            vmid = choose_vmid(kind.noun, vmid, _next_vmid(api, kind.noun))
            progress(f"Creating the {kind.noun} with ID {vmid} instead.")

    remaining, not_applied = _remaining_changes(final, vmid, reader, kind, select)
    return ApplyResult(vmid, steps, remaining, replanned, not_applied)


def _needs_the_guests_node(plan: Plan) -> bool:
    """Whether the plan needs SSH to the guest's node: raw options, or bootstrap of a CT it creates."""
    creates = plan.node is not None and any(
        step.method == "POST" and step.path == guest_path(plan.node, plan.kind) for step in plan.steps
    )
    return any(step.method == METHOD_SSH for step in plan.steps) or (creates and "bootstrap" in plan.config)


class _IdTaken(Exception):
    """The create step failed because the ID it was given is used now (``error`` is what to say otherwise)."""

    def __init__(self, error: ApplyError) -> None:
        super().__init__(str(error))
        self.error = error


def _run_steps(
    final: Plan,
    vmid: int,
    api: Api,
    reader: PveReader,
    kind: GuestType,
    shell: Shell | None,
    timing: Timing,
    snapshots: Snapshots | None,
    select: Selection | None,
    replanned: bool,
    confirm: Confirm,
    progress: Progress,
) -> int:
    """Check and run the steps of ``final`` for the guest ``vmid``; how many were run."""
    steps = [_substitute(step, vmid) for step in final.steps]
    _validate_steps(steps, final.node, vmid, kind)
    if select is None and not replanned:  # the steps are the stored ones: they must be what ``desired`` gives
        _require_steps_of_desired(final, reader, confirm)
    steps = _resolve_secrets(steps)

    if snapshots is not None:
        snapshots.bind(final.node, vmid)
    lock = _ConfigLock.for_steps(api, steps, final.node, vmid, final.kind) if snapshots is not None else None
    progress(f"\nApplying {len(steps)} step(s) to {kind.noun} {vmid} on node {final.node}:")
    for index, step in enumerate(steps, start=1):
        progress(f"[{index}/{len(steps)}] {step.description}")
        where = f"step {index}/{len(steps)} ({step.description})"
        applied = f"{index - 1} earlier step(s) were applied and are not rolled back"
        started = time.monotonic()
        try:
            what = f"step {index}: {step.description}"
            if lock is not None:
                lock.check(step)
            _run_guarded(api, step, shell, final.node, vmid, timing, snapshots, what, kind=final.kind)
            if lock is not None:
                lock.refresh()
        except ApplyError as exc:
            error = ApplyError(f"{where} failed: {exc}; {applied}")
            if index == 1 and _id_was_taken(final, vmid, reader):
                raise _IdTaken(error) from exc
            raise error from exc
        except KeyboardInterrupt as exc:
            raise ApplyInterrupted(
                f"interrupted during {where}, which may or may not have taken effect; {applied}",
                status=exit_status(exc),
            ) from exc
        log.debug("%s %s %s (%.2f s)", step.method, step.path, redact(step.params), time.monotonic() - started)
    return len(steps)


# --- is the node still as planned? -----------------------------------------------------


def _check_selection(plan: Plan, select: Selection) -> None:
    """``--hcl`` needs a CT that exists, and every selector has to pick a change of the plan."""
    if plan.action == ACTION_CREATE:
        noun = GuestKind(plan.kind).noun
        raise ApplyError(
            f"{noun} {plan.hostname} does not exist yet: a new {noun} can only be created fully (no --hcl)"
        )
    if not select.assignments:  # an assignment changes the plan: it is checked once that plan is made
        _check_picked(plan, select)


def _check_picked(plan: Plan, select: Selection) -> None:
    """Every selector of ``--hcl`` has to pick a change of ``plan`` (selected or not)."""
    changes = [*plan.changes, *plan.deselected]
    unmatched = select.unmatched(changes, plan.desired, plan.prior or {})
    if unmatched:
        have = ", ".join(change.path for change in changes) or "none"
        raise ApplyError(f"--hcl {', '.join(unmatched)} picks no change of the diff file (changes: {have})")


def _verified_plan(
    plan: Plan,
    reader: PveReader,
    kind: GuestType,
    *,
    force: bool,
    confirm: Confirm,
    progress: Progress,
    select: Selection | None = None,
) -> tuple[Plan, bool]:
    """The plan to apply: the stored one if the node is unchanged, else (with force) a new one.

    With ``select`` it is always a new plan, of the selected parts: made from the stored desired state against
    the node, which is the stored plan itself as long as the node is unchanged.
    """
    drift = _find_drift(plan, reader, kind)
    if drift.blocked:
        raise ApplyError(drift.blocked)
    if not drift.lines:
        if select is None:
            return _with_current_digest(plan, drift.api_digest), False
        return _selected_plan(plan, reader, confirm, select), False
    if not force:
        raise StateChangedError(drift.lines)

    progress("The node changed since the plan was made (--replan):")
    progress("\n".join(f"  {line}" for line in drift.lines))
    progress("Planning the stored configuration again against the node as it is now.\n")
    fresh = replan(plan, reader, confirm=confirm, select=select)
    if select is not None and select.assignments:
        _check_picked(fresh, select)
    if not fresh.ok:
        failed = "; ".join(check.detail for check in fresh.failed_checks)
        raise ApplyError(f"the configuration cannot be applied to the node as it is now: {failed}")
    return fresh, True


def _comparable(steps: list[Step]) -> list[tuple[str, str, dict[str, Any], str]]:
    """The steps without Proxmox's digest (it is refreshed when the plan is applied)."""
    return [
        (
            step.method,
            step.path,
            {key: value for key, value in step.params.items() if key != "digest"},
            step.description,
        )
        for step in steps
    ]


def _require_steps_of_desired(plan: Plan, reader: PveReader, confirm: Confirm) -> None:
    """The stored steps must be the ones the stored configuration gives against the node as it is now.

    ``planfile.check_plan`` ties ``desired`` to the configuration, but nothing ties the steps (the calls that are
    made) to ``desired``, and ``_validate_steps`` only checks what a step may look like, not what it is set to. So a
    forged diff file (``--trust-plan``) could show one thing and apply another. The node is unchanged here (the
    drift check passed), so planning ``desired`` again gives exactly the steps that are allowed.
    """
    fresh = replan(plan, reader, confirm=confirm)
    if _comparable(fresh.steps) != _comparable(plan.steps):
        raise ApplyError(
            "the steps of the diff file are not what its configuration gives; nothing was applied "
            "(was the diff file changed? make the plan again)"
        )


def _selected_plan(plan: Plan, reader: PveReader, confirm: Confirm, select: Selection) -> Plan:
    selected = replan(plan, reader, confirm=confirm, select=select)
    if select.assignments:  # without assignments the selectors were checked against the stored plan
        _check_picked(selected, select)
    if not selected.ok:
        failed = "; ".join(check.detail for check in selected.failed_checks)
        raise ApplyError(f"the selected parts cannot be applied: {failed}")
    return selected


def replan(plan: Plan, reader: PveReader, *, confirm: Confirm, select: Selection | None = None) -> Plan:
    """The configuration a plan was made from, planned again against the node as it is now.

    With assignments of ``select`` (``--hcl path=value``) the configuration is the stored one with those values set
    (the stored plan is not changed). The plan's kind of guest must be one this tool manages (a loaded plan's is,
    see ``planfile.check_plan``).
    """
    kind = guest_type(plan.kind)
    config, desired = plan.config, dict(plan.desired)
    if select is not None and select.assignments:
        config = select.apply_assignments(plan.config, vmid=plan.vmid)
        desired = kind.canonicalize(config)
    if plan.vmid is not None:
        desired["vmid"] = plan.vmid
    return plan_desired(
        desired,
        reader,
        config_path=plan.config_file,
        config_sha256=plan.config_sha256,
        confirm=confirm,
        destroy_volumes=any(step.method == METHOD_DESTROY for step in plan.steps),
        config=config,
        guest_type=kind,
        select=select,
    )


def _find_drift(plan: Plan, reader: PveReader, kind: GuestType) -> Drift:
    if plan.action == ACTION_CREATE:
        return _creation_drift(plan, reader.guests(), kind)

    noun = kind.noun
    guest = reader.find_guest(plan.vmid) if plan.vmid is not None else None
    if guest is None:
        return Drift([f"{noun} {plan.vmid} no longer exists"], None, None)
    if guest.kind != plan.kind:
        what = GuestKind(guest.kind).description
        return Drift([], f"ID {plan.vmid} now belongs to {what} ({guest.name})", None)
    if guest.node != plan.node:
        return Drift([f"{noun} {plan.vmid} moved from node {plan.node} to {guest.node}"], None, None)

    prior = plan.prior or {}  # what the plan compared is what is read again
    current = kind.read_current(reader, guest, with_firewall="firewall" in prior, with_lxc="lxc" in prior)
    if state_digest(current.canonical) == plan.prior_digest:
        return Drift([], None, current.api_digest)
    lines = _drift_lines(plan.prior or {}, current.canonical, kind)
    return Drift(lines or [f"the state of the {noun} changed"], None, current.api_digest)


def _creation_drift(plan: Plan, guests: list[Guest], kind: GuestType) -> Drift:
    """A guest to create: its ID must still be free (or, without one, its hostname unused)."""
    noun = kind.noun
    if plan.vmid is not None:
        used = next((g for g in guests if g.vmid == plan.vmid), None)
        if used is not None:
            reason = f"ID {plan.vmid} is now used by {used.kind} {used.name!r}; cannot create a {noun} over it"
            return Drift([], reason, None)
        return Drift([], None, None)
    lines = [
        f"{g.label} now exists (the plan assumed no {noun} is named {plan.hostname!r})"
        for g in guests
        if g.kind == plan.kind and g.name == plan.hostname
    ]
    return Drift(lines, None, None)


def _drift_lines(prior: dict[str, Any], current: dict[str, Any], kind: GuestType) -> list[str]:
    lines = []
    for change in kind.diff_config(prior, current, existing=True):
        was = "(unset)" if change.op == OP_REMOVE else shown(change.path, change.after)
        now = "(unset)" if change.op == OP_ADD else shown(change.path, change.before)
        lines.append(f"{change.path}: was {was} when planned, now {now}")
    return lines


def _with_current_digest(plan: Plan, api_digest: str | None) -> Plan:
    """Use Proxmox's current config digest for the optimistic lock in the config update."""
    if api_digest is None:
        return plan
    steps = [
        Step(step.method, step.path, {**step.params, "digest": api_digest}, step.description)
        if step.path.endswith("/config") and "digest" in step.params
        else step
        for step in plan.steps
    ]
    return replace(plan, steps=steps)


# --- running the steps -----------------------------------------------------------------


def _id_was_taken(plan: Plan, vmid: int, reader: PveReader) -> bool:
    """A guest was to be created under an ID that ``cluster/nextid`` gave, and somebody else's guest has it now."""
    if plan.action != ACTION_CREATE or plan.vmid is not None:
        return False
    try:
        guest = reader.find_guest(vmid)
    except api_errors():
        return False
    return guest is not None and guest.name != plan.hostname


def _with_free_vmid(
    plan: Plan,
    reader: PveReader,
    api: Api,
    kind: GuestType,
    choose_vmid: Callable[[str, int, int], int],
    confirm: Confirm,
    progress: Progress,
) -> Plan:
    """A plan that creates a guest with a fixed ID that is used now: ask for another ID and plan with that."""
    if plan.action != ACTION_CREATE or plan.vmid is None:
        return plan
    taken = plan.vmid
    chosen = taken
    while any(guest.vmid == chosen for guest in reader.guests()):
        chosen = choose_vmid(kind.noun, chosen, _next_vmid(api, kind.noun))
    if chosen == taken:
        return plan
    progress(f"Creating the {kind.noun} with ID {chosen} instead of {taken}.")
    config = {**plan.config, "vmid": chosen} if "vmid" in plan.config else plan.config
    fresh = replan(
        replace(plan, vmid=chosen, desired={**plan.desired, "vmid": chosen}, config=config), reader, confirm=confirm
    )
    if not fresh.ok:
        failed = "; ".join(check.detail for check in fresh.failed_checks)
        raise ApplyError(f"the configuration cannot be applied with ID {chosen}: {failed}")
    return fresh


def _next_vmid(api: Api, noun: str) -> int:
    try:
        return int(api("cluster/nextid").get())
    except api_errors() as exc:
        raise ApplyError(f"cannot get a free {noun} ID: {exc}") from exc


def _substitute(step: Step, vmid: int) -> Step:
    """Fill in the ID of a new CT; step parameters are flat (strings and numbers)."""
    params = {
        key: (
            vmid
            if value == VMID_PLACEHOLDER
            else value.replace(VMID_PLACEHOLDER, str(vmid))
            if isinstance(value, str)
            else value
        )
        for key, value in step.params.items()
    }
    return Step(step.method, step.path.replace(VMID_PLACEHOLDER, str(vmid)), params, step.description)


def _validate_steps(steps: list[Step], node: str | None, vmid: int, kind: GuestType) -> None:
    """A diff file is executable data: only calls on this guest (or its creation) are allowed, and only
    the ones its kind's ``step_problem`` allows."""
    base = guest_path(str(node), kind.kind)
    for step in steps:
        if step.method not in _METHODS:
            raise ApplyError(f"unsupported method {step.method!r} in step {step.description!r}")
        if step.method == METHOD_SSH and not kind.capabilities.raw_options:
            raise ApplyError(f"refusing step {step.description!r}: a {kind.noun} has no raw options")
        if step.method == METHOD_DESTROY and not kind.capabilities.removed_disks_destroyed:
            raise ApplyError(f"refusing step {step.description!r}: a {kind.noun} destroys no removed disks")
        if step.method == METHOD_SSH:
            _validate_raw_step(step, f"{base}/{vmid}/raw")
            continue
        if step.method == METHOD_DESTROY:
            _validate_destroy_step(step, f"{base}/{vmid}/config", vmid)
            continue
        if step.method == "POST" and step.path == base and step.params.get("vmid") != vmid:
            raise ApplyError(f"step {step.description!r} would create a different {kind.noun} ID")
        problem = kind.step_problem(step, str(node), vmid)
        if problem is not None:
            raise ApplyError(f"refusing step {step.description!r}: {problem}")


def _resolve_secrets(steps: list[Step]) -> list[Step]:
    """Read the secrets that the plan only refers to (``password_env``, ``password_file``).

    All of them are read before the first step runs: a missing one stops the apply at once.
    """
    resolved = []
    for step in steps:
        params = {key: _secret(key, value) if isinstance(value, dict) else value for key, value in step.params.items()}
        resolved.append(Step(step.method, step.path, params, step.description))
    return resolved


def _secret(key: str, reference: dict[str, str]) -> str:
    ((kind, where),) = reference.items()
    if kind == SECRET_FROM_ENV:
        if is_api_token_variable(where):  # also for a diff file: its configuration is not trusted
            raise ApplyError(f"{key}: {where} is the PVE API token, not a password; nothing was applied")
        value = load_environment().get(where)
        if not value:
            raise ApplyError(
                f"{key}: the environment variable {where} (password_env) is not set or empty; nothing was applied"
            )
        return value
    path = Path(where).expanduser()
    _check_secret_file(key, path)
    try:
        value = path.read_text(encoding="utf-8").removesuffix("\n")
    except (OSError, UnicodeDecodeError) as exc:
        raise ApplyError(f"{key}: cannot read {path} (password_file): {exc}; nothing was applied") from exc
    if not value:
        raise ApplyError(f"{key}: {path} (password_file) is empty; nothing was applied")
    return value


def _check_secret_file(key: str, path: Path) -> None:
    """A password file may not be the plan key or the ``.env`` file; one outside the home directory is warned about."""
    try:
        resolved = path.resolve()
        own = {plan_key_path().resolve(), DEFAULT_ENV_FILE.resolve()}
        outside = not resolved.is_relative_to(Path.home().resolve())
    except (OSError, RuntimeError) as exc:
        raise ApplyError(f"{key}: cannot read {path} (password_file): {exc}; nothing was applied") from exc
    if resolved in own:
        raise ApplyError(
            f"{key}: {path} (password_file) holds this tool's own secrets, not a password; nothing was applied"
        )
    if outside:
        log.warning(
            "%s: password_file %s is outside your home directory; it is sent to the node as the root password",
            key,
            path,
        )


def _validate_destroy_step(step: Step, path: str, vmid: int) -> None:
    """Only a disk that Proxmox allocated for this very CT may be destroyed."""
    volume = step.params.get("volume")
    if step.path != path or set(step.params) != {"volume"} or not is_own_volume(str(volume), vmid):
        raise ApplyError(f"refusing to destroy {volume!r}: not a disk of CT {vmid}")


def _run_destroy(api: Api, step: Step, node: str | None, vmid: int, kind: str = KIND_CT) -> Any:
    """Destroy the disk of a removed mount point, once it is an unused disk of the CT.

    The disk is named, not numbered: Proxmox picks the ``unusedN`` slot when the mount point is
    removed. It is only destroyed if exactly one unused entry holds this volume and nothing else
    (rootfs, a mount point) still uses it. Deleting an unused entry destroys its volume.
    """
    volume = step.params["volume"]
    path = guest_path(str(node), kind, vmid, "config")
    try:
        config = api(path).get()
        holders = [
            key for key, value in config.items() if DISK_KEY.fullmatch(key) and str(value).split(",")[0] == volume
        ]
        unused = [key for key in holders if key.startswith("unused")]
        if len(unused) != 1 or len(unused) != len(holders):
            raise ApplyError(
                f"{volume} is not exactly one unused disk of CT {vmid} (held by: "
                f"{', '.join(holders) or 'nothing'}); nothing was destroyed"
            )
        params = {"delete": unused[0]}
        if config.get("digest"):
            params["digest"] = config["digest"]
        return api(path).put(**params)
    except api_errors() as exc:
        raise ApplyError(str(exc)) from exc


def _validate_raw_step(step: Step, path: str) -> None:
    """An edit over SSH only sets the managed lxc.* options, to rules LXC accepts."""
    if step.path != path:
        raise ApplyError(f"refusing step with an unexpected path: {step.path!r}")
    allowed = {*RAW_KEYS.values(), DEVICES_KEY}
    for key, rules in step.params.items():
        if key not in allowed:
            raise ApplyError(f"refusing to set the raw LXC option {key!r}")
        if key == DEVICES_KEY:
            if not isinstance(rules, list) or not all(is_device_entry(rule) for rule in rules):
                raise ApplyError(f"refusing step: devices must be a list of /dev/... entries, got {redact(rules)!r}")
        elif not isinstance(rules, list) or not all(is_cgroup_device_rule(rule) for rule in rules):
            raise ApplyError(f"refusing step: {key} must be a list of device rules, got {redact(rules)!r}")


def _run_raw(shell: Shell | None, step: Step, node: str | None, vmid: int) -> None:
    if shell is None:
        raise ApplyError("raw LXC options are written over SSH, but no SSH login is configured")
    try:
        before = shell.read_ct_config(str(node), vmid)
        text = before
        if DEVICES_KEY in step.params:
            text = replace_devices(text, step.params[DEVICES_KEY])
        options = {key: rules for key, rules in step.params.items() if key != DEVICES_KEY}
        if options:
            text = replace_raw_options(text, options)
        shell.write_ct_config(str(node), vmid, before, text)
    except ShellError as exc:
        raise ApplyError(str(exc)) from exc


def _run_guarded(
    api: Api,
    step: Step,
    shell: Shell | None,
    node: str | None,
    vmid: int,
    timing: Timing,
    snapshots: Snapshots | None,
    what: str,
    *,
    kind: str = KIND_CT,
) -> None:
    """Run a step after a snapshot of the guest. Not the creation (there is nothing to snapshot yet) and not the
    destruction of a disk (the snapshot would hold on to it)."""
    creates = step.method == "POST" and step.path == guest_path(str(node), kind)
    if snapshots is None or creates or step.method == METHOD_DESTROY:
        _run(api, step, shell, node, vmid, timing, kind)
        return
    with snapshots.around(what):
        _run(api, _with_fresh_digest(api, step, node, vmid, kind), shell, node, vmid, timing, kind)


class _ConfigLock:
    """Proxmox's config digest as this run knows it: the optimistic lock must survive the snapshots.

    A config update carries the digest of the config it was planned against, and Proxmox refuses it if the config
    has changed since. A snapshot changes the config as well, so before each guarded step the digest is read again
    (``_with_fresh_digest``) and that is what the update carries: the lock would be gone. So the digest read
    *before* the snapshot is compared with the one this run expects (the one it saw after its own last step): a
    change by somebody else in between stops the apply. Only the time of the snapshot itself is left open.
    """

    def __init__(self, api: Api, node: str | None, vmid: int, kind: str, expected: str) -> None:
        self.api, self.node, self.vmid, self.kind, self.expected = api, node, vmid, kind, expected

    @classmethod
    def for_steps(cls, api: Api, steps: list[Step], node: str | None, vmid: int, kind: str) -> _ConfigLock | None:
        """The lock for the config digest the steps carry, or None if none does (nothing is locked then)."""
        expected = next(
            (str(step.params["digest"]) for step in steps if _is_config_write(step) and step.params.get("digest")),
            None,
        )
        return cls(api, node, vmid, kind, expected) if expected is not None else None

    def _read(self) -> str | None:
        return _read_digest(self.api, self.node, self.vmid, self.kind)

    def check(self, step: Step) -> None:
        """Before a config write that carries the digest: the config must be as this run left it."""
        if not _is_config_write(step) or not step.params.get("digest"):
            return
        live = self._read()
        if live is not None and live != self.expected:
            raise StateChangedError(
                [f"the config of {GuestKind(self.kind).noun} {self.vmid} was changed by somebody else during the apply"]
            )

    def refresh(self) -> None:
        """After a step: what the config looks like now is what the next step expects (the step changed it)."""
        live = self._read()
        if live is not None:
            self.expected = live


def _read_digest(api: Api, node: str | None, vmid: int, kind: str) -> str | None:
    try:
        return api(guest_path(str(node), kind, vmid, "config")).get().get("digest") or None
    except api_errors() as exc:
        raise ApplyError(f"cannot read the config digest of {GuestKind(kind).noun} {vmid}: {exc}") from exc


def _is_config_write(step: Step) -> bool:
    """Whether a step changes the guest's config (its digest is the config's; a firewall object has its own)."""
    return step.path.endswith("/config")


def _with_fresh_digest(api: Api, step: Step, node: str | None, vmid: int, kind: str = KIND_CT) -> Step:
    """Taking a snapshot changes the guest's config file, so Proxmox's digest (the lock of a config update) moves.

    A firewall write carries the digest of its own object, which a snapshot does not change: it is kept as planned.
    """
    if not _is_config_write(step) or "digest" not in step.params:
        return step
    digest = _read_digest(api, node, vmid, kind)
    return replace(step, params={**step.params, "digest": digest}) if digest else step


def _run(
    api: Api, step: Step, shell: Shell | None, node: str | None, vmid: int, timing: Timing, kind: str = KIND_CT
) -> None:
    """Run one step; a task it starts is waited for."""
    if step.method == METHOD_DESTROY:
        result = _run_destroy(api, step, node, vmid, kind)
        if is_upid(result):
            wait_for_task(api, result, timing)
    elif step.method == METHOD_SSH:
        _run_raw(shell, step, node, vmid)
    else:
        run_task(api, step.method, step.path, step.params, timing=timing)


def _remaining_changes(
    plan: Plan, vmid: int, reader: PveReader, kind: GuestType, select: Selection | None = None
) -> tuple[list[Change], list[Change]]:
    """Plan the configuration again: what is left to do after applying (should be nothing).

    Also what ``select`` leaves out (those changes are still to make, by design)."""
    check = plan_desired(
        {**plan.desired, "vmid": vmid},
        reader,
        config_path=plan.config_file,
        config_sha256=plan.config_sha256,
        confirm=lambda guest: True,
        guest_type=kind,
        select=select,
    )
    return check.changes, check.deselected
