"""Building a plan: compare the configuration with the live CT and decide what has to be done.

Like ``terraform plan`` this only reads; it never changes anything on the node.
"""

import copy
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

lazy from proxmoxer import ResourceException

from proxmox.ct_checks import Probe
from proxmox.ct_state import CurrentCt, Guest, GuestKind, PveReader
from proxmox.guest_types import CT_TYPE, GuestType
from proxmox.guest_types import guest_type as type_for_kind
from proxmox.plan_model import (
    ACTION_CREATE,
    ACTION_NONE,
    ACTION_UPDATE,
    CHECK_UNCHECKED,
    Change,
    Check,
    Plan,
    state_digest,
)
from proxmox.selection import Selection, restore

Confirm = Callable[[Guest], bool]


class PlanError(Exception):
    """The plan cannot be made (an ambiguous target, a missing node, an unconfirmed CT, ...)."""


def build_plan(
    config: Mapping[str, Any],
    reader: PveReader,
    *,
    config_path: str,
    config_sha256: str,
    confirm: Confirm,
    now: datetime | None = None,
    destroy_volumes: bool = False,
    vmid: int | None = None,
    guest_type: GuestType = CT_TYPE,
    select: Selection | None = None,
) -> Plan:
    """Plan what it takes to make the guest (a CT or VM, by ``guest_type``) described by ``config`` exist and match it.

    ``select`` (``--hcl``): plan only the selected parts of the configuration; the other changes are left out
    (``Plan.deselected``). Only for a CT that exists: a new CT can only be created as a whole.

    ``vmid`` names the guest explicitly and wins over the ``vmid`` and the name (``hostname`` of a CT, ``name`` of
    a VM) of the file.

    ``destroy_volumes``: also destroy the disks of mount points that the configuration removes
    (otherwise Proxmox keeps them as unused disks of the CT).

    ``config`` is a validated config (see ``load_ct_config``). ``confirm`` is asked whether an
    existing guest with the same name is the one meant.
    """
    if vmid is not None:
        config = {**config, "vmid": vmid}
    return plan_desired(
        guest_type.canonicalize(config),
        reader,
        config_path=config_path,
        config_sha256=config_sha256,
        confirm=confirm,
        now=now,
        destroy_volumes=destroy_volumes,
        config=copy.deepcopy(dict(config)),
        guest_type=guest_type,
        select=select,
    )


def plan_desired(
    desired: dict[str, Any],
    reader: PveReader,
    *,
    config_path: str,
    config_sha256: str,
    confirm: Confirm,
    now: datetime | None = None,
    destroy_volumes: bool = False,
    config: dict[str, Any] | None = None,
    guest_type: GuestType = CT_TYPE,
    select: Selection | None = None,
) -> Plan:
    """Like ``build_plan`` for a configuration that is already in canonical form.

    ``config`` is the validated configuration ``desired`` was made from, kept in the plan so a
    diff file can be checked when it is loaded (see ``planfile``).

    This is what applying a diff file with ``--replan`` uses: the plan stores the canonical
    configuration, so it can be planned again against the node as it is now.
    """
    guests = reader.guests()
    target = find_target(desired, guests, confirm, kind=guest_type.kind)
    created = (now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    common: dict[str, Any] = {
        "kind": guest_type.kind.value,
        "hostname": desired.get(guest_type.name_option) or (target.name if target else None) or "",
        "config_file": config_path,
        "config_sha256": config_sha256,
        "created": created,
        "desired": desired,
        "config": config or {},
    }

    if target is None:
        if select is not None:
            raise PlanError(
                f"the {guest_type.noun} does not exist yet, and a new {guest_type.noun} can only be created "
                f"fully: --hcl ({select}) works on an existing {guest_type.noun} only"
            )
        return _plan_create(desired, reader, guests, common, guest_type)
    return _plan_update(desired, reader, target, common, destroy_volumes, guest_type, select)


def find_target(
    desired: Mapping[str, Any], guests: list[Guest], confirm: Confirm, *, kind: str = GuestKind.CT
) -> Guest | None:
    """The existing guest of ``kind`` the configuration is about, or None if a new one has to be created."""
    vmid = desired.get("vmid")
    noun = GuestKind(kind).noun
    if vmid is not None:
        match = next((guest for guest in guests if guest.vmid == vmid), None)
        if match is not None and match.kind != kind:
            what = GuestKind(match.kind).description
            raise PlanError(f"ID {vmid} belongs to {what} ({match.name}), not a {noun}")
        return match

    option = GuestKind(kind).name_option
    name = desired.get(option)
    if name is None:
        raise PlanError(f"nothing says which {noun} is meant: set vmid or {option} in the configuration")
    named = [guest for guest in guests if guest.kind == kind and guest.name == name]
    if len(named) > 1:
        ids = ", ".join(str(guest.vmid) for guest in named)
        raise PlanError(f"several {noun}s are named {name!r} (IDs {ids}); set vmid to choose one")
    if named and not confirm(named[0]):
        raise PlanError(
            f"{noun} {named[0].vmid} - {name} was not confirmed; set vmid in the configuration "
            f"to name the {noun} explicitly"
        )
    return named[0] if named else None


def _choose_node(desired: Mapping[str, Any], nodes: list[str]) -> str:
    node = desired.get("node")
    if node is not None:
        if node not in nodes:
            raise PlanError(f"node {node!r} does not exist (nodes: {', '.join(nodes)})")
        return node
    if len(nodes) == 1:
        return nodes[0]
    raise PlanError(f"the cluster has several nodes ({', '.join(nodes)}); set node in the configuration")


def _plan_create(
    desired: dict[str, Any], reader: PveReader, guests: list[Guest], common: dict[str, Any], guest_type: GuestType
) -> Plan:
    problems = guest_type.create_problems(desired, reader.shell is not None)
    if problems:
        raise PlanError(problems[0])
    node = _choose_node(desired, reader.nodes())
    name = desired[guest_type.name_option]
    warnings = [
        f"a {guest_type.noun} named {name!r} already exists (ID {guest.vmid}); the new one has ID {desired['vmid']}"
        for guest in guests
        if guest.kind == guest_type.kind and guest.name == name
    ]
    changes = guest_type.diff_config(desired, {}, existing=False)
    checks = guest_type.run_checks(desired, {}, changes, Probe(reader, node), create=True)
    checks += _ssh_checks(guest_type, desired, changes, reader)
    return Plan(
        action=ACTION_CREATE,
        node=node,
        vmid=desired.get("vmid"),
        prior=None,
        prior_digest=None,
        api_digest=None,
        changes=changes,
        checks=checks,
        steps=guest_type.create_steps(node, desired.get("vmid"), desired),
        warnings=warnings,
        **common,
    )


def _plan_update(
    desired: dict[str, Any],
    reader: PveReader,
    target: Guest,
    common: dict[str, Any],
    destroy_volumes: bool,
    guest_type: GuestType,
    select: Selection | None = None,
) -> Plan:
    if desired.get("node") not in (None, target.node):
        raise PlanError(
            f"{guest_type.noun} {target.vmid} is on node {target.node!r}, but the configuration says "
            f"{desired['node']!r}; moving a {guest_type.noun} to another node is not part of the plan"
        )
    # Raw LXC options can only be compared over SSH; without a login they are left out.
    compare_lxc = reader.shell is not None
    current, read_checks = _read_current(reader, target, desired, compare_lxc, guest_type)
    comparable = dict(desired)
    if not compare_lxc:
        comparable.pop("lxc", None)
    wanted = guest_type.complete_with_defaults(comparable, current.canonical)  # what is left out is reset
    changes = guest_type.diff_config(wanted, current.canonical, existing=True)
    deselected: list[Change] = []
    if select is not None:
        # the steps are made from what is wanted of the selected parts only: the rest stays as it is
        changes, deselected = select.split(changes, wanted, current.canonical)
        wanted = restore(wanted, current.canonical, deselected)
    problems = guest_type.update_problems(wanted, changes, reader.shell is not None)
    if problems:
        raise PlanError(problems[0])
    probe = Probe(reader, target.node)
    checks = read_checks + guest_type.run_checks(wanted, current.canonical, changes, probe, create=False)
    checks += _ssh_checks(guest_type, desired, changes, reader)

    steps = guest_type.update_steps(
        target.node,
        target.vmid,
        wanted,
        current.canonical,
        current.slots,
        changes,
        api_digest=current.api_digest,
        destroy_volumes=destroy_volumes,
        firewall_digests=current.firewall_digests,
    )
    return Plan(
        action=ACTION_UPDATE if changes else ACTION_NONE,
        node=target.node,
        vmid=target.vmid,
        prior=current.canonical,
        prior_digest=state_digest(current.canonical),
        api_digest=current.api_digest,
        changes=changes,
        checks=checks,
        steps=steps,
        warnings=guest_type.update_warnings(desired, changes, destroy_volumes),
        deselected=deselected,
        **common,
    )


def _read_current(
    reader: PveReader, target: Guest, desired: Mapping[str, Any], with_lxc: bool, guest_type: GuestType
) -> tuple[CurrentCt, list[Check]]:
    """The live CT with its firewall; what the configuration leaves out is compared too.

    If the firewall cannot be read and the configuration has none, it is left out, and an
    ``unchecked`` check says so: a token without the right to see it is no reason to refuse to
    plan, but whatever firewall the node has is then not reset. A network error
    (``requests.RequestException``) is not a missing right: it propagates.
    """
    try:
        return guest_type.read_current(reader, target, with_firewall=True, with_lxc=with_lxc), []
    except ResourceException as exc:
        if "firewall" in desired:
            raise
        detail = (
            f"could not be read: {exc.status_code} {exc.status_message} (does the token have VM.Audit?); "
            f"rules, aliases and IP sets on the node are left as they are"
        )
        current = guest_type.read_current(reader, target, with_firewall=False, with_lxc=with_lxc)
        return current, [Check("firewall", CHECK_UNCHECKED, detail)]


def _ssh_checks(
    guest_type: GuestType, desired: Mapping[str, Any], changes: list[Change], reader: PveReader
) -> list[Check]:
    """Whether the node can be reached over SSH, if the plan needs that (raw LXC options and devices of a CT)."""
    if not guest_type.needs_ssh(desired, changes):
        return []
    if reader.shell is None:
        detail = "not compared: raw LXC options are read over SSH, but PROXMOX_SSH_PUBKEY is not set"
        return [Check("lxc", CHECK_UNCHECKED, detail)]
    return [reader.shell.check()]


@dataclass(frozen=True, slots=True)
class Preview:
    """What a selection (``--hcl``) would apply to a stored plan: see ``preview_selection``."""

    desired: dict[str, Any]  # the configuration the changes are of (with the assignments of --hcl set)
    selected: list[Change]
    left_out: list[Change]
    unmatched: list[str] = field(default_factory=list)  # selectors that pick no change


def preview_selection(plan: Plan, select: Selection) -> Preview:
    """The changes ``select`` would apply to ``plan``, without reading the node.

    The plan stores what the node was like when it was made (``prior``), so the changes can be worked out from
    that. Without assignments these are the plan's own changes. With assignments the configuration is changed
    as ``apply`` changes it (``Selection.apply_assignments``) and compared with ``prior`` again; the raw LXC
    changes stay as the plan has them, since only a plan that read them over SSH knows them.
    """
    guest_type = type_for_kind(plan.kind)
    if plan.action == ACTION_CREATE or plan.prior is None:
        raise PlanError(
            f"the {guest_type.noun} does not exist yet: a new {guest_type.noun} can only be created fully (no --hcl)"
        )
    desired, changes = plan.desired, plan.changes
    if select.assignments:
        desired = guest_type.canonicalize(select.apply_assignments(plan.config, vmid=plan.vmid))
        wanted = guest_type.complete_with_defaults(desired, plan.prior)
        recomputed = guest_type.diff_config(wanted, plan.prior, existing=True)
        changes = [c for c in recomputed if not c.path.startswith("lxc")] + [
            c for c in plan.changes if c.path.startswith("lxc")
        ]
    selected, left_out = select.split(changes, desired, plan.prior)
    return Preview(desired, selected, left_out, select.unmatched(changes, desired, plan.prior))
