"""The kinds of guest this tool manages, each with the functions the generic modules call for it.

``plan``, ``apply`` and ``planfile`` do not import the CT modules for what differs between kinds of
guest: they look the ``GuestType`` up by kind (``Plan.kind``, the command, ``Guest.kind``) and call its
functions. ``GUEST_TYPES`` has a ``GuestType`` for CTs and one for VMs.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from proxmox import (
    ct,
    ct_checks,
    ct_hcl,
    ct_model,
    ct_params,
    ct_planning,
    ct_validation,
    vm,
    vm_checks,
    vm_hcl,
    vm_model,
    vm_params,
    vm_planning,
    vm_validation,
)
from proxmox.ct_state import KIND_CT, KIND_VM, CurrentCt, GuestKind, PveReader
from proxmox.plan_model import Change, Check, Step


@dataclass(frozen=True, slots=True)
class Capabilities:
    """What a kind of guest has beyond what every guest has.

    The CLI (which options ``apply``, ``diff``, ``plan`` and ``destroy`` offer), ``apply`` (which steps a diff file
    may carry) and ``show`` read these flags, never the kind: a feature that is off hides its options and refuses
    its steps. ``ct configure`` is a command of the CT tree only, so ``configure`` is what ``apply`` offers of it.
    """

    bootstrap: bool  # the bootstrap block; --bootstrap, -I / -N
    configure: bool  # apply --configure (and the SSH options that go with it: --wait-timeout, --accept-new-host-key)
    selection: bool  # --hcl on apply and diff: parts of a diff file can be picked
    raw_options: bool  # raw lxc.* and devN lines: read and written over SSH (show reads them, SSH steps write them)
    removed_disks_destroyed: bool  # a removed disk is destroyed (DESTROY step); otherwise it is detached and kept

    @property
    def ping(self) -> bool:
        """``--ping`` is the host that bootstrap's internet check and ``--configure`` ping."""
        return self.bootstrap or self.configure


@dataclass(frozen=True, slots=True)
class GuestType:
    """What is specific to one kind of guest (see the CT modules for what each one does)."""

    kind: GuestKind
    load: Callable[[Path], tuple[dict[str, Any], str]]  # a definition file: (validated configuration, digest)
    validate: Callable[[Mapping[str, Any]], None]  # ConfigError for an invalid configuration
    canonicalize: Callable[[Mapping[str, Any]], dict[str, Any]]
    config_from_api: Callable[[Mapping[str, Any]], tuple[dict[str, Any], Any]]  # (canonical form, slots)
    complete_with_defaults: Callable[[Mapping[str, Any], Mapping[str, Any]], dict[str, Any]]
    diff_config: Callable[..., list[Change]]  # (desired, current, *, existing)
    create_steps: Callable[[str, int | None, Mapping[str, Any]], list[Step]]
    update_steps: Callable[..., list[Step]]
    step_problem: Callable[[Step, str, int], str | None]  # why a step of a diff file is not allowed (None: it is)
    run_checks: Callable[..., list[Check]]  # (desired, current, changes, probe, *, create)
    render_hcl: Callable[..., Any]  # canonical form -> HCL2 text (`show` / `import`)
    read_current: Callable[..., CurrentCt]  # (reader, guest, *, with_firewall, ...) -> the live guest
    reboot_note: Callable[[str], str | None]  # what a change to an option needs of a running guest
    # what planning needs of this kind: the texts of the PlanError for a plan that cannot be made ...
    create_problems: Callable[[Mapping[str, Any], bool], list[str]]  # (desired, has an SSH login)
    update_problems: Callable[[Mapping[str, Any], list[Change], bool], list[str]]  # (wanted, changes, has SSH login)
    needs_ssh: Callable[[Mapping[str, Any], list[Change]], bool]  # does the plan read or write over SSH?
    update_warnings: Callable[[Mapping[str, Any], list[Change], bool], list[str]]  # (desired, changes, destroy disks)
    capabilities: Capabilities

    @property
    def noun(self) -> str:
        """What the kind calls a guest in messages: ``CT`` or ``VM``."""
        return self.kind.noun

    @property
    def name_option(self) -> str:
        """The option of a definition that holds the guest's name (``hostname`` of a CT, ``name`` of a VM)."""
        return self.kind.name_option


CT_TYPE = GuestType(
    kind=KIND_CT,
    load=ct.load_ct_config_with_digest,
    validate=ct_validation.validate_ct_config,
    canonicalize=ct_model.canonicalize,
    config_from_api=ct_model.config_from_api,
    complete_with_defaults=ct_model.complete_with_defaults,
    diff_config=ct_model.diff_config,
    create_steps=ct_params.create_steps,
    update_steps=ct_params.update_steps,
    step_problem=ct_params.step_problem,
    run_checks=ct_checks.run_checks,
    render_hcl=ct_hcl.render_ct,
    read_current=PveReader.read_ct,
    reboot_note=ct_model.reboot_note,
    create_problems=ct_planning.create_problems,
    update_problems=ct_planning.update_problems,
    needs_ssh=ct_planning.needs_ssh,
    update_warnings=ct_planning.update_warnings,
    capabilities=Capabilities(
        bootstrap=True, configure=True, selection=True, raw_options=True, removed_disks_destroyed=True
    ),
)

VM_TYPE = GuestType(
    kind=KIND_VM,
    load=vm.load_vm_config_with_digest,
    validate=vm_validation.validate_vm_config,
    canonicalize=vm_model.canonicalize,
    config_from_api=vm_model.config_from_api,
    complete_with_defaults=vm_model.complete_with_defaults,
    diff_config=vm_model.diff_config,
    create_steps=vm_params.create_steps,
    update_steps=vm_params.update_steps,
    step_problem=vm_params.step_problem,
    run_checks=vm_checks.run_checks,
    render_hcl=vm_hcl.render_vm,
    read_current=PveReader.read_vm,
    reboot_note=vm_model.reboot_note,
    create_problems=vm_planning.create_problems,
    update_problems=vm_planning.update_problems,
    needs_ssh=vm_planning.needs_ssh,
    update_warnings=vm_planning.update_warnings,
    capabilities=Capabilities(
        bootstrap=False, configure=False, selection=False, raw_options=False, removed_disks_destroyed=False
    ),
)

GUEST_TYPES: Mapping[str, GuestType] = {KIND_CT: CT_TYPE, KIND_VM: VM_TYPE}


class UnmanagedKindError(ValueError):
    """A kind of guest this tool does not manage, or no kind of guest at all."""


def guest_type(kind: str) -> GuestType:
    """The ``GuestType`` of ``kind`` (``lxc``, ``qemu``); UnmanagedKindError if there is none."""
    found = GUEST_TYPES.get(kind)
    if found is None:
        raise UnmanagedKindError(f"unknown kind of guest {kind!r}")
    return found
