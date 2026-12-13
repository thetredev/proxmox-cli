from dataclasses import replace

import pytest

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
from proxmox.ct_state import KIND_CT, KIND_VM, GuestKind, PveReader
from proxmox.guest_types import CT_TYPE, GUEST_TYPES, VM_TYPE, Capabilities, UnmanagedKindError, guest_type
from proxmox.plan_model import GUEST_KINDS


def test_a_ct_has_every_capability():
    assert CT_TYPE.capabilities == Capabilities(
        bootstrap=True, configure=True, selection=True, raw_options=True, removed_disks_destroyed=True
    )


def test_a_vm_has_no_capability_yet():
    assert VM_TYPE.capabilities == Capabilities(
        bootstrap=False, configure=False, selection=False, raw_options=False, removed_disks_destroyed=False
    )


def test_ping_is_offered_when_bootstrap_or_configure_is():
    none = Capabilities(
        bootstrap=False, configure=False, selection=False, raw_options=False, removed_disks_destroyed=False
    )
    assert not none.ping
    assert replace(none, bootstrap=True).ping
    assert replace(none, configure=True).ping
    assert not replace(none, selection=True, raw_options=True, removed_disks_destroyed=True).ping


def test_the_ct_type_is_made_of_the_ct_modules():
    assert CT_TYPE.kind is GuestKind.CT
    assert CT_TYPE.noun == "CT"
    assert CT_TYPE.load is ct.load_ct_config_with_digest
    assert CT_TYPE.validate is ct_validation.validate_ct_config
    assert CT_TYPE.canonicalize is ct_model.canonicalize
    assert CT_TYPE.config_from_api is ct_model.config_from_api
    assert CT_TYPE.complete_with_defaults is ct_model.complete_with_defaults
    assert CT_TYPE.diff_config is ct_model.diff_config
    assert CT_TYPE.create_steps is ct_params.create_steps
    assert CT_TYPE.update_steps is ct_params.update_steps
    assert CT_TYPE.step_problem is ct_params.step_problem
    assert CT_TYPE.run_checks is ct_checks.run_checks
    assert CT_TYPE.render_hcl is ct_hcl.render_ct
    assert CT_TYPE.read_current is PveReader.read_ct
    assert CT_TYPE.reboot_note is ct_model.reboot_note
    assert CT_TYPE.create_problems is ct_planning.create_problems
    assert CT_TYPE.update_problems is ct_planning.update_problems
    assert CT_TYPE.needs_ssh is ct_planning.needs_ssh
    assert CT_TYPE.update_warnings is ct_planning.update_warnings
    assert CT_TYPE.name_option == "hostname"


def test_the_vm_type_is_made_of_the_vm_modules():
    assert VM_TYPE.kind is GuestKind.VM
    assert VM_TYPE.noun == "VM"
    assert VM_TYPE.name_option == "name"
    assert VM_TYPE.load is vm.load_vm_config_with_digest
    assert VM_TYPE.validate is vm_validation.validate_vm_config
    assert VM_TYPE.canonicalize is vm_model.canonicalize
    assert VM_TYPE.config_from_api is vm_model.config_from_api
    assert VM_TYPE.complete_with_defaults is vm_model.complete_with_defaults
    assert VM_TYPE.diff_config is vm_model.diff_config
    assert VM_TYPE.create_steps is vm_params.create_steps
    assert VM_TYPE.update_steps is vm_params.update_steps
    assert VM_TYPE.step_problem is vm_params.step_problem
    assert VM_TYPE.run_checks is vm_checks.run_checks
    assert VM_TYPE.render_hcl is vm_hcl.render_vm
    assert VM_TYPE.read_current is PveReader.read_vm
    assert VM_TYPE.reboot_note is vm_model.reboot_note
    assert VM_TYPE.create_problems is vm_planning.create_problems
    assert VM_TYPE.update_problems is vm_planning.update_problems
    assert VM_TYPE.needs_ssh is vm_planning.needs_ssh
    assert VM_TYPE.update_warnings is vm_planning.update_warnings


def test_cts_and_vms_are_managed():
    assert dict(GUEST_TYPES) == {KIND_CT: CT_TYPE, KIND_VM: VM_TYPE}
    assert guest_type("lxc") is CT_TYPE
    assert guest_type(KIND_VM) is VM_TYPE


def test_an_unknown_kind_is_named():
    with pytest.raises(UnmanagedKindError, match=r"^unknown kind of guest 'storage'$"):
        guest_type("storage")


def test_the_kinds_a_plan_may_name_are_the_guest_kinds():
    assert tuple(GuestKind) == GUEST_KINDS
