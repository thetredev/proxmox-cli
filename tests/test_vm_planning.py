from dataclasses import replace

import pytest

from fake_pve import FakeApi, debian_responses
from proxmox import vm_planning
from proxmox.apply import ApplyError, _validate_steps
from proxmox.ct_state import KIND_VM, Guest, PveReader
from proxmox.guest_types import VM_TYPE
from proxmox.plan_model import METHOD_DESTROY, METHOD_SSH, OP_ADD, OP_CHANGE, OP_REMOVE, Change, Step
from vm_helpers import canon


def add(path: str) -> Change:
    return Change(path, OP_ADD)


def test_a_new_vm_needs_a_name_and_a_source_for_every_disk():
    assert vm_planning.create_problems(canon(), False) == []
    problems = vm_planning.create_problems({"disks": {"scsi0": {"size": "8G"}}, "efi_disk": {}, "tpm": {}}, False)

    assert len(problems) == 1
    assert "must set: name, disk[scsi0].storage and size (or import_from, or volume)" in problems[0]
    assert "efi_disk.storage (or volume), tpm.storage (or volume)" in problems[0]


def test_a_disk_source_is_a_volume_or_storage_with_size_or_image():
    for body in ({"volume": "a:b"}, {"storage": "a", "size": "1G"}, {"storage": "a", "import_from": "a:import/x"}):
        assert vm_planning.create_problems({"name": "x", "disks": {"scsi0": body}}, False) == []
    assert vm_planning.create_problems({"name": "x", "disks": {"scsi0": {"storage": "a"}}}, False)
    assert vm_planning.create_problems({"name": "x", "efi_disk": {"volume": "a:b"}}, False) == []


def test_a_new_disk_of_an_existing_vm_needs_a_source():
    wanted = {"disks": {"scsi1": {"storage": "a"}, "scsi2": {"storage": "a", "size": "1G"}}, "tpm": {}}
    changes = [add("disk[scsi1]"), add("disk[scsi2]"), add("tpm.storage"), Change("disk[scsi0].size", OP_CHANGE)]

    problems = vm_planning.update_problems(wanted, changes, False)

    assert len(problems) == 1
    assert "disk[scsi1].storage and size" in problems[0]
    assert "disk[scsi2]" not in problems[0]
    assert "tpm.storage (or volume)" in problems[0]
    assert vm_planning.update_problems({"disks": {}}, [], False) == []


def test_a_vm_needs_no_ssh():
    assert vm_planning.needs_ssh({}, []) is False


def test_warnings_name_ignored_create_only_options_and_detached_disks():
    removed = Change("disk[scsi1]", OP_REMOVE, before={"volume": "vmdata:vm-200-disk-1"})
    unknown = Change("disk[scsi2]", OP_REMOVE)

    warnings = vm_planning.update_warnings({"vmid": 200, "node": "pve", "pool": "prod"}, [removed, unknown], False)

    assert warnings[0] == "only used when a VM is created, so ignored: pool"
    assert "the disk vmdata:vm-200-disk-1 is detached and stays as an unused disk" in warnings[1]
    assert "the disk ? is detached" in warnings[2]
    assert vm_planning.update_warnings({}, [Change("memory.size", OP_CHANGE)], False) == []


def test_a_vm_plan_may_not_carry_steps_over_ssh_or_destroy():
    raw = Step(METHOD_SSH, "nodes/pve/qemu/200/raw", {}, "edit")
    with pytest.raises(ApplyError, match="refusing step 'edit': a VM has no raw options"):
        _validate_steps([raw], "pve", 200, VM_TYPE)
    destroy = Step(METHOD_DESTROY, "nodes/pve/qemu/200/config", {}, "edit")
    with pytest.raises(ApplyError, match="refusing step 'edit': a VM destroys no removed disks"):
        _validate_steps([destroy], "pve", 200, VM_TYPE)


def test_the_capabilities_decide_which_steps_are_refused_not_the_kind():
    raw = Step(METHOD_SSH, "nodes/pve/qemu/200/raw", {}, "edit")
    destroy = Step(METHOD_DESTROY, "nodes/pve/qemu/200/config", {"volume": "local-lvm:vm-200-disk-1"}, "destroy")
    with_raw = replace(VM_TYPE, capabilities=replace(VM_TYPE.capabilities, raw_options=True))
    with_destroy = replace(VM_TYPE, capabilities=replace(VM_TYPE.capabilities, removed_disks_destroyed=True))

    with pytest.raises(ApplyError, match="has no raw options") as refused:
        _validate_steps([raw], "pve", 200, VM_TYPE)
    assert "has no raw options" in str(refused.value)
    _validate_steps([raw], "pve", 200, with_raw)  # the kind is not asked: the capability allows the step

    with pytest.raises(ApplyError, match="destroys no removed disks") as refused:
        _validate_steps([destroy], "pve", 200, VM_TYPE)
    assert "destroys no removed disks" in str(refused.value)
    _validate_steps([destroy], "pve", 200, with_destroy)


def test_read_vm_reads_the_config_and_only_asks_for_the_firewall_when_told_to():
    api = FakeApi(debian_responses())
    guest = Guest(200, "debian", "pve", KIND_VM, "running")

    plain = PveReader(api).read_vm(guest, with_firewall=False)

    assert plain.canonical["name"] == "debian"
    assert "firewall" not in plain.canonical
    assert [path for _, path, _ in api.requests] == ["nodes/pve/qemu/200/config"]
    assert "firewall" in PveReader(api).read_vm(guest, with_firewall=True).canonical
