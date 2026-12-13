from typing import Any

import pytest

from fake_pve import DEBIAN_CONFIG, FakeApi, debian_responses
from proxmox.ct_state import Guest, PveReader
from proxmox.plan_model import VMID_PLACEHOLDER, Step
from proxmox.vm import load_vm_config
from proxmox.vm_model import canonicalize, complete_with_defaults, config_from_api, diff_config
from proxmox.vm_params import (
    agent_string,
    boot_order_string,
    create_steps,
    disk_string,
    efi_disk_string,
    hotplug_string,
    network_string,
    step_problem,
    tpm_string,
    update_steps,
)
from samples import DEBIAN_SAMPLE, FULL_VM
from vm_helpers import canon, parse

DEBIAN = canonicalize(load_vm_config(DEBIAN_SAMPLE))
STATE = (
    PveReader(FakeApi(debian_responses()))
    .read_vm(Guest(200, "debian", "pve", "qemu", "running"), with_firewall=True)
    .canonical
)


# --- the strings -----------------------------------------------------------------------


def test_a_disk_string():
    assert disk_string({"storage": "vmdata", "size": "8G"}) == "vmdata:8"
    assert disk_string({"storage": "vmdata", "size": "512M", "discard": True}) == "vmdata:0.5,discard=on"
    assert disk_string({"storage": "vmdata", "size": "8G", "discard": False, "iothread": True, "backup": False}) == (
        "vmdata:8,backup=0,discard=ignore,iothread=1"
    )
    assert disk_string({"volume": "vmdata:vm-1-disk-0", "size": "8G", "cache": "none", "read_only": True}) == (
        "vmdata:vm-1-disk-0,cache=none,ro=1,size=8G"
    )
    assert disk_string({"volume": "vmdata:vm-1-disk-0"}) == "vmdata:vm-1-disk-0"
    assert disk_string({"storage": "vmdata", "size": "20G", "import_from": "local:import/x.qcow2", "ssd": True}) == (
        "vmdata:0,import-from=local:import/x.qcow2,ssd=1"
    )


def test_a_network_string():
    assert network_string({"bridge": "vmbr0"}) == "virtio,bridge=vmbr0"
    assert network_string({"model": "e1000", "mac_address": "BC:24:11:00:00:01", "bridge": "vmbr0"}) == (
        "e1000=BC:24:11:00:00:01,bridge=vmbr0"
    )
    body = {"bridge": "b", "firewall": True, "vlan_tag": 5, "trunks": [20, 30], "rate_limit": 1.5, "mtu": 1400}
    assert network_string({**body, "queues": 2, "link_down": False}) == (
        "virtio,bridge=b,firewall=1,link_down=0,mtu=1400,queues=2,rate=1.5,tag=5,trunks=20;30"
    )


def test_the_other_strings():
    assert agent_string({"enabled": True, "freeze_fs_on_backup": False, "type": "isa"}) == (
        "enabled=1,freeze-fs-on-backup=0,type=isa"
    )
    assert efi_disk_string({"storage": "vmdata", "type": "4m", "pre_enrolled_keys": True}) == (
        "vmdata:1,efitype=4m,pre-enrolled-keys=1"
    )
    assert efi_disk_string({"volume": "vmdata:vm-1-disk-0"}) == "vmdata:vm-1-disk-0"
    assert tpm_string({"storage": "vmdata", "version": "v2.0"}) == "vmdata:1,version=v2.0"
    assert boot_order_string(["scsi0", "net0"]) == "order=scsi0;net0"
    assert hotplug_string(["disk", "network"]) == "disk,network"
    assert hotplug_string([]) == "0"


# --- creating --------------------------------------------------------------------------


def test_creating_a_vm():
    steps = create_steps("pve", 200, DEBIAN)

    assert [(step.method, step.path) for step in steps] == [
        ("POST", "nodes/pve/qemu"),
        ("PUT", "nodes/pve/qemu/200/firewall/options"),
        ("POST", "nodes/pve/qemu/200/firewall/rules"),
    ]
    assert steps[0].description == "create the virtual machine"
    assert steps[0].params == {
        "vmid": 200,
        "name": "debian",
        "description": "Debian lab VM",
        "onboot": 1,
        "ostype": "l26",
        "machine": "q35",
        "bios": "ovmf",
        "scsihw": "virtio-scsi-single",
        "tags": "debian;lab",
        "boot": "order=scsi0;net0",
        "cores": 2,
        "cpu": "host",
        "memory": 2048,
        "agent": "enabled=1",
        "efidisk0": "vmdata:1,efitype=4m,pre-enrolled-keys=1",
        "scsi0": "vmdata:32,discard=on,iothread=1",
        "net0": "virtio=BC:24:11:AA:BB:01,bridge=vmbr0,firewall=1",
    }


def test_a_new_vm_without_an_id_gets_one_when_applied():
    steps = create_steps("pve", None, canon())

    assert steps[0].params["vmid"] == VMID_PLACEHOLDER
    assert steps[0].params == {"vmid": VMID_PLACEHOLDER, "name": "app", "scsi0": "vmdata:8"}


def test_every_option_of_a_new_vm():
    (create, resize, *_) = create_steps("pve", 205, canonicalize(parse(FULL_VM)))

    assert create.params == {
        "vmid": 205,
        "pool": "prod",
        "name": "full",
        "description": "## Every option",
        "onboot": 1,
        "protection": 1,
        "ostype": "l26",
        "machine": "q35",
        "bios": "ovmf",
        "scsihw": "virtio-scsi-single",
        "vga": "serial0",
        "kvm": 0,
        "tablet": 0,
        "acpi": 1,
        "tags": "debian;prod",
        "hotplug": "cpu,disk,memory,network,usb",
        "boot": "order=scsi0;net0",
        "cores": 2,
        "sockets": 2,
        "cpu": "host",
        "cpulimit": 1.5,
        "cpuunits": 1024,
        "affinity": "0-3",
        "numa": 1,
        "memory": 2048,
        "balloon": 1024,
        "shares": 1000,
        "startup": "order=2,up=30,down=60",
        "agent": "enabled=1,freeze-fs-on-backup=0,fstrim_cloned_disks=1,type=virtio",
        "efidisk0": "vmdata:1,efitype=4m,pre-enrolled-keys=1",
        "tpmstate0": "vmdata:vm-205-disk-2,version=v2.0",
        "scsi0": (
            "vmdata:0,backup=0,cache=none,discard=on,import-from=local:import/debian-13-genericcloud-amd64.qcow2,"
            "iothread=1,replicate=0,ro=0,ssd=1"
        ),
        "scsi1": "vmdata:vm-205-disk-1",
        "net0": (
            "virtio=BC:24:11:BB:F1:46,bridge=vmbr0,firewall=1,link_down=0,mtu=1500,queues=4,rate=12.5,tag=20,"
            "trunks=20;30"
        ),
        "net1": "virtio,bridge=vmbr1",
    }
    assert resize == Step("PUT", "nodes/pve/qemu/205/resize", {"disk": "scsi0", "size": "32G"}, "grow scsi0 to 32G")


def test_no_parameter_is_a_boolean():
    """``True == 1`` hides it in a dict comparison, but a step with a boolean is refused when it is applied."""
    (create, *_) = create_steps("pve", 205, canonicalize(parse(FULL_VM)))
    update_params = config_step(only(DEBIAN, cpu={**DEBIAN["cpu"], "numa": True})).params

    for params in (create.params, update_params):
        assert params["numa"] == 1
        assert [key for key, value in params.items() if isinstance(value, bool)] == []


def test_an_empty_hotplug_and_empty_lists_when_creating():
    params = create_steps("pve", 1, canon("hotplug = []\ntags = []\nboot_order = []\n"))[0].params

    assert params["hotplug"] == "0"
    assert "tags" not in params and "boot" not in params


def test_an_image_disk_without_a_size_is_not_grown():
    desired = canon('disk "scsi1" {\n  storage = "vmdata"\n  import_from = "local:import/x.qcow2"\n}\n')

    steps = create_steps("pve", 9, desired)

    assert [step.method for step in steps] == ["POST"]


# --- updating --------------------------------------------------------------------------


def update(desired: dict[str, Any], state: dict[str, Any] | None = None, **options: Any) -> list[Step]:
    state = STATE if state is None else state
    wanted = complete_with_defaults(desired, state)
    changes = diff_config(wanted, state, existing=True)
    return update_steps("pve", 200, wanted, state, None, changes, api_digest="d1", **options)


def only(desired: dict[str, Any], **changes: Any) -> list[Step]:
    """The steps for the debian VM when ``desired`` (the sample, with ``changes``) is wanted."""
    return update({**DEBIAN, **changes})


def config_step(steps: list[Step]) -> Step:
    (step,) = [step for step in steps if step.path.endswith("/config")]
    return step


def test_a_vm_that_matches_needs_no_steps():
    assert only(DEBIAN) == []


def test_scalars_are_set_or_removed():
    step = config_step(
        only(
            DEBIAN,
            description="",
            protection=True,
            machine=None,
            tablet=False,
            vga="qxl",
            tags=[],
            hotplug=["disk"],
            ostype="win11",
        )
    )

    assert step.method == "PUT"
    assert step.params == {
        "protection": 1,
        "tablet": 0,
        "vga": "qxl",
        "hotplug": "disk",
        "ostype": "win11",
        "delete": "description,machine,tags",
        "digest": "d1",
    }
    assert step.description == "update the configuration"


def test_the_boot_order_is_set_or_removed():
    assert config_step(only(DEBIAN, boot_order=["net0", "scsi0"])).params["boot"] == "order=net0;scsi0"
    assert config_step(only(DEBIAN, boot_order=None)).params["delete"] == "boot"
    assert config_step(only(DEBIAN, hotplug=[])).params["hotplug"] == "0"


def test_cpu_and_memory_options():
    step = config_step(
        only(
            DEBIAN,
            cpu={"cores": 4, "type": "x86-64-v2-AES", "units": None, "limit": 2},
            memory={"dedicated": 1024, "minimum": 512, "shares": 100},
        )
    )

    assert step.params == {
        "cores": 4,
        "cpu": "x86-64-v2-AES",
        "cpulimit": 2,
        "memory": 1024,
        "balloon": 512,
        "shares": 100,
        "digest": "d1",
    }


def test_a_balloon_that_is_left_out_is_removed():
    state = config_from_api({**DEBIAN_CONFIG, "balloon": 1024})[0]

    step = config_step(update({**DEBIAN, "memory": {"dedicated": 2048}}, state))

    assert step.params == {"delete": "balloon", "digest": "d1"}


def test_startup_and_agent_keep_what_the_vm_has():
    state = config_from_api({**DEBIAN_CONFIG, "startup": "order=1,up=5", "agent": "enabled=1,type=isa"})[0]
    desired = {**DEBIAN, "startup": {"down": 9}, "agent": {"enabled": True, "fstrim_cloned_disks": True}}

    params = config_step(update(desired, state)).params

    assert params["startup"] == "down=9"  # the file is the whole truth: order and up are removed
    assert params["agent"] == "enabled=1,fstrim_cloned_disks=1,type=virtio"  # the type is reset to the default


def test_an_empty_startup_is_removed():
    state = config_from_api({**DEBIAN_CONFIG, "startup": "order=1"})[0]

    assert config_step(update({**DEBIAN, "startup": {}}, state)).params["delete"] == "startup"


def test_a_new_efi_disk_or_tpm_is_created_with_a_task():
    state = config_from_api({k: v for k, v in DEBIAN_CONFIG.items() if k != "efidisk0"})[0]
    desired = {**DEBIAN, "tpm": {"storage": "vmdata", "version": "v2.0"}}

    step = config_step(update(desired, state))

    assert step.method == "POST"  # allocating a disk is a task
    assert step.params["efidisk0"] == "vmdata:1,efitype=4m,pre-enrolled-keys=1"
    assert step.params["tpmstate0"] == "vmdata:1,version=v2.0"


def test_an_efi_disk_that_exists_is_never_written():
    steps = only(DEBIAN, efi_disk={"storage": "vmdata", "type": "2m", "pre_enrolled_keys": True})

    assert steps == []  # the plan fails its check instead


def test_a_new_disk_is_allocated_and_an_image_is_grown():
    disks = {
        **DEBIAN["disks"],
        "scsi1": {"storage": "vmdata", "size": "4G"},
        "scsi2": {"storage": "vmdata", "import_from": "local:import/x.qcow2", "size": "20G"},
        "scsi3": {"storage": "vmdata", "import_from": "local:import/y.qcow2"},
    }

    steps = only(DEBIAN, disks=disks)

    config = config_step(steps)
    assert config.method == "POST"
    assert config.params["scsi1"] == "vmdata:4"
    assert config.params["scsi2"] == "vmdata:0,import-from=local:import/x.qcow2"
    assert config.params["scsi3"] == "vmdata:0,import-from=local:import/y.qcow2"
    assert [step.params for step in steps if step.path.endswith("/resize")] == [{"disk": "scsi2", "size": "20G"}]


def test_a_disk_grows_by_a_resize_and_its_options_are_rewritten():
    disks = {"scsi0": {"storage": "vmdata", "size": "64G", "discard": False, "cache": "none", "iothread": True}}

    steps = only(DEBIAN, disks=disks)

    assert config_step(steps).params["scsi0"] == (
        "vmdata:vm-200-disk-1,cache=none,discard=ignore,iothread=1,size=32G"
    )  # the size of the volume stays: it is the resize that grows it
    assert steps[-1] == Step("PUT", "nodes/pve/qemu/200/resize", {"disk": "scsi0", "size": "64G"}, "grow scsi0 to 64G")
    assert config_step(steps).method == "PUT"


def test_a_disk_that_is_removed_is_detached():
    step = config_step(only(DEBIAN, disks={}))

    assert step.params == {"delete": "scsi0", "digest": "d1"}


def test_network_cards_are_written_whole_or_removed():
    state = config_from_api({**DEBIAN_CONFIG, "net1": "virtio=BC:24:11:AA:BB:02,bridge=vmbr1"})[0]
    networks = {"net0": {"bridge": "vmbr1", "firewall": False}, "net2": {"bridge": "vmbr0", "model": "e1000"}}

    step = config_step(update({**DEBIAN, "networks": networks}, state))

    assert step.params["net0"] == "virtio=BC:24:11:AA:BB:01,bridge=vmbr1,firewall=0"  # the MAC stays
    assert step.params["net2"] == "e1000,bridge=vmbr0"
    assert step.params["delete"] == "net1"


def test_the_firewall_is_updated_through_the_vms_path():
    firewall = {**DEBIAN["firewall"], "options": {"enable": False}}

    steps = only(DEBIAN, firewall=firewall)

    assert [(step.method, step.path) for step in steps][:1] == [("PUT", "nodes/pve/qemu/200/firewall/options")]
    assert steps[0].params == {"enable": 0}


def test_no_digest_is_sent_without_one():
    wanted = complete_with_defaults({**DEBIAN, "protection": True}, STATE)
    changes = diff_config(wanted, STATE, existing=True)

    (step,) = update_steps("pve", 200, wanted, STATE, None, changes, api_digest=None)

    assert step.params == {"protection": 1}


# --- what a step of a diff file may contain --------------------------------------------


def step(method: str, path: str, **params: Any) -> Step:
    return Step(method, path, params, "x")


@pytest.mark.parametrize(
    "candidate",
    [
        step("POST", "nodes/pve/qemu", vmid=200, name="x", scsi0="vmdata:8", net0="virtio,bridge=vmbr0", pool="p"),
        step("POST", "nodes/pve/qemu", vmid=200, efidisk0="vmdata:1", tpmstate0="vmdata:1"),
        step("PUT", "nodes/pve/qemu/200/config", memory=1024, delete="scsi1,net1,boot", digest="d", scsi0="a:b"),
        step("POST", "nodes/pve/qemu/200/config", scsi1="vmdata:1", digest="d"),
        step("PUT", "nodes/pve/qemu/200/resize", disk="scsi0", size="32G"),
        step("PUT", "nodes/pve/qemu/200/firewall/options", enable=1),
        step("POST", "nodes/pve/qemu/200/firewall/rules", type="in", action="ACCEPT"),
    ],
)
def test_the_steps_this_tool_makes_are_allowed(candidate):
    assert step_problem(candidate, "pve", 200) is None


@pytest.mark.parametrize(
    ("candidate", "problem"),
    [
        (step("POST", "nodes/pve/lxc", vmid=200), "unexpected API path 'nodes/pve/lxc'"),
        (step("POST", "nodes/other/qemu", vmid=200), "unexpected API path 'nodes/other/qemu'"),
        (step("PUT", "nodes/pve/qemu/201/config", memory=1), "unexpected API path 'nodes/pve/qemu/201/config'"),
        (step("PUT", "nodes/pve/qemu/200/../201/config", memory=1), "unexpected API path"),
        (step("DELETE", "nodes/pve/qemu/200/config"), "unexpected API path 'nodes/pve/qemu/200/config' for DELETE"),
        (step("PUT", "nodes/pve/qemu/200/agent/exec", command="x"), "for PUT"),
        (step("PUT", "nodes/pve/qemu/200/config", args="-x"), "unexpected parameter 'args'"),
        (step("PUT", "nodes/pve/qemu/200/config", hostpci0="x"), "unexpected parameter 'hostpci0'"),
        (step("PUT", "nodes/pve/qemu/200/config", memory=True), "must be text or a number"),
        (step("PUT", "nodes/pve/qemu/200/config", memory={"env": "X"}), "must be text or a number"),
        (step("PUT", "nodes/pve/qemu/200/config", delete="args"), "unexpected option 'args' to delete"),
        (step("PUT", "nodes/pve/qemu/200/config", delete="digest"), "unexpected option 'digest' to delete"),
        (step("PUT", "nodes/pve/qemu/200/resize", disk="efidisk0", size="1G"), "unexpected disk 'efidisk0'"),
        (
            step("PUT", "nodes/pve/qemu/200/resize", disk="scsi0", size="1G", digest="x"),
            "unexpected parameter 'digest'",
        ),
        (step("PUT", "nodes/pve/qemu/200/config", cipassword="x"), "unexpected parameter 'cipassword'"),
    ],
)
def test_other_steps_are_refused(candidate, problem):
    assert problem in str(step_problem(candidate, "pve", 200))


def test_a_disk_that_moves_or_is_replaced_changes_nothing_in_the_steps():
    """The check refuses it; the steps do not try."""
    moved = {**DEBIAN, "disks": {**DEBIAN["disks"], "scsi0": {**DEBIAN["disks"]["scsi0"], "storage": "isos"}}}

    assert update(moved) == []
