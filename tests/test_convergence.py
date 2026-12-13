"""After an apply, planning again finds nothing left (the convergence promise), against a node that keeps state."""

from pathlib import Path
from typing import Any

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeShell, alma_responses, alma_shell, debian_responses
from hcl_helpers import parse
from plan_samples import NOW
from proxmox.apply import apply_plan
from proxmox.ct import load_ct_config
from proxmox.ct_state import PveReader
from proxmox.guest_types import VM_TYPE
from proxmox.plan import build_plan
from proxmox.tasks import Timing
from proxmox.vm import load_vm_config
from samples import ALMALINUX_SAMPLE, FULL_CT, FULL_VM
from stateful_pve import StatefulApi, full_node_responses

SAMPLE = Path(ALMALINUX_SAMPLE).read_text(encoding="utf-8")

# (name, old text of the sample, new text): each changes one thing of the live CT
CHANGES = [
    ("memory", "dedicated = 512", "dedicated = 1024"),
    ("swap", "swap      = 128", "swap      = 0"),
    ("cores", "cores = 1", "cores = 2"),
    ("description", "## Some AlmaLinux CT", "## Another text"),
    ("onboot", "start_on_boot = true", "start_on_boot = false"),
    ("nesting", "nesting = true", "nesting = false"),
    ("search domain", 'domain = "infra.example.com"', 'domain = "lan.example.org"'),
    ("bridge", 'bridge   = "vmbr1"', 'bridge   = "vmbr0"'),
    ("mount point size", 'size          = "1G"', 'size          = "2G"'),
    ("root disk size", 'size          = "8G"', 'size          = "16G"'),
    ("tags", 'hostname      = "alma"', 'hostname      = "alma"\ntags = ["web", "prod"]'),
    ("nameserver", 'domain = "infra.example.com"', 'domain = "infra.example.com"\n  servers = ["192.0.2.53"]'),
]


def plan_against(api: StatefulApi, text: str):
    return build_plan(
        parse(text),
        PveReader(api, alma_shell()),
        config_path="tests/ct/almalinux.hcl",
        config_sha256="sha256-of-the-file",
        confirm=lambda guest: True,
        now=NOW,
    )


def apply_to(api: StatefulApi, plan) -> Any:
    return apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda guest: True,
        progress=lambda text: None,
        timing=Timing(sleep=lambda seconds: None),
        shell=alma_shell(),
    )


@pytest.mark.parametrize(("name", "old", "new"), CHANGES, ids=[change[0] for change in CHANGES])
def test_planning_after_an_apply_finds_nothing_left(name, old, new):
    assert old in SAMPLE, name
    api = StatefulApi(alma_responses())
    plan = plan_against(api, SAMPLE.replace(old, new, 1))
    assert plan.changes, f"{name}: the change was not seen"

    result = apply_to(api, plan)

    assert result.remaining == [] and api.writes, name
    again = plan_against(api, SAMPLE.replace(old, new, 1))
    assert again.changes == [] and again.steps == [], name


def test_the_node_refuses_a_write_with_a_stale_digest():
    api = StatefulApi(alma_responses())
    config = api.responses["nodes/pve/lxc/100/config"]

    api("nodes/pve/lxc/100/config").put(memory=1024, digest=config["digest"])  # the lock is taken
    assert config["memory"] == 1024

    with pytest.raises(ResourceException, match="modified configuration"):
        api("nodes/pve/lxc/100/config").put(memory=2048, digest="cfg-digest-1")  # the one from before
    assert config["memory"] == 1024


def test_a_delete_list_removes_options_and_a_resize_of_a_missing_disk_fails():
    api = StatefulApi(alma_responses())
    config = api.responses["nodes/pve/lxc/100/config"]

    api("nodes/pve/lxc/100/config").put(delete="swap,searchdomain")

    assert "swap" not in config and "searchdomain" not in config
    with pytest.raises(ResourceException, match="no such disk"):
        api("nodes/pve/lxc/100/resize").put(disk="mp9", size="+1G")


DEBIAN_TEXT = (Path(__file__).parent / "vm" / "debian.hcl").read_text(encoding="utf-8")

VM_CHANGES = [
    ("memory", "dedicated = 2048", "dedicated = 4096"),
    ("cores", "cores = 2", "cores = 4"),
    ("description", "Debian lab VM", "Another text"),
    ("tags", '["lab", "debian"]', '["lab", "prod"]'),
    ("onboot", "start_on_boot   = true", "start_on_boot   = false"),
    ("disk size", 'size     = "32G"', 'size     = "64G"'),
]


def plan_vm_against(api: StatefulApi, text: str):
    path = Path("vm.hcl")
    path.write_text(text, encoding="utf-8")
    return build_plan(
        load_vm_config(path),
        PveReader(api),
        config_path="vm.hcl",
        config_sha256="sha256-of-the-file",
        confirm=lambda guest: True,
        now=NOW,
        guest_type=VM_TYPE,
    )


@pytest.mark.parametrize(("name", "old", "new"), VM_CHANGES, ids=[change[0] for change in VM_CHANGES])
def test_planning_a_vm_after_an_apply_finds_nothing_left(name, old, new):
    assert old in DEBIAN_TEXT, name
    text = DEBIAN_TEXT.replace(old, new, 1)
    api = StatefulApi(debian_responses())
    plan = plan_vm_against(api, text)
    assert plan.changes, f"{name}: the change was not seen"

    result = apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda guest: True,
        progress=lambda text: None,
        timing=Timing(sleep=lambda seconds: None),
    )

    assert result.remaining == [] and api.writes, name
    again = plan_vm_against(api, text)
    assert again.changes == [] and again.steps == [], name


@pytest.mark.parametrize(
    ("path", "params"),
    [
        ("nodes/pve/lxc/100/config", {"memry": 1024}),  # a misspelt name
        ("nodes/pve/lxc/100/config", {"delete": "swap,sockets"}),  # sockets is a VM option
        ("nodes/pve/qemu/200/config", {"hostname": "x"}),  # hostname is a CT option
        ("nodes/pve/lxc/100/resize", {"disk": "rootfs", "size": "+1G", "extra": 1}),
    ],
)
def test_the_node_refuses_a_parameter_the_api_does_not_define(path, params):
    api = StatefulApi({**alma_responses(), **debian_responses()})

    with pytest.raises(ResourceException, match=r"not defined in schema|not an option of this call"):
        api(path).put(**params)

    assert api.responses["nodes/pve/lxc/100/config"]["memory"] == 512


def test_the_parameters_of_the_other_kind_are_accepted_where_they_exist():
    api = StatefulApi({**alma_responses(), **debian_responses()})

    api("nodes/pve/qemu/200/config").put(sockets=2, scsi1="vmdata:8", delete="tablet")
    api("nodes/pve/lxc/100/config").put(unused0="ct:subvol-100-disk-9", nameserver="192.0.2.1")


# --- creating a guest with every option, and then changing it into another --------------


def created_ct(api: StatefulApi, shell: FakeShell, text: str):
    path = Path("ct.hcl")
    path.write_text(text, encoding="utf-8")
    return build_plan(
        load_ct_config(path),
        PveReader(api, shell),
        config_path="ct.hcl",
        config_sha256="sha256-of-the-file",
        confirm=lambda guest: True,
        now=NOW,
    )


def apply_with(api: StatefulApi, plan, shell: FakeShell | None = None):
    return apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda guest: True,
        progress=lambda text: None,
        timing=Timing(sleep=lambda seconds: None),
        shell=shell,
    )


def test_a_ct_with_every_option_is_created_and_nothing_is_left_to_change():
    shell = FakeShell()
    api = StatefulApi(full_node_responses(), shell=shell)
    plan = created_ct(api, shell, FULL_CT)
    assert plan.ok, [check.detail for check in plan.failed_checks]

    result = apply_with(api, plan, shell)

    assert result.remaining == []
    assert {step.method for step in plan.steps} >= {"POST", "PUT", "SSH"}  # create, firewall and raw options
    again = created_ct(api, shell, FULL_CT)
    assert again.changes == [] and again.steps == []


def test_a_ct_with_every_option_can_be_changed_into_a_minimal_one():
    shell = FakeShell()
    api = StatefulApi(full_node_responses(), shell=shell)
    apply_with(api, created_ct(api, shell, FULL_CT), shell)
    minimal = FULL_CT.split("\n", 1)[0]  # the file's first line is the hostname, which names the CT
    assert minimal.startswith("hostname")
    text = minimal + '\nvmid = 205\nrootfs {\n  storage = "local-lvm"\n  size = "8G"\n}\n'

    plan = created_ct(api, shell, text)
    assert plan.changes, "every option is reset"
    result = apply_with(api, plan, shell)

    assert result.remaining == []
    again = created_ct(api, shell, text)
    assert again.changes == [] and again.steps == []


def vm_plan(api: StatefulApi, text: str):
    path = Path("vm.hcl")
    path.write_text(text, encoding="utf-8")
    return build_plan(
        load_vm_config(path),
        PveReader(api),
        config_path="vm.hcl",
        config_sha256="sha256-of-the-file",
        confirm=lambda guest: True,
        now=NOW,
        guest_type=VM_TYPE,
    )


def test_a_vm_with_every_option_is_created_and_nothing_is_left_to_change():
    api = StatefulApi(full_node_responses())
    plan = vm_plan(api, FULL_VM)
    assert plan.ok, [check.detail for check in plan.failed_checks]

    result = apply_with(api, plan)

    assert result.remaining == []
    again = vm_plan(api, FULL_VM)
    assert again.changes == [] and again.steps == []


def test_a_vm_with_every_option_can_be_changed_into_a_minimal_one():
    api = StatefulApi(full_node_responses())
    apply_with(api, vm_plan(api, FULL_VM))
    text = 'name = "full"\nvmid = 205\n'

    plan = vm_plan(api, text)
    assert plan.changes, "every option is reset"
    result = apply_with(api, plan)

    assert result.remaining == []
    again = vm_plan(api, text)
    assert again.changes == [] and again.steps == []


FULL_CT_CHANGES = [
    ("firewall option", 'policy_in     = "DROP"', 'policy_in     = "ACCEPT"'),
    ("firewall option removed", "  dhcp          = true\n", ""),
    ("alias", 'cidr    = "192.0.2.0/24"', 'cidr    = "198.51.100.0/24"'),
    ("alias comment", 'comment = "LAN"', 'comment = "office"'),
    ("ipset comment", 'comment = "trusted hosts"', 'comment = "friends"'),
    ("ipset entry", 'cidr = "192.0.2.1"', 'cidr = "192.0.2.77"'),
    ("rule changed", 'dport     = "80,443"', 'dport     = "8080"'),
    ("rule comment removed", '    comment   = "web"\n', ""),
    ("rule enabled", "enable  = false", "enable  = true"),
    ("rule action", 'action    = "ACCEPT"\n    proto     = "icmp"', 'action    = "DROP"\n    proto     = "icmp"'),
    ("rule removed", '  rule {\n    type  = "out"\n    action = "ACCEPT"\n    macro = "DNS"\n  }\n\n', ""),
    ("raw option", 'devices_deny  = ["b *:* m"]', 'devices_deny  = ["b *:* rm"]'),
    ("raw option removed", '    devices_allow = ["c 10:200 rwm", "c 226:128 rw"]\n', ""),
    ("device added", 'devices = ["/dev/net/tun"]', 'devices = ["/dev/net/tun", "/dev/kvm"]'),
    ("device removed", 'devices = ["/dev/net/tun"]', "devices = []"),
]


@pytest.mark.parametrize(("name", "old", "new"), FULL_CT_CHANGES, ids=[c[0] for c in FULL_CT_CHANGES])
def test_one_change_to_a_ct_with_every_option_converges(name, old, new):
    assert old in FULL_CT, name
    shell = FakeShell()
    api = StatefulApi(full_node_responses(), shell=shell)
    apply_with(api, created_ct(api, shell, FULL_CT), shell)
    text = FULL_CT.replace(old, new, 1)

    plan = created_ct(api, shell, text)
    assert plan.changes, f"{name}: the change was not seen"
    result = apply_with(api, plan, shell)

    assert result.remaining == [], name
    again = created_ct(api, shell, text)
    assert again.changes == [] and again.steps == [], name


FULL_VM_CHANGES = [change for change in FULL_CT_CHANGES[:11] if change[1] in FULL_VM] + [
    ("memory", "dedicated = 2048", "dedicated = 4096"),
    ("cores", "cores    = 2", "cores    = 4"),
    ("tags", 'tags            = ["prod", "debian"]', 'tags            = ["prod"]'),
    ("disk option", "discard     = true", "discard     = false"),
]


@pytest.mark.parametrize(("name", "old", "new"), FULL_VM_CHANGES, ids=[c[0] for c in FULL_VM_CHANGES])
def test_one_change_to_a_vm_with_every_option_converges(name, old, new):
    assert old in FULL_VM, name
    api = StatefulApi(full_node_responses())
    apply_with(api, vm_plan(api, FULL_VM))
    text = FULL_VM.replace(old, new, 1)

    plan = vm_plan(api, text)
    assert plan.changes, f"{name}: the change was not seen"
    result = apply_with(api, plan)

    assert result.remaining == [], name
    again = vm_plan(api, text)
    assert again.changes == [] and again.steps == [], name
