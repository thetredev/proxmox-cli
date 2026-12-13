"""The ``proxmox vm`` commands, against the fake node."""

import json
import re
from pathlib import Path

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeApi, alma_shell, debian_responses, vm_node_responses
from proxmox import cli
from proxmox.cli import commands
from proxmox.cli.parser import build_parser, parse_arguments
from proxmox.planfile import read_plan
from samples import DEBIAN_SAMPLE

UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:qmcreate:200:root@pam:"
GONE = ResourceException(500, "Internal Server Error", "Configuration file 'nodes/pve/qemu/200.conf' does not exist")
DEBIAN = str(DEBIAN_SAMPLE)
MINIMAL = str(DEBIAN_SAMPLE.with_name("minimal.hcl"))


@pytest.fixture
def pve(monkeypatch, pve_env):
    def use(responses, **options) -> FakeApi:
        api = FakeApi(responses, **options)
        monkeypatch.setattr(commands, "create_client", lambda config: api)
        monkeypatch.setattr(commands, "create_shell", lambda config: alma_shell())
        return api

    return use


def new_vm_node() -> dict:
    """A node without VMs: creating one makes it appear."""
    responses = vm_node_responses()
    responses["cluster/nextid"] = "200"
    responses["POST nodes/pve/qemu"] = UPID
    responses[f"nodes/pve/tasks/{UPID}/status"] = {"status": "stopped", "exitstatus": "OK"}
    return responses


def edited(tmp_path: Path, old: str, new: str) -> str:
    path = tmp_path / "edited.hcl"
    path.write_text(Path(DEBIAN).read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
    return str(path)


# --- validate --------------------------------------------------------------------------


def test_validate_reads_a_vm_file_offline(capsys):
    assert cli.main(["vm", "validate", DEBIAN]) == 0
    assert "is valid" in capsys.readouterr().err


def test_validate_prints_the_canonical_form_as_json(capsys):
    assert cli.main(["vm", "validate", DEBIAN, "--json"]) == 0

    data = json.loads(capsys.readouterr().out)
    assert data["name"] == "debian"
    assert data["memory"] == [{"dedicated": 2048}]


def test_validate_refuses_a_ct_file(capsys, tmp_path):
    path = tmp_path / "ct.hcl"
    path.write_text('hostname = "alma"\n', encoding="utf-8")

    assert cli.main(["vm", "validate", str(path)]) == 1
    assert "error:" in capsys.readouterr().err


# --- plan ------------------------------------------------------------------------------


def test_plan_of_a_vm_that_matches_has_no_changes(pve, capsys):
    api = pve(debian_responses())

    assert cli.main(["vm", "plan", DEBIAN]) == 0

    out = capsys.readouterr().out
    assert "VM 200 - debian" in out
    assert "matches the configuration" in out
    assert {method for method, _, _ in api.requests} == {"GET"}


def test_plan_shows_a_change_of_an_existing_vm(pve, tmp_path, capsys):
    pve(debian_responses())

    assert cli.main(["vm", "plan", edited(tmp_path, "dedicated = 2048", "dedicated = 4096")]) == 0

    out = capsys.readouterr().out
    assert "~ memory.dedicated: 2048 -> 4096" in out
    assert "Plan: 1 change(s) to apply." in out


def test_plan_of_a_new_vm(pve, capsys):
    api = pve(new_vm_node())

    assert cli.main(["vm", "plan", MINIMAL]) == 0

    assert "VM" in capsys.readouterr().out
    assert {method for method, _, _ in api.requests} == {"GET"}


def test_plan_without_a_source_for_a_disk_is_an_error(pve, tmp_path, capsys):
    pve(new_vm_node())
    path = tmp_path / "vm.hcl"
    path.write_text('name = "x"\ndisk "scsi0" {\n  size = "1G"\n}\n', encoding="utf-8")

    assert cli.main(["vm", "plan", str(path)]) == 1
    assert "disk[scsi0].storage" in capsys.readouterr().err


# --- apply -----------------------------------------------------------------------------


def test_a_new_vm_is_created_from_a_stored_diff_file(pve, tmp_path, capsys):
    responses = new_vm_node()

    def after_write(method, path, params):
        if method == "POST" and path == "nodes/pve/qemu":
            debian = debian_responses()
            responses.update(debian)

    api = pve(responses, on_write=after_write)
    plan_file = str(tmp_path / "plan.bin")

    assert cli.main(["vm", "plan", DEBIAN, "-o", plan_file, "--yes"]) == 0
    assert read_plan(Path(plan_file), None, trust=True, kind="qemu").kind == "qemu"
    assert cli.main(["vm", "apply", plan_file, "--yes", "--snapshots", "off"]) == 0

    method, path, params = api.writes[0]
    assert (method, path) == ("POST", "nodes/pve/qemu")
    assert params["vmid"] == 200
    assert params["name"] == "debian"
    assert "VM" in capsys.readouterr().err


def test_an_existing_vm_is_updated_in_place(pve, tmp_path):
    responses = debian_responses()

    def after_write(method, path, params):
        if method == "PUT":
            responses["nodes/pve/qemu/200/config"]["memory"] = str(params["memory"])
            responses["nodes/pve/qemu/200/config"]["digest"] = "new"

    api = pve(responses, on_write=after_write)

    assert cli.main(["vm", "apply", edited(tmp_path, "dedicated = 2048", "dedicated = 4096"), "--plan", "-y"]) == 0

    method, path, params = api.writes[-1]
    assert (method, path) == ("PUT", "nodes/pve/qemu/200/config")
    assert params["memory"] == 4096


def test_a_stored_diff_file_can_be_shown_again(pve, tmp_path, capsys):
    pve(debian_responses())
    plan_file = str(tmp_path / "plan.bin")
    assert (
        cli.main(["vm", "plan", edited(tmp_path, "dedicated = 2048", "dedicated = 1024"), "-o", plan_file, "-y"]) == 0
    )
    capsys.readouterr()

    assert cli.main(["vm", "diff", plan_file]) == 0

    assert "~ memory.dedicated: 2048 -> 1024" in capsys.readouterr().out


def test_a_ct_command_refuses_a_vm_diff_file_and_the_other_way_round(pve, tmp_path, capsys):
    pve(debian_responses())
    plan_file = str(tmp_path / "plan.bin")
    assert (
        cli.main(["vm", "plan", edited(tmp_path, "dedicated = 2048", "dedicated = 1024"), "-o", plan_file, "-y"]) == 0
    )
    capsys.readouterr()

    assert cli.main(["ct", "diff", plan_file]) == 1
    assert "error:" in capsys.readouterr().err


# --- destroy ---------------------------------------------------------------------------


def destroyable(pve):
    responses = debian_responses()
    responses["cluster/resources"][0]["status"] = "stopped"
    responses["nodes/pve/qemu/200/status/current"] = {"status": "stopped"}
    responses["DELETE nodes/pve/qemu/200"] = UPID
    responses[f"nodes/pve/tasks/{UPID}/status"] = {"status": "stopped", "exitstatus": "OK"}

    def after_write(method, path, params):
        if method == "DELETE":
            responses["cluster/resources"] = []
            responses["nodes/pve/qemu/200/status/current"] = GONE

    return pve(responses, on_write=after_write)


def test_destroy_by_id_names_the_disks(pve, capsys):
    api = destroyable(pve)

    assert cli.main(["vm", "destroy", "--id", "200", "--force"]) == 0

    err = capsys.readouterr().err
    assert "VM 200 - debian on node pve (stopped) will be DESTROYED." in err
    for line in ("  efidisk0: vmdata:vm-200-disk-0", "  scsi0: vmdata:vm-200-disk-1"):
        assert line in err.splitlines()
    assert api.writes[0][:2] == ("DELETE", "nodes/pve/qemu/200")


def test_destroy_by_host_name_and_by_file(pve):
    for argv in (["--hostname", "debian"], ["-h", "debian"], [DEBIAN]):
        api = destroyable(pve)
        assert cli.main(["vm", "destroy", *argv, "--force"]) == 0
        assert api.writes[0][:2] == ("DELETE", "nodes/pve/qemu/200")


# --- the command line ------------------------------------------------------------------


def test_every_vm_parser_lists_help_and_the_ct_only_options_are_absent():
    parser = build_parser()
    help_text = parser.format_help()
    assert "vm" in help_text
    with pytest.raises(SystemExit) as raised:
        cli.main(["vm", "apply", "x", "--bootstrap"])
    assert raised.value.code == 2  # argparse: an unknown option


# --- list, show, import ----------------------------------------------------------------


def test_list_names_only_the_vms(pve, capsys):
    responses = debian_responses()
    responses["cluster/resources"].append({"type": "lxc", "vmid": 100, "name": "alma", "node": "pve"})
    pve(responses)

    assert cli.main(["vm", "list"]) == 0
    out = capsys.readouterr().out
    assert "debian" in out and "alma" not in out

    assert cli.main(["vm", "list", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == [{"id": 200, "name": "debian", "status": "running", "node": "pve"}]


def test_list_without_vms_says_so(pve, capsys):
    pve(vm_node_responses())

    assert cli.main(["vm", "list"]) == 0

    assert "No virtual machines." in capsys.readouterr().err


def test_a_shown_vm_plans_to_no_changes(pve, tmp_path, capsys):
    pve(debian_responses())

    assert cli.main(["vm", "show", "debian"]) == 0
    text = capsys.readouterr().out
    assert 'name            = "debian"' in text and "`proxmox vm show` / `vm import`" in text
    path = tmp_path / "shown.hcl"
    path.write_text(text, encoding="utf-8")

    assert cli.main(["vm", "plan", str(path)]) == 0
    assert "matches the configuration" in capsys.readouterr().out


def test_show_by_id_with_unique_and_defaults_leaves_out_the_mac_and_the_volume(pve, capsys):
    pve(debian_responses())

    assert cli.main(["vm", "show", "200", "-ud"]) == 0

    out = capsys.readouterr().out
    assert "mac_address" not in out and "vmdata:vm-200-disk-1" not in out
    assert re.search(r'storage\s+= "vmdata"', out) and "tablet" in out


def test_show_without_the_right_to_see_the_firewall_warns(pve, capsys):
    responses = debian_responses()
    responses["nodes/pve/qemu/200/firewall/options"] = ResourceException(403, "Forbidden", "no VM.Audit")
    pve(responses)

    assert cli.main(["vm", "show", "200"]) == 0

    captured = capsys.readouterr()
    assert "the firewall could not be read" in captured.err
    assert "firewall {" not in captured.out


def test_import_writes_a_file_and_never_overwrites_it(pve, tmp_path, capsys):
    pve(debian_responses())
    target = tmp_path / "out.hcl"

    assert cli.main(["vm", "import", "200", "-o", str(target)]) == 0
    assert 'name            = "debian"' in target.read_text(encoding="utf-8")
    assert "proxmox vm validate" in capsys.readouterr().err
    assert cli.main(["vm", "import", "200", "-o", str(target)]) == 1
    assert "already exists" in capsys.readouterr().err

    assert cli.main(["vm", "import", "debian"]) == 0
    assert (tmp_path / "debian.hcl").exists()


def test_a_ct_is_not_a_vm_for_show(pve, capsys):
    responses = debian_responses()
    responses["cluster/resources"].append({"type": "lxc", "vmid": 100, "name": "alma", "node": "pve"})
    pve(responses)

    assert cli.main(["vm", "show", "100"]) == 1
    assert "belongs to a container" in capsys.readouterr().err
    assert cli.main(["vm", "show", "nothing"]) == 1
    assert "no VM is named 'nothing'" in capsys.readouterr().err


# --- power -----------------------------------------------------------------------------


def power_node(status: str):
    """VM 200 whose power tasks end at once and change its state."""
    responses = debian_responses()
    responses["cluster/resources"][0]["status"] = status
    base = "nodes/pve/qemu/200"
    state = {"now": status}
    responses[f"{base}/status/current"] = lambda **_: {"status": state["now"]}
    for action in ("start", "shutdown", "stop", "reboot"):
        responses[f"POST {base}/status/{action}"] = UPID
    responses[f"nodes/pve/tasks/{UPID}/status"] = {"status": "stopped", "exitstatus": "OK"}

    def written(method, path, params):
        if "/snapshot" in path:
            return
        action = path.rsplit("/", 1)[1]
        state["now"] = "stopped" if action in ("shutdown", "stop") else "running"
        responses["cluster/resources"][0]["status"] = state["now"]

    return responses, written


@pytest.mark.parametrize(
    ("action", "before", "path"),
    [("start", "stopped", "start"), ("shutdown", "running", "shutdown"), ("stop", "running", "stop")],
)
def test_the_power_commands_work_on_a_vm(pve, capsys, action, before, path):
    responses, written = power_node(before)
    api = pve(responses, on_write=written)

    assert cli.main(["vm", action, "200", "--snapshots", "off"]) == 0

    assert [(method, p) for method, p, _ in api.writes] == [("POST", f"nodes/pve/qemu/200/status/{path}")]
    assert "VM 200 - debian" in capsys.readouterr().err


def test_a_vm_restart_takes_a_timeout_and_a_snapshot(pve):
    responses, written = power_node("running")
    api = pve(responses, on_write=written)

    assert cli.main(["vm", "restart", "200", "--timeout", "30"]) == 0

    assert api.writes == [("POST", "nodes/pve/qemu/200/status/reboot", {"timeout": 30})]
    assert [method for method, _, _ in api.snapshot_writes] == ["POST", "DELETE"]
    assert all(path.startswith("nodes/pve/qemu/200/snapshot") for _, path, _ in api.snapshot_writes)


def test_a_restart_of_a_stopped_vm_names_the_vm_command(pve, capsys):
    responses, written = power_node("stopped")
    pve(responses, on_write=written)

    assert cli.main(["vm", "restart", "200", "--snapshots", "off"]) == 1

    assert "proxmox vm start 200" in capsys.readouterr().err


def test_the_ct_power_commands_refuse_a_vm(pve, capsys):
    responses, written = power_node("running")
    pve(responses, on_write=written)

    assert cli.main(["ct", "stop", "200", "--snapshots", "off"]) == 1
    assert "belongs to a virtual machine" in capsys.readouterr().err


# --- snapshots -------------------------------------------------------------------------

SNAP = "nodes/pve/qemu/200/snapshot"


def listed(*names):
    return [{"name": name, "snaptime": index} for index, name in enumerate(names, start=1)] + [{"name": "current"}]


def test_vm_snapshot_and_rollback(pve, capsys):
    responses = debian_responses()
    responses[SNAP] = listed("old", "new")
    api = pve(responses)

    assert cli.main(["vm", "snapshot", "debian", "-n", "before", "-m", "why"]) == 0
    assert api.snapshot_writes == [("POST", SNAP, {"snapname": "before", "description": "why"})]
    assert "proxmox vm rollback 200 -s before" in capsys.readouterr().err

    assert cli.main(["vm", "snapshot", "200"]) == 0
    assert api.snapshot_writes[-1][2]["description"] == "proxmox-cli: vm snapshot"

    assert cli.main(["vm", "rollback", "200", "--yes"]) == 0
    assert api.snapshot_writes[-1] == ("POST", f"{SNAP}/new/rollback", {})
    assert "VM 200 - debian is back at snapshot new" in capsys.readouterr().err


def test_a_vm_rollback_asks_with_the_vm_label(pve, capsys):
    responses = debian_responses()
    responses[SNAP] = listed("old")
    api = pve(responses)

    assert cli.main(["vm", "rollback", "200"]) == 1  # no terminal, no --yes

    assert "Roll VM 200 - debian back to snapshot old" in capsys.readouterr().err
    assert api.snapshot_writes == []


# --- the command line ------------------------------------------------------------------


def test_the_vm_commands_are_a_mirror_of_the_ct_ones():
    for argv in (["vm", "init", "-n", "x"], ["vm", "start", "200"], ["vm", "shutdown", "200", "--timeout", "5"]):
        assert parse_arguments(argv).kind == "qemu"


def test_vm_apply_takes_no_hcl_option(capsys):
    with pytest.raises(SystemExit):
        parse_arguments(["vm", "apply", "web.hcl", "--hcl", "hostname=web"])

    assert "unrecognized arguments: --hcl hostname=web" in capsys.readouterr().err


def test_a_disk_added_after_it_was_shown_stops_the_destroy(pve, capsys):
    api = destroyable(pve)
    config = api.responses["nodes/pve/qemu/200/config"]
    added = {**config, "scsi5": "vmdata:vm-200-disk-9,size=1G"}
    reads = iter([config, added])  # the listing sees the disks as shown; the read before DELETE sees a new one
    api.responses["nodes/pve/qemu/200/config"] = lambda **_: next(reads)

    assert cli.main(["vm", "destroy", "--id", "200", "--force"]) == 1

    assert (
        "the disks of VM 200 - debian changed after they were shown; nothing was destroyed" in capsys.readouterr().err
    )
    assert not [write for write in api.writes if write[0] == "DELETE"]
