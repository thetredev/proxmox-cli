"""``ct list``, ``ct show`` and ``ct import``: the live node as a table and as HCL2."""

import copy
import json
import re
from pathlib import Path

import pytest

from fake_pve import FakeApi, FakeShell, alma_responses, alma_shell, forbidden
from proxmox import cli
from proxmox.cli import commands
from proxmox.cli.parser import ct_reference, parse_arguments
from proxmox.ct import load_ct_config


@pytest.fixture
def node(monkeypatch, pve_env):
    """Make the CLI talk to a fake node; returns a function that sets what the node looks like."""

    def use(responses=None, *, shell: FakeShell | bool | None = True) -> FakeApi:
        api = FakeApi(alma_responses() if responses is None else responses)
        chosen = alma_shell() if shell is True else shell or None
        monkeypatch.setattr(commands, "create_client", lambda config: api)
        monkeypatch.setattr(commands, "create_shell", lambda config: chosen)
        return api

    return use


def resources(*items):
    return [
        {"type": type_, "vmid": vmid, "name": name, "node": "pve", "status": status}
        for type_, vmid, name, status in items
    ]


# --- the argument ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"), [("100", 100), ("alma", "alma"), ("42", "42"), ("123", 123), ("a-1", "a-1")]
)
def test_a_number_in_the_id_range_is_an_id(text, expected):
    assert ct_reference(text) == expected


@pytest.mark.parametrize("text", ["", "-x"])
def test_an_option_like_name_is_refused(text):
    import argparse

    with pytest.raises(argparse.ArgumentTypeError, match=r"not a CT ID or hostname"):
        ct_reference(text)


def test_the_commands_take_the_ct_and_the_file():
    assert parse_arguments(["ct", "show", "alma"]).guest == "alma"
    args = parse_arguments(["ct", "import", "-o", "x.hcl", "100"])
    assert (args.guest, args.output, args.run) == (100, Path("x.hcl"), "import")


# --- list --------------------------------------------------------------------------------------


def listing():
    responses = alma_responses()
    responses["cluster/resources"] = resources(
        ("lxc", 105, "web", "stopped"), ("qemu", 200, "vm", "running"), ("lxc", 100, "alma", "running")
    )
    return responses


def test_list_prints_the_containers_by_id(node, capsys):
    node(listing())
    assert cli.main(["ct", "list"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "ID   NAME  STATUS   NODE",
        "100  alma  running  pve",
        "105  web   stopped  pve",
    ]


def test_list_as_json(node, capsys):
    node(listing())
    assert cli.main(["ct", "list", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert [row["id"] for row in rows] == [100, 105]
    assert rows[0] == {"id": 100, "name": "alma", "status": "running", "node": "pve"}


def test_list_without_containers(node, capsys):
    responses = alma_responses()
    responses["cluster/resources"] = resources(("qemu", 200, "vm", "running"))
    node(responses)
    assert cli.main(["ct", "list"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and "No containers." in captured.err


def test_list_shows_a_nameless_guest(node, capsys):
    responses = alma_responses()
    responses["cluster/resources"] = [{"type": "lxc", "vmid": 101, "node": "pve"}]
    node(responses)
    assert cli.main(["ct", "list"]) == 0
    assert "101  -     -       pve" in capsys.readouterr().out


# --- show --------------------------------------------------------------------------------------


def test_show_prints_a_definition_that_validates(node, capsys, tmp_path):
    node()
    assert cli.main(["ct", "show", "100"]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("# CT 100 - alma on node pve")
    assert re.search(r'hostname\s+= "alma"', captured.out) and re.search(r"vmid\s+= 100", captured.out)
    file = tmp_path / "alma.hcl"
    file.write_text(captured.out, encoding="utf-8")
    assert load_ct_config(file)["vmid"] == 100
    assert captured.err == ""


def test_show_finds_a_ct_by_hostname(node, capsys):
    node()
    assert cli.main(["ct", "show", "alma"]) == 0
    assert re.search(r'hostname\s+= "alma"', capsys.readouterr().out)


@pytest.mark.parametrize(("reference", "message"), [("999", "does not exist"), ("nobody", "no CT is named")])
def test_show_of_an_unknown_ct_is_an_error(node, capsys, reference, message):
    node()
    assert cli.main(["ct", "show", reference]) == 1
    assert message in capsys.readouterr().err


def test_show_refuses_a_virtual_machine(node, capsys):
    responses = alma_responses()
    responses["cluster/resources"] = resources(("qemu", 200, "vm", "running"))
    node(responses)
    assert cli.main(["ct", "show", "200"]) == 1
    assert "virtual machine" in capsys.readouterr().err


def test_show_without_an_ssh_login_warns_about_lxc(node, capsys):
    node(shell=False)
    assert cli.main(["ct", "show", "100"]) == 0
    captured = capsys.readouterr()
    assert "raw lxc options are not in the definition" in captured.err
    assert "lxc {" not in captured.out


def test_show_with_ssh_has_the_lxc_options(node, capsys):
    node()
    assert cli.main(["ct", "show", "100"]) == 0
    assert 'devices_allow = ["c 10:200 rwm"]' in capsys.readouterr().out


def test_show_without_the_right_to_see_the_firewall_warns(node, capsys):
    responses = alma_responses()
    responses["nodes/pve/lxc/100/firewall/options"] = forbidden("/firewall/options")
    node(responses)
    assert cli.main(["ct", "show", "100"]) == 0
    captured = capsys.readouterr()
    assert "the firewall could not be read (403 Forbidden" in captured.err
    assert "firewall {" not in captured.out


def test_show_names_what_it_had_to_leave_out(node, capsys):
    responses = alma_responses()
    responses["nodes/pve/lxc/100/config"] = {
        **copy.deepcopy(responses["nodes/pve/lxc/100/config"]),
        "description": "a %{b}",
    }
    node(responses)
    assert cli.main(["ct", "show", "100"]) == 0
    captured = capsys.readouterr()
    assert "warning: left out of the definition: description:" in captured.err
    assert "#   description:" in captured.out


def shown(capsys, *options):
    assert cli.main(["ct", "show", "100", *options]) == 0
    return capsys.readouterr().out


def test_show_writes_mac_addresses_and_volumes_unless_unique(node, capsys):
    node()
    text = shown(capsys)
    assert "mac_address" in text and re.search(r"volume\s+= ", text)
    assert "--unique leaves them out" in text
    unique = shown(capsys, "--unique")
    assert "mac_address" not in unique and not re.search(r"volume\s+= ", unique)
    assert re.search(r"storage\s+= ", unique) and "Options at their Proxmox default are left out" in unique


def test_show_leaves_out_defaults_unless_asked(node, capsys):
    node()
    assert "console" not in shown(capsys)
    with_defaults = shown(capsys, "--with-defaults")
    assert re.search(r"console\s+= true", with_defaults) and "(--with-defaults)" in with_defaults


@pytest.mark.parametrize(
    "options", [["--unique", "--with-defaults"], ["--with-defaults", "--unique"], ["-ud"], ["-d", "-u"]]
)
def test_unique_and_with_defaults_go_together_in_any_order(node, capsys, options, tmp_path):
    node()
    text = shown(capsys, *options)
    assert "mac_address" not in text and re.search(r"console\s+= true", text)
    file = tmp_path / "x.hcl"
    file.write_text(text, encoding="utf-8")
    assert load_ct_config(file)["console"] is True


def test_import_takes_the_same_options(node, tmp_path, capsys):
    node()
    target = tmp_path / "x.hcl"
    assert cli.main(["ct", "import", "100", "--with-defaults", "--unique", "-o", str(target)]) == 0
    text = target.read_text(encoding="utf-8")
    assert "mac_address" not in text and "console" in text


# --- import ------------------------------------------------------------------------------------


def test_import_writes_hostname_hcl_into_the_current_directory(node, tmp_path, monkeypatch, capsys):
    node()
    monkeypatch.chdir(tmp_path)
    assert cli.main(["ct", "import", "100"]) == 0
    assert load_ct_config(tmp_path / "alma.hcl")["hostname"] == "alma"
    assert "Wrote alma.hcl from CT 100 - alma" in capsys.readouterr().err
    assert capsys.readouterr().out == ""


def test_import_writes_the_given_file(node, tmp_path):
    node()
    target = tmp_path / "mine.hcl"
    assert cli.main(["ct", "import", "alma", "--output", str(target)]) == 0
    assert target.is_file()


def test_import_never_overwrites(node, tmp_path, capsys):
    node()
    target = tmp_path / "mine.hcl"
    target.write_text("keep", encoding="utf-8")
    assert cli.main(["ct", "import", "100", "-o", str(target)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert target.read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize("name", [None, "../x", ".hidden"])
def test_import_does_not_trust_the_name_for_a_file_name(node, tmp_path, monkeypatch, name):
    responses = alma_responses()
    responses["cluster/resources"] = [
        {"type": "lxc", "vmid": 100, "node": "pve", "status": "running", **({"name": name} if name else {})}
    ]
    node(responses)
    monkeypatch.chdir(tmp_path)
    assert cli.main(["ct", "import", "100"]) == 0
    assert (tmp_path / "ct-100.hcl").is_file()
