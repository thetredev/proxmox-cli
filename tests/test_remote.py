import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from proxmox import cli, remote
from proxmox.cli import commands, parser
from proxmox.config import ConfigError
from proxmox.configure import VIA_AUTO, VIA_PCT, VIA_SSH, NodeLogin, Online, Target
from proxmox.ct_state import Guest
from proxmox.plan import PlanError
from proxmox.ssh import ShellError

ALMA = Guest(vmid=100, name="alma", node="pve", kind="lxc", status="running")
KEY = Path("/keys/id.pub")
LOGIN = NodeLogin("pve.example.invalid", "admin", 2222, KEY)


def argv(via, command, *, tty=False, login=LOGIN, address="10.0.0.5"):
    target = Target(ALMA, address if via == VIA_SSH else None, via, login if via == VIA_PCT else None)
    return remote.build_ssh_argv(target, command, ssh_user="deploy", ssh_port=2022, tty=tty)


def test_ssh_runs_the_command_in_the_ct():
    assert argv(VIA_SSH, ["ls", "-l", "/a b"]) == [
        "ssh", "-p", "2022", "-l", "deploy", "--", "10.0.0.5", "ls -l '/a b'",
    ]  # fmt: skip


def test_ssh_without_a_command_is_a_shell_with_a_terminal():
    assert argv(VIA_SSH, [], tty=True) == ["ssh", "-t", "-p", "2022", "-l", "deploy", "--", "10.0.0.5"]


def test_pct_uses_the_node_login_and_only_the_agent_key():
    assert argv(VIA_PCT, ["echo", "hi there"]) == [
        "ssh", "-o", "IdentitiesOnly=yes", "-i", "/keys/id.pub", "-o", "StrictHostKeyChecking=yes",
        "-p", "2222", "-l", "admin", "--", "pve.example.invalid", "pct exec 100 -- echo 'hi there'",
    ]  # fmt: skip


def test_pct_without_a_command_enters_the_ct():
    login = NodeLogin("pve.example.invalid", "root", 22)
    result = argv(VIA_PCT, [], tty=True, login=login)
    assert result[:2] == ["ssh", "-t"]
    assert "IdentitiesOnly=yes" not in result
    assert result[-1] == "pct enter 100"


def test_pct_needs_a_login():
    with pytest.raises(ValueError, match="login to the node"):
        argv(VIA_PCT, [], login=None)


def test_ssh_needs_an_address():
    with pytest.raises(ValueError, match="needs an address"):
        argv(VIA_SSH, [], address=None)


def test_run_local_returns_the_exit_status(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda args, check: SimpleNamespace(returncode=7))
    assert remote.run_local(["ssh"]) == 7


def test_run_local_reports_a_missing_ssh(monkeypatch):
    def missing(args, check):
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(ConfigError, match="cannot run ssh: No such file"):
        remote.run_local(["ssh"])


def test_run_local_reports_an_error_without_text(monkeypatch):
    def broken(args, check):
        raise OSError("boom")

    monkeypatch.setattr(subprocess, "run", broken)
    with pytest.raises(ConfigError, match="cannot run ssh: boom"):
        remote.run_local(["ssh"])


def run(monkeypatch, *, via=VIA_AUTO, status="running", command=("id",)):
    calls = {}
    reader: Any = SimpleNamespace(status=lambda guest: status)
    monkeypatch.setattr(remote, "wait_until_online", lambda *a, **k: calls.setdefault("online", Online(ALMA, [], [])))

    def choose(reader, online, **kwargs):
        calls["choose"] = kwargs
        return Target(ALMA, "10.0.0.5", VIA_SSH, None)

    monkeypatch.setattr(remote, "choose_target", choose)
    status_code = remote.run_in_ct(
        reader, ALMA, list(command), via=via, address=None, ssh_user="root", ssh_port=22, wait_timeout=3,
        node_login=LOGIN, progress=lambda text: None, tty=False,
        runner=lambda args: calls.setdefault("argv", args) and 5,
    )  # fmt: skip
    return status_code, calls


def test_run_in_ct_waits_for_the_ct_and_runs_the_command(monkeypatch):
    code, calls = run(monkeypatch)
    assert code == 5
    assert "online" in calls
    assert calls["argv"][-1] == "id"
    assert calls["choose"]["via"] == VIA_AUTO


def test_pct_needs_a_running_ct_and_does_not_wait(monkeypatch):
    code, calls = run(monkeypatch, via=VIA_PCT)
    assert "online" not in calls
    assert code == 5


def test_pct_refuses_a_stopped_ct(monkeypatch):
    with pytest.raises(PlanError, match=r"is stopped; start it with `proxmox ct start 100`"):
        run(monkeypatch, via=VIA_PCT, status="stopped")


def test_pct_refuses_a_ct_without_status(monkeypatch):
    with pytest.raises(PlanError, match="is not running"):
        run(monkeypatch, via=VIA_PCT, status=None)


def test_exec_and_console_take_the_command_after_two_dashes():
    for name in ("exec", "console"):
        args = parser.parse_arguments(["ct", name, "alma", "--via", "pct", "--", "ls", "-l"])
        assert (args.run, args.ct, args.via, args.command) == ("exec", "alma", "pct", ["ls", "-l"])
    assert parser.parse_arguments(["ct", "console", "100"]).command == []


def test_the_exec_command_runs_the_command(monkeypatch, pve_env):
    seen = {}
    monkeypatch.setattr(commands, "create_client", lambda config: object())
    monkeypatch.setattr(commands, "find_ct", lambda reader, **kwargs: ALMA)

    def run_in_ct(reader, guest, command, **kwargs):
        seen.update(command=command, **kwargs)
        return 4

    monkeypatch.setattr(commands, "run_in_ct", run_in_ct)

    assert cli.main(["ct", "exec", "100", "--ssh-user", "deploy", "--", "uptime"]) == 4
    assert seen["command"] == ["uptime"]
    assert (seen["via"], seen["ssh_user"], seen["node_login"]) == ("auto", "deploy", None)
    assert seen["tty"] is False


def test_the_exec_command_passes_the_node_login(monkeypatch, pve_env, tmp_path):
    key = tmp_path / "id.pub"
    key.write_text("ssh-ed25519 AAAA test\n", encoding="utf-8")
    monkeypatch.setenv("PROXMOX_SSH_PUBKEY", str(key))
    seen = {}
    monkeypatch.setattr(commands, "create_client", lambda config: object())
    monkeypatch.setattr(commands, "find_ct", lambda reader, **kwargs: seen.update(kwargs) or ALMA)
    monkeypatch.setattr(commands, "run_in_ct", lambda *a, **kwargs: seen.update(kwargs) or 0)

    assert cli.main(["ct", "console", "alma", "--via", "pct"]) == 0
    assert (seen["hostname"], seen["vmid"]) == ("alma", None)
    assert seen["node_login"] == NodeLogin("pve.example.invalid", "root", 22, key)


def test_address_has_no_meaning_with_pct(pve_env, capsys):
    assert cli.main(["ct", "exec", "100", "--via", "pct", "--address", "10.0.0.5", "--", "id"]) == 1
    assert "--address has no meaning with --via pct" in capsys.readouterr().err


def test_the_method_is_reported_before_the_command_runs(monkeypatch):
    messages = []
    reader: Any = SimpleNamespace(status=lambda guest: "running")
    monkeypatch.setattr(remote, "choose_target", lambda *a, **k: Target(ALMA, None, VIA_PCT, LOGIN))
    remote.run_in_ct(
        reader, ALMA, [], via=VIA_PCT, address=None, ssh_user="root", ssh_port=22, wait_timeout=3,
        node_login=LOGIN, progress=messages.append, tty=False, runner=lambda args: 0,
    )  # fmt: skip
    assert messages == ["CT 100 - alma: using method PCT"]
    messages.clear()
    monkeypatch.setattr(remote, "choose_target", lambda *a, **k: Target(ALMA, "10.0.0.5", VIA_SSH, None))
    remote.run_in_ct(
        reader, ALMA, [], via=VIA_PCT, address=None, ssh_user="root", ssh_port=22, wait_timeout=3,
        node_login=LOGIN, progress=messages.append, tty=False, runner=lambda args: 0,
    )  # fmt: skip
    assert messages == ["CT 100 - alma: using method SSH on 10.0.0.5"]


def test_a_pct_exec_is_refused_before_anything_runs_when_the_login_reaches_another_node():
    ran: list[list[str]] = []
    reader: Any = SimpleNamespace(status=lambda guest: "running")

    def refuse(node):
        raise ShellError(f"the guest is on node {node}, but the SSH login reaches node other")

    with pytest.raises(ShellError, match="the guest is on node pve"):
        remote.run_in_ct(
            reader, ALMA, ["id"], via=VIA_PCT, address=None, ssh_user="root", ssh_port=22, wait_timeout=3,
            node_login=LOGIN, progress=lambda text: None, tty=False, runner=lambda args: ran.append(args) or 0,
            check_node=refuse,
        )  # fmt: skip
    assert ran == []
