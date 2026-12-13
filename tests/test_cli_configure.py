import sys
from pathlib import Path

import pytest

from fake_pve import FakeApi
from proxmox import cli, configure, workflow
from proxmox.cli import commands, parser
from proxmox.config import Settings
from proxmox.configure import DEFAULT_WAIT_TIMEOUT, NodeLogin

CT = "nodes/pve/lxc/100"
RUNNING = {
    "cluster/resources": [{"type": "lxc", "vmid": 100, "name": "alma", "node": "pve", "status": "running"}],
    f"{CT}/config": {"hostname": "alma", "net0": "name=eth0,bridge=vmbr0,ip=dhcp,type=veth"},
    f"{CT}/interfaces": [{"name": "eth0", "inet": "192.168.0.10/24"}],
}


CT_BASICS = 'ostype = "centos"\nostemplate = "local:vztmpl/x.tar.xz"\n'


def parse(*arguments: str):
    return parser.parse_arguments(["ct", "configure", *arguments])


# --- the parser -------------------------------------------------------------------------


def test_the_host_key_of_the_ct_is_checked_unless_accepting_a_new_one_is_asked_for():
    assert parse("ct100.hcl", "--infra", "dir").accept_new_host_key is False
    assert parse("ct100.hcl", "--infra", "dir", "--accept-new-host-key").accept_new_host_key is True


def test_defaults():
    args = parse("a.hcl", "-i", "dir")
    assert args.config_file == Path("a.hcl") and args.infra == Path("dir")
    assert args.boot is False and args.address is None
    assert (args.ssh_user, args.ssh_port, args.wait_timeout) == ("root", 22, DEFAULT_WAIT_TIMEOUT)
    assert args.wait_timeout == 10
    assert args.pyinfra_args == []
    assert args.via == "auto"
    assert args.run == "configure"


def test_all_options():
    args = parse(
        "a.hcl",
        "--address",
        "2001:db8::1",
        "--ssh-user",
        "admin",
        "--ssh-port",
        "2222",
        "--wait-timeout",
        "0",
        "--infra",
        "dir",
    )
    assert (args.address, args.ssh_user, args.ssh_port, args.wait_timeout) == (
        "2001:db8::1",
        "admin",
        2222,
        0,
    )


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--ssh-port", "0", "a.hcl", "-i", "dir"], "0 is out of range (1 - 65535)"),
        (["--ssh-port", "65536", "a.hcl", "-i", "dir"], "out of range"),
        (["--wait-timeout", "-1", "a.hcl", "-i", "dir"], "-1 is out of range (>= 0)"),
        (["--wait-timeout", "1.5", "a.hcl", "-i", "dir"], "not an integer: '1.5'"),
        (["a.hcl"], "the following arguments are required: -i/--infra"),
        (["-i", "dir"], "the following arguments are required: CONFIG_FILE"),
        (["--dry", "a.hcl", "-i", "dir"], "unrecognized arguments: --dry"),
    ],
)
def test_invalid_arguments(capsys, arguments, message):
    with pytest.raises(SystemExit) as exited:
        parse(*arguments)
    assert exited.value.code == 2
    assert message in capsys.readouterr().err


def test_everything_after_the_first_double_dash_goes_to_pyinfra():
    args = parse("a.hcl", "-i", "dir", "--", "--dry", "-vv", "--limit", "x")

    assert args.pyinfra_args == ["--dry", "-vv", "--limit", "x"]
    assert args.infra == Path("dir")


def test_a_second_double_dash_stays_in_the_extras():
    assert parse("a.hcl", "-i", "dir", "--", "-v", "--", "x").pyinfra_args == ["-v", "--", "x"]
    assert parse("a.hcl", "-i", "dir", "--").pyinfra_args == []


# --- routing and running ----------------------------------------------------------------


@pytest.fixture
def infra(tmp_path: Path) -> Path:
    directory = tmp_path / "infra"
    directory.mkdir()
    (directory / "deploy.py").write_text("", encoding="utf-8")
    for name, extra in (("ct100.hcl", "vmid = 100\n"), ("alma.hcl", "")):
        Path(name).write_text(f'hostname = "alma"\n{extra}' + CT_BASICS, encoding="utf-8")
    return directory


@pytest.fixture
def pve(monkeypatch, pve_env):
    api = FakeApi(RUNNING)
    monkeypatch.setattr(commands, "create_client", lambda config: api)
    return api


@pytest.fixture
def runner(monkeypatch):
    calls: list[tuple[list[str], Path, dict]] = []

    def run(argv, cwd, env):
        calls.append((argv, cwd, dict(env)))
        return run.status

    run.status = 0
    run.calls = calls
    original = configure.configure
    monkeypatch.setattr(
        workflow,
        "configure",
        lambda **kwargs: original(**kwargs, runner=run, probe=no_inventory, ssh_probe=lambda address, port: True),
    )
    return run


def fake_timing() -> configure.Timing:
    """A clock that only moves when something sleeps, so waiting costs no real time."""
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    return configure.Timing(sleep=sleep, monotonic=lambda: now[0])


def no_inventory(argv, **kwargs):
    raise AssertionError("no inventory file, so no probe")


def test_ct_configure_reaches_run_configure(monkeypatch):
    seen = []
    monkeypatch.setattr(commands, "run_configure", lambda args, reporter: seen.append(args) or 0)
    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", "dir", "--", "--dry"]) == 0
    assert seen[0].pyinfra_args == ["--dry"]


@pytest.mark.parametrize("status", [0, 1, 7])
def test_pyinfra_exit_status_is_returned(pve, runner, infra, status, capsys):
    runner.status = status
    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(infra), "--", "--dry", "-vv"]) == status

    argv, cwd, env = runner.calls[0]
    assert argv[-2:] == ["--dry", "-vv"]
    assert cwd == infra.resolve()
    assert "PROXMOX_TOKEN_VALUE" not in env
    out = capsys.readouterr().err
    assert "CT 100 - alma is running and online (eth0 192.168.0.10)" in out
    assert "Configuring CT 100 - alma on node pve via 192.168.0.10" in out
    assert pve.writes == []


def test_errors_are_printed_with_their_location_with_debug(pve, runner, infra, tmp_path, capsys):
    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(tmp_path / "missing")]) == 1
    err = capsys.readouterr().err
    assert f"error: {tmp_path / 'missing'} is not a directory" in err
    assert "configure.py:" not in err  # where it was raised is for developers: --debug

    assert cli.main(["--debug", "ct", "configure", "ct100.hcl", "--infra", str(tmp_path / "missing")]) == 1
    assert "configure.py:" in capsys.readouterr().err
    assert runner.calls == []


def test_plan_errors_are_printed(pve, runner, infra, capsys):
    Path("ct999.hcl").write_text("vmid = 999\n" + CT_BASICS, encoding="utf-8")
    assert cli.main(["ct", "configure", "--debug", "ct999.hcl", "--infra", str(infra)]) == 1
    err = capsys.readouterr().err
    assert "error: CT 999 does not exist" in err
    assert "  at " in err


class PingShell:
    """Stands in for the SSH login to the node: records the commands, answers like ``pct exec``."""

    def __init__(self, status: int = 0) -> None:
        self.status = status
        self.commands: list[list[str]] = []

    def ensure_node(self, node: str) -> None:
        """The fake node is the node the guest is on."""

    def run(self, command):
        self.commands.append(command)
        return "", "", self.status


def test_the_ct_pings_the_internet_from_inside_through_the_node(pve, runner, infra, monkeypatch, capsys):
    shell = PingShell()
    monkeypatch.setattr(commands, "create_shell", lambda config: shell)

    assert cli.main(["ct", "configure", "alma.hcl", "--infra", str(infra)]) == 0

    assert shell.commands == [["timeout", "30", "pct", "exec", "100", "--", "ping", "-c", "3", "google.com"]]
    out = capsys.readouterr().err
    assert "CT 100 - alma can reach google.com" in out
    assert "Not checking internet access" not in out


def test_a_failing_ping_keeps_configure_waiting(pve, runner, infra, monkeypatch, capsys):
    monkeypatch.setattr(commands, "create_shell", lambda config: PingShell(status=1))

    assert cli.main(["ct", "configure", "alma.hcl", "--wait-timeout", "0", "--infra", str(infra)]) == 1

    assert "no internet access yet: ping google.com failed" in capsys.readouterr().err
    assert runner.calls == []


def test_without_an_ssh_login_the_internet_is_not_checked(pve, runner, infra, monkeypatch, capsys):
    monkeypatch.setattr(commands, "create_shell", lambda config: None)

    assert cli.main(["ct", "configure", "alma.hcl", "--infra", str(infra)]) == 0

    assert "Not checking internet access from the CT: no SSH login to the node" in capsys.readouterr().err


def test_run_configure_uses_the_real_configure_function(pve, infra, monkeypatch):
    calls = []
    monkeypatch.setattr(workflow, "configure", lambda **kwargs: calls.append(kwargs) or 5)
    assert cli.main(["ct", "configure", "ct100.hcl", "--address", "h", "--infra", str(infra)]) == 5
    kwargs = calls[0]
    assert kwargs["vmid"] == 100 and kwargs["address"] == "h" and kwargs["extra"] == []
    assert kwargs["wait_timeout"] == 10
    kwargs["progress"]("hello")  # prints (flushed) before pyinfra's own output


def test_missing_credentials_are_reported(infra, monkeypatch, capsys):
    for name in ("PROXMOX_HOST", "PROXMOX_USER", "PROXMOX_TOKEN_NAME", "PROXMOX_TOKEN_VALUE"):
        monkeypatch.delenv(name, raising=False)
    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(infra)]) == 1
    assert "missing required environment variables" in capsys.readouterr().err


# --- --via and the node login (pct exec) -------------------------------------------------


def test_via_choices(capsys):
    assert parse("--via", "pct", "a.hcl", "-i", "dir").via == "pct"
    assert parse("--via", "ssh", "a.hcl", "-i", "dir").via == "ssh"
    with pytest.raises(SystemExit):
        parse("--via", "telnet", "a.hcl", "-i", "dir")
    assert "invalid choice: 'telnet'" in capsys.readouterr().err


def test_address_has_no_meaning_with_pct(pve, infra, capsys):
    assert cli.main(["ct", "configure", "--via", "pct", "--address", "h", "ct100.hcl", "--infra", str(infra)]) == 1
    assert "error: --address has no meaning with --via pct" in capsys.readouterr().err


def recorded_configure(monkeypatch):
    calls = []
    monkeypatch.setattr(workflow, "configure", lambda **kwargs: calls.append(kwargs) or 0)
    return calls


def test_the_node_login_comes_from_the_ssh_settings(pve, infra, monkeypatch, tmp_path):
    key = tmp_path / "id.pub"
    key.write_text("ssh-ed25519 AAAA test\n", encoding="utf-8")
    monkeypatch.setenv("PROXMOX_SSH_PUBKEY", str(key))
    monkeypatch.setenv("PROXMOX_SSH_USER", "admin")
    monkeypatch.setenv("PROXMOX_SSH_PORT", "2222")
    calls = recorded_configure(monkeypatch)

    assert cli.main(["ct", "configure", "--via", "pct", "ct100.hcl", "--infra", str(infra)]) == 0

    assert calls[0]["via"] == "pct"
    assert calls[0]["node_login"] == NodeLogin("pve.example.invalid", "admin", 2222, key)


def test_without_ssh_settings_there_is_no_node_login(pve, infra, monkeypatch):
    calls = recorded_configure(monkeypatch)
    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(infra)]) == 0
    assert calls[0]["via"] == "auto"
    assert calls[0]["node_login"] is None


def test_pct_fallback_without_ssh_settings_is_an_error(pve, infra, monkeypatch, capsys):
    original = configure.configure
    monkeypatch.setattr(
        workflow,
        "configure",
        lambda **kwargs: original(**kwargs, probe=no_inventory, ssh_probe=lambda a, p: False, timing=fake_timing()),
    )
    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(infra)]) == 1
    err = capsys.readouterr().err
    assert "error: pct exec needs an SSH login (as root) to the PVE node" in err


# --- a stopped CT ----------------------------------------------------------------------


def stopped_ct(responses_extra=None):
    responses = {
        **RUNNING,
        "cluster/resources": [{"type": "lxc", "vmid": 100, "name": "alma", "node": "pve", "status": "stopped"}],
    }
    responses["POST nodes/pve/lxc/100/status/start"] = None

    def started(method, path, params):
        if "/snapshot" in path:
            return
        responses["cluster/resources"][0]["status"] = "running"

    return responses, FakeApi(responses, on_write=started)


def use_api(monkeypatch, api, runner_calls):
    monkeypatch.setattr(commands, "create_client", lambda config: api)
    original = configure.configure
    monkeypatch.setattr(
        workflow,
        "configure",
        lambda **kwargs: original(
            **kwargs,
            runner=lambda argv, cwd, env: runner_calls.append(argv) or 0,
            probe=no_inventory,
            ssh_probe=lambda address, port: True,
        ),
    )


@pytest.mark.parametrize("answer", ["", "y", "YES"])
def test_a_stopped_ct_is_started_when_the_user_agrees(pve_env, infra, monkeypatch, capsys, answer):
    _, api = stopped_ct()
    runs = []
    use_api(monkeypatch, api, runs)
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: True})())
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt) or answer)

    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(infra)]) == 0

    assert len(prompts) == 1
    assert "CT 100 - alma is stopped. Start it? [Y/n] " in capsys.readouterr().err
    assert [path for _, path, _ in api.writes] == ["nodes/pve/lxc/100/status/start"]
    assert len(runs) == 1


def test_a_stopped_ct_is_started_with_yes(pve_env, infra, monkeypatch, capsys):
    _, api = stopped_ct()
    runs = []
    use_api(monkeypatch, api, runs)

    assert cli.main(["ct", "configure", "ct100.hcl", "--yes", "--infra", str(infra)]) == 0

    assert len(api.writes) == 1 and len(runs) == 1
    assert "Booting CT 100 - alma ..." in capsys.readouterr().err


@pytest.mark.parametrize("answer", ["n", "no", "later"])
def test_a_declined_start_is_an_error(pve_env, infra, monkeypatch, capsys, answer):
    _, api = stopped_ct()
    runs = []
    use_api(monkeypatch, api, runs)
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda prompt="": answer)

    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(infra)]) == 1

    assert "CT 100 - alma is stopped; configure needs a running CT" in capsys.readouterr().err
    assert api.writes == [] and runs == []


def test_a_stopped_ct_without_a_terminal_needs_yes(pve_env, infra, monkeypatch, capsys):
    _, api = stopped_ct()
    runs = []
    use_api(monkeypatch, api, runs)
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: False})())

    assert cli.main(["ct", "configure", "ct100.hcl", "--infra", str(infra)]) == 1

    assert "start it first, or pass --yes to start it" in capsys.readouterr().err
    assert api.writes == [] and runs == []


def test_the_ping_host_option(pve, runner, infra, monkeypatch, capsys):
    shell = PingShell()
    monkeypatch.setattr(commands, "create_shell", lambda config: shell)

    assert cli.main(["ct", "configure", "ct100.hcl", "--ping", "example.org", "--infra", str(infra)]) == 0

    assert shell.commands[0][-1] == "example.org"
    assert "CT 100 - alma can reach example.org" in capsys.readouterr().err
    assert parse("a.hcl", "-i", "dir").ping == "google.com"


@pytest.mark.parametrize("value", ["-f", "", "a b", "x;y", "$(id)"])
def test_the_ping_host_must_be_a_host_name(capsys, value):
    with pytest.raises(SystemExit):
        parse(f"--ping={value}", "a.hcl", "-i", "dir")
    assert "not a host name" in capsys.readouterr().err


def test_the_configure_flag_is_gone_from_the_ct_help():
    assert "--configure" not in parser.build_parser()._subparsers._group_actions[0].choices["ct"].format_help()


def test_infra_and_boot_have_short_options():
    args = parse("a.hcl", "-i", "dir", "-bp", "example.org")

    assert (args.infra, args.boot, args.ping) == (Path("dir"), True, "example.org")
    assert parse("a.hcl", "--infra", "dir", "--boot", "--ping", "example.org").ping == "example.org"
    assert parse("a.hcl", "--ping", "example.org", "-i", "dir", "-b").boot is True
    assert parse("-bi", "dir", "a.hcl").infra == Path("dir")


def test_boot_starts_a_stopped_ct_without_asking(pve_env, infra, monkeypatch, capsys):
    _, api = stopped_ct()
    runs = []
    use_api(monkeypatch, api, runs)
    monkeypatch.setattr(sys, "stdin", type("T", (), {"isatty": lambda self: False})())

    assert cli.main(["ct", "configure", "ct100.hcl", "-b", "-i", str(infra)]) == 0

    assert [path for _, path, _ in api.writes] == ["nodes/pve/lxc/100/status/start"]
    assert len(runs) == 1
    assert "is stopped. Start it?" not in capsys.readouterr().err


def test_the_ct_comes_from_the_config_file(pve, infra, monkeypatch):
    calls = recorded_configure(monkeypatch)

    assert cli.main(["ct", "configure", "alma.hcl", "-i", str(infra)]) == 0
    assert cli.main(["ct", "configure", "ct100.hcl", "-i", str(infra)]) == 0

    assert [(call["vmid"], call["hostname"]) for call in calls] == [(None, "alma"), (100, None)]


def test_a_missing_config_file_is_an_error(pve, infra, capsys):
    assert cli.main(["ct", "configure", "nope.hcl", "-i", str(infra)]) == 1

    assert "cannot read config file nope.hcl: not found" in capsys.readouterr().err


def test_configure_ct_without_snapshots_starts_a_stopped_ct_plainly(pve_env, infra, monkeypatch):
    _, api = stopped_ct()
    use_api(monkeypatch, api, [])
    node = workflow.Connection(Settings.from_env(), api, None)

    status = workflow.configure_ct(node, lambda text: None, infra=infra, vmid=100)

    assert status == 0
    assert api.snapshot_writes == [] and len(api.writes) == 1
