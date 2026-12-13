import argparse
import json
import logging
import os
import re
import signal
import subprocess
import sys
from pathlib import Path

import pytest
import requests
from proxmoxer import ResourceException

from fake_pve import FakeApi, alma_responses
from proxmox import cli, report
from proxmox.apply import ApplyInterrupted
from proxmox.cli import commands, parser
from proxmox.config import ConfigError
from proxmox.interrupts import Terminated
from proxmox.pve import LoggedApi
from samples import MINIMAL_CT

CT_COMMANDS = ("validate", "plan", "apply", "configure", "destroy", "start", "shutdown", "stop", "restart")


def test_pve_version_prints_pve_version(pve_env, fake_proxmox_api, capsys):
    assert cli.main(["pve", "version"]) == 0

    captured = capsys.readouterr().out
    assert captured == "8.2.4\n"


def test_pve_version_reads_credentials_from_dotenv(isolated_cwd, fake_proxmox_api, monkeypatch, capsys):
    for name in ("PROXMOX_HOST", "PROXMOX_USER", "PROXMOX_TOKEN_NAME", "PROXMOX_TOKEN_VALUE"):
        monkeypatch.delenv(name, raising=False)
    (isolated_cwd / ".env").write_text(
        "PROXMOX_HOST=pve.example.invalid\n"
        "PROXMOX_USER=root@pam\n"
        "PROXMOX_TOKEN_NAME=proxmox-cli\n"
        "PROXMOX_TOKEN_VALUE=from-dotenv\n"
    )

    assert cli.main(["pve", "version"]) == 0

    captured = capsys.readouterr().out
    assert captured == "8.2.4\n"
    assert fake_proxmox_api.instances[0].kwargs["token_value"] == "from-dotenv"


def test_pve_version_uses_env_credentials(pve_env, fake_proxmox_api):
    cli.main(["pve", "version"])

    client = fake_proxmox_api.instances[0]
    assert client.host == "pve.example.invalid"
    assert client.kwargs["user"] == "root@pam"
    assert client.kwargs["token_name"] == "proxmox-cli"
    assert client.kwargs["token_value"] == "00000000-0000-0000-0000-000000000000"
    assert client.kwargs["verify_ssl"] is True


def test_pve_version_honours_verify_ssl_env(pve_env, fake_proxmox_api, monkeypatch):
    monkeypatch.setenv("PROXMOX_VERIFY_SSL", "false")

    cli.main(["pve", "version"])

    assert fake_proxmox_api.instances[0].kwargs["verify_ssl"] is False


def test_pve_version_fails_without_configuration(monkeypatch, capsys):
    for name in ("PROXMOX_HOST", "PROXMOX_USER", "PROXMOX_TOKEN_NAME", "PROXMOX_TOKEN_VALUE"):
        monkeypatch.delenv(name, raising=False)

    assert cli.main(["pve", "version"]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "missing required environment variables" in captured.err


def test_pve_version_reports_api_error(pve_env, fake_proxmox_api, capsys):
    fake_proxmox_api.error = ResourceException(401, "Unauthorized", "no valid token")

    assert cli.main(["pve", "version"]) == 1

    assert "error: 401 Unauthorized" in capsys.readouterr().err


def test_pve_version_reports_connection_error(pve_env, fake_proxmox_api, capsys):
    fake_proxmox_api.error = requests.ConnectionError("host unreachable")

    assert cli.main(["pve", "version"]) == 1

    assert "host unreachable" in capsys.readouterr().err


def test_ct_prints_parsed_config_as_json(isolated_cwd, capsys, caplog, pve_env, fake_proxmox_api):
    (isolated_cwd / "app.hcl").write_text(MINIMAL_CT)
    exit_code = cli.main(["ct", "validate", "app.hcl", "--json"])

    captured = capsys.readouterr()
    out = captured.out
    err = captured.err

    with caplog.at_level(logging.INFO):
        logging.info("---------------- CLI OUTPUT ----------------")
        logging.info("%s", out)
        logging.info("---------------- CLI ERROR ----------------")
        logging.info("%s", err)
        logging.info("---------------- hcl file ----------------")
        logging.info((isolated_cwd / "app.hcl").read_text())

    assert exit_code == 0
    assert json.loads(out) == {
        "hostname": "app",
        "ostype": "centos",
        "ostemplate": "local:vztmpl/almalinux-9-default_20240911_amd64.tar.xz",
        "cpu": [{"cores": 1}],
        "features": [{"nesting": True}],
        "memory": [{"dedicated": 512}],
        "rootfs": [{"storage": "local-lvm", "size": "8G"}],
        "network": [{"net0": {"name": "eth0", "bridge": "vmbr0"}}],
    }


def test_ct_reports_missing_file(isolated_cwd, capsys):
    assert cli.main(["ct", "plan", "missing.hcl"]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read config file" in captured.err


def test_ct_reports_invalid_dns_block(isolated_cwd, capsys):
    (isolated_cwd / "app.hcl").write_text(MINIMAL_CT + 'dns {\n  servers = ["not-an-ip"]\n}\n')

    assert cli.main(["ct", "plan", "app.hcl"]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "dns: invalid IPv4 or IPv6 address 'not-an-ip'" in captured.err


def test_ct_reports_invalid_options(isolated_cwd, capsys):
    (isolated_cwd / "app.hcl").write_text('hostname = "-app"\n')

    assert cli.main(["ct", "plan", "app.hcl"]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "hostname" in captured.err


@pytest.mark.parametrize("command", [["ct"], ["pve"], ["ct", "plan"], ["ct", "validate"], ["ct", "apply"]])
def test_commands_need_their_arguments(command, capsys):
    with pytest.raises(SystemExit) as raised:
        cli.main(command)

    assert raised.value.code == 2
    assert "required" in capsys.readouterr().err


def test_main_requires_a_command():
    with pytest.raises(SystemExit) as exc_info:
        cli.main([])

    assert exc_info.value.code == 2


def test_main_rejects_unknown_command():
    with pytest.raises(SystemExit) as exc_info:
        cli.main(["bogus"])

    assert exc_info.value.code == 2


# --- options of every command, and exit statuses ---------------------------------------------


def test_global_options_are_taken_out_anywhere_before_a_double_dash():
    options, rest = parser.split_global_options(["-v", "ct", "x.hcl", "--quiet", "--log-file", "a.log", "--", "-v"])
    assert options.verbosity == report.QUIET  # quiet wins over verbose
    assert options.log_file == Path("a.log")
    assert rest == ["ct", "x.hcl", "--", "-v"]  # what follows -- belongs to pyinfra

    options, rest = parser.split_global_options(["--debug", "--log-file=b.log", "version"])
    assert options.debug and options.verbosity == report.DEBUG and options.log_file == Path("b.log")
    assert rest == ["version"]


@pytest.mark.parametrize("arguments", [["version", "--log-file"], ["--log-file=", "version"]])
def test_a_log_file_needs_a_name(arguments, capsys):
    with pytest.raises(SystemExit, match="--log-file needs a file name"):
        cli.main(arguments)


def test_verbose_shows_every_api_call(pve_env, fake_proxmox_api, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(commands, "create_client", lambda config: LoggedApi(FakeApi(alma_responses())))
    config = tmp_path / "ct.hcl"
    config.write_text('vmid = 100\nhostname = "alma"\n')

    assert cli.main(["-v", "ct", "start", "100"]) == 0  # it already runs

    assert "debug: api GET cluster/resources {'type': 'vm'}" in capsys.readouterr().err


def test_quiet_shows_only_results_and_errors(pve_env, fake_proxmox_api, monkeypatch, capsys):
    api = FakeApi(alma_responses())
    monkeypatch.setattr(commands, "create_client", lambda config: api)

    assert cli.main(["ct", "start", "100", "-q"]) == 0  # it already runs

    assert capsys.readouterr() == ("", "")


def test_a_log_file_records_everything(pve_env, fake_proxmox_api, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(commands, "create_client", lambda config: LoggedApi(FakeApi(alma_responses())))
    log = tmp_path / "audit.log"

    assert cli.main(["ct", "start", "100", "--log-file", str(log)]) == 0

    assert "DEBUG proxmox.pve: api GET cluster/resources" in log.read_text()
    assert "debug:" not in capsys.readouterr().err  # the terminal stays as it was


def test_a_log_file_that_cannot_be_written(tmp_path, capsys):
    assert cli.main(["--log-file", str(tmp_path / "missing" / "x.log"), "pve", "version"]) == 1
    assert "error: cannot write the log file" in capsys.readouterr().err


def raising(error):
    def run(args, reporter):
        raise error

    return run


def test_ctrl_c_exits_with_130(monkeypatch, capsys):
    monkeypatch.setattr(commands, "print_pve_version", raising(KeyboardInterrupt()))
    assert cli.main(["pve", "version"]) == 130
    assert capsys.readouterr().err == "error: interrupted\n"


def test_sigterm_during_a_command_ends_it_with_143_after_the_cleanup_has_run(monkeypatch, capsys):
    cleaned_up = []

    def terminated(args, reporter):
        try:
            os.kill(os.getpid(), signal.SIGTERM)
        finally:
            cleaned_up.append(True)

    monkeypatch.setattr(commands, "print_pve_version", terminated)
    assert cli.main(["pve", "version"]) == 143
    assert cleaned_up == [True]
    assert capsys.readouterr().err == "error: terminated by SIGTERM\n"


def test_sighup_ends_a_command_with_129(monkeypatch, capsys):
    monkeypatch.setattr(commands, "print_pve_version", raising(Terminated(signal.SIGHUP)))
    assert cli.main(["pve", "version"]) == 129
    assert capsys.readouterr().err == "error: terminated by SIGHUP\n"


def test_an_apply_ended_by_a_signal_exits_with_the_signal_status(monkeypatch, capsys):
    error = ApplyInterrupted("interrupted during step 2/3 (x)", status=143)
    monkeypatch.setattr(commands, "print_pve_version", raising(error))
    assert cli.main(["pve", "version"]) == 143
    assert "error: interrupted during step 2/3 (x)" in capsys.readouterr().err


def test_an_interrupted_apply_says_how_far_it_got_and_exits_with_130(monkeypatch, capsys):
    monkeypatch.setattr(commands, "print_pve_version", raising(ApplyInterrupted("interrupted during step 2/3 (x)")))
    assert cli.main(["pve", "version"]) == 130
    assert "error: interrupted during step 2/3 (x)" in capsys.readouterr().err


def test_an_unexpected_error_is_an_internal_error_with_exit_status_2(monkeypatch, capsys):
    monkeypatch.setattr(commands, "print_pve_version", raising(KeyError("vmid")))
    assert cli.main(["pve", "version"]) == 2
    assert capsys.readouterr().err == "internal error: KeyError: 'vmid' (run with --debug for details)\n"


def test_debug_shows_the_traceback_of_an_unexpected_error(monkeypatch):
    monkeypatch.setattr(commands, "print_pve_version", raising(KeyError("vmid")))
    with pytest.raises(KeyError, match="vmid"):
        cli.main(["--debug", "pve", "version"])


def test_an_error_message_cannot_drive_the_terminal(monkeypatch, capsys):
    monkeypatch.setattr(commands, "print_pve_version", raising(ConfigError("bad \x1b]0;title\x07")))
    assert cli.main(["pve", "version"]) == 1
    assert capsys.readouterr().err == "error: bad \\x1b]0;title\\x07\n"


def test_every_parser_documents_the_global_options():
    main_parser = parser.build_parser()
    assert "--log-file" in main_parser.format_help()
    for command in (["version"], ["pve", "version"], ["ct", "start"], *(["ct", name] for name in CT_COMMANDS)):
        subparsers = main_parser
        for word in command:
            action = next(a for a in subparsers._actions if isinstance(a, argparse._SubParsersAction))
            subparsers = action.choices[word]
        help_text = subparsers.format_help()
        assert "--log-file" in help_text and "--force" in help_text and "--yes" in help_text, command


# --- start-up: offline commands do not load the network libraries ---------------------------

HEAVY = ("paramiko", "requests", "proxmoxer", "msgpack")


def loaded_after(code: str, names: tuple[str, ...] = HEAVY) -> list[str]:
    """The modules of ``names`` a fresh interpreter has loaded after running ``code``."""
    probe = f"import sys\n{code}\nprint('LOADED=' + ','.join(m for m in {names!r} if m in sys.modules))"
    result = subprocess.run([sys.executable, "-I", "-c", probe], capture_output=True, text=True, check=True)
    (line,) = [line for line in result.stdout.splitlines() if line.startswith("LOADED=")]
    return [name for name in line.removeprefix("LOADED=").split(",") if name]


def test_importing_the_cli_loads_no_network_library():
    assert loaded_after("import proxmox.cli") == []


def test_importing_the_cli_and_showing_help_load_no_hcl_or_dotenv_parser():
    # P3: only the commands that read a definition or a .env load the HCL parser and dotenv
    parsers = ("hcl2", "lark", "dotenv")

    assert loaded_after("import proxmox.cli", parsers) == []
    assert (
        loaded_after("from proxmox.cli import main\ntry:\n    main(['version'])\nexcept SystemExit:\n    pass", parsers)
        == []
    )
    assert loaded_after("import proxmox.ct, proxmox.config", parsers) == []  # imported, but not used yet
    assert "hcl2" in loaded_after("from proxmox import ct\nct._hcl_options()\nct.hcl2.loads('x = 1')", parsers)


def test_json_and_help_load_no_network_library(tmp_path):
    config = tmp_path / "ct.hcl"
    config.write_text('hostname = "x"\n')
    run_json = f"from proxmox.cli import main\nmain(['ct', 'validate', {str(config)!r}, '--json'])"
    run_help = "from proxmox.cli import main\ntry:\n    main(['ct', 'plan', '--help'])\nexcept SystemExit:\n    pass"

    assert loaded_after(run_json) == []
    assert loaded_after(run_help) == []


def test_the_network_libraries_load_when_a_command_needs_them():
    assert loaded_after("from proxmox import ssh_session, tasks\ntasks.api_errors()") == list(HEAVY[:3])


def test_version_prints_the_version_of_the_tool(capsys):
    assert cli.main(["version"]) == 0

    assert capsys.readouterr().out == f"{commands.tool_version()}\n"
    assert re.fullmatch(r"\d+\.\d+\.\d+(rc1)?", commands.tool_version())


@pytest.mark.parametrize(
    ("arguments", "force", "yes"),
    [
        (["-f"], True, False),
        (["--force"], True, False),
        (["-y"], False, True),
        (["--yes"], False, True),
        (["-f", "-y"], True, True),
        (["-y", "-f"], True, True),
        (["-fy"], True, True),
        (["-yf"], True, True),
        (["--force", "--yes"], True, True),
        ([], False, False),
    ],
)
def test_force_and_yes_are_global_options(arguments, force, yes):
    options, rest = parser.split_global_options([*arguments, "ct", "plan", "x.hcl"])

    assert (options.force, options.yes) == (force, yes)
    assert rest == ["ct", "plan", "x.hcl"]


def test_force_and_yes_work_after_the_command_and_combine_with_verbosity():
    options, rest = parser.split_global_options(["ct", "plan", "x.hcl", "-fv"])

    assert (options.force, options.yes, options.verbosity) == (True, False, report.VERBOSE)
    assert rest == ["ct", "plan", "x.hcl"]


def test_the_short_options_of_a_command_are_not_global():
    _, rest = parser.split_global_options(["ct", "apply", "plan.bin", "-bI", "-i", "infra", "-N", "-p", "x"])

    assert rest == ["ct", "apply", "plan.bin", "-bI", "-i", "infra", "-N", "-p", "x"]


def test_every_help_is_listed_as_h_and_help():
    main_parser = parser.build_parser()
    pending = [main_parser]
    while pending:
        current = pending.pop()
        help_text = current.format_help()
        group = help_text.split("options of every command:")[1]  # the group is always there, and holds -h
        assert help_text.count("options of every command:") == 1, current.prog  # added once, in one place
        assert group.lstrip().startswith("-h, --help"), current.prog
        assert "-f, --force" in group and "-y, --yes" in group, current.prog
        for action in current._actions:
            if isinstance(action, argparse._SubParsersAction):
                pending += action.choices.values()


def test_ping_always_defaults_to_the_same_host_and_a_given_one_is_remembered():
    default = parser.parse_arguments(["ct", "apply", "plan.bin"])
    given = parser.parse_arguments(["ct", "apply", "plan.bin", "-p", "example.org"])
    configure = parser.parse_arguments(["ct", "configure", "a.hcl", "-i", "dir"])

    assert default.ping == configure.ping == "google.com"
    assert (default.ping_given, given.ping_given, given.ping) == (False, True, "example.org")


def test_force_is_described_without_naming_a_command():
    help_text = parser.build_parser().format_help()

    assert "never ask for confirmation, whatever the command" in " ".join(help_text.split())


def test_the_options_of_every_command_are_the_same_text_everywhere():
    groups = set()
    for current in parser._all_parsers(parser.build_parser()):
        help_text = " ".join(current.format_help().split("options of every command:")[1].split())
        groups.add(help_text)

    assert len(groups) == 1


# --- file system errors and a closed pipe -------------------------------------------------


def test_a_file_system_error_is_reported_as_an_error_and_not_as_an_internal_one(monkeypatch, capsys):
    def unwritable(args, reporter):
        raise PermissionError(13, "Permission denied", "/etc/pve/x.hcl")

    monkeypatch.setattr(commands, "print_tool_version", unwritable)

    assert cli.main(["version"]) == 1
    assert capsys.readouterr().err == "error: /etc/pve/x.hcl: Permission denied\n"


def test_a_closed_pipe_exits_quietly(monkeypatch, capsys):
    def reader_went_away(args, reporter):
        raise BrokenPipeError(32, "Broken pipe")

    monkeypatch.setattr(commands, "print_tool_version", reader_went_away)

    assert cli.main(["version"]) == 1
    assert capsys.readouterr().err == ""


def test_debug_re_raises_a_file_system_error(monkeypatch):
    def unwritable(args, reporter):
        raise PermissionError(13, "Permission denied", "/x")

    monkeypatch.setattr(commands, "print_tool_version", unwritable)

    with pytest.raises(
        PermissionError,
        match=r"\[Errno 13\] Permission denied: '/x'",
    ):
        cli.main(["--debug", "version"])


def test_verbose_ends_with_a_summary_of_the_command(pve_env, fake_proxmox_api, monkeypatch, capsys):
    monkeypatch.setattr(commands, "create_client", lambda config: LoggedApi(FakeApi(alma_responses())))
    capsys.readouterr()

    assert cli.main(["-v", "ct", "start", "100"]) == 0  # it already runs: reads only

    err = capsys.readouterr().err
    assert "debug: command finished: " in err and "API requests (0 changes)" in err
