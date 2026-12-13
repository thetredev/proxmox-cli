"""Error paths that need no node and no lab: the plan key, the config file reads and includes, the log file, the
termination signals, and the exit statuses of an unexpected error. They run with the end-to-end tests only because
they are the lowest-cost way to exercise these paths in the e2e coverage (see AGENTS.md); nothing here is sent.
"""

import logging
import signal

import pytest

from proxmox import cli, config, ct, guest_types, interrupts, model_common, planfile, report, validation_common
from proxmox.cli import commands
from proxmox.config import ConfigError, warn_if_readable_by_others
from proxmox.planfile import PlanFileError
from proxmox.scaffold import create_file


def test_a_plan_key_others_can_read_is_refused(tmp_path):
    key = tmp_path / "key"
    key.write_bytes(b"k" * planfile.KEY_SIZE)
    key.chmod(0o644)

    with pytest.raises(PlanFileError, match="can be read by other users; chmod 600"):
        planfile.load_key(key)


def test_a_damaged_plan_key_is_refused(tmp_path):
    key = tmp_path / "key"
    key.write_bytes(b"short")
    key.chmod(0o600)

    with pytest.raises(PlanFileError, match="is damaged"):
        planfile.load_key(key)


def test_a_plan_key_path_that_is_a_directory_is_an_error(tmp_path):
    with pytest.raises(PlanFileError, match="cannot read the plan key"):
        planfile.load_key(tmp_path)


def test_a_dangling_link_at_the_plan_key_path_is_an_error(tmp_path):
    link = tmp_path / "key"
    link.symlink_to(tmp_path / "nowhere")

    with pytest.raises(PlanFileError, match="a link that leads nowhere"):
        planfile.load_or_create_key(link)


def test_a_plan_key_under_a_file_cannot_be_made(tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, not a directory", encoding="utf-8")

    with pytest.raises(PlanFileError, match="cannot read the plan key"):
        planfile.load_or_create_key(blocker / "key")


def test_a_config_file_that_is_a_directory_is_named_as_unreadable(tmp_path, capsys):
    assert cli.main(["ct", "validate", str(tmp_path)]) == 1
    assert "cannot read config file" in capsys.readouterr().err


def test_a_config_file_over_the_size_limit_is_refused(tmp_path):
    path = tmp_path / "big.hcl"
    path.write_bytes(b"#" * (ct.MAX_CONFIG_BYTES + 1))

    with pytest.raises(ConfigError, match="is larger than"):
        ct.load_with_includes(path)


def test_includes_are_merged_and_every_file_counts_in_the_digest(tmp_path):
    shared = tmp_path / "shared.hcl"
    shared.write_text("memory = 512\n", encoding="utf-8")
    base = tmp_path / "ct.hcl"
    base.write_text(f'includes = ["{shared}"]\nhostname = "web"\n', encoding="utf-8")

    data, files = ct.load_with_includes(base)

    assert data["hostname"] == "web"
    assert files == [shared, base]
    assert ct.config_digest(base) != ct.config_digest(shared)


def test_create_file_says_when_it_cannot_write(tmp_path):
    with pytest.raises(ConfigError, match="cannot write"):
        create_file(tmp_path / "no-such-directory" / "ct.hcl", "hostname = 'x'\n")


def test_a_log_file_that_cannot_be_written_is_an_error(tmp_path, capsys):
    assert cli.main(["--log-file", str(tmp_path / "no-such-directory" / "log"), "version"]) == 1
    assert "cannot write the log file" in capsys.readouterr().err


def test_log_file_without_a_name_is_a_usage_error():
    with pytest.raises(SystemExit):
        cli.main(["--log-file="])


def test_a_broken_pipe_is_a_quiet_exit_status_1(monkeypatch, capsys):
    def reader_went_away(args, reporter):
        raise BrokenPipeError

    monkeypatch.setattr(commands, "run_validate", reader_went_away)

    assert cli.main(["ct", "validate", "x.hcl"]) == 1
    assert capsys.readouterr().err == ""


def test_an_unexpected_error_is_internal_with_status_2_and_debug_re_raises(monkeypatch, capsys):
    def broken(args, reporter):
        raise RuntimeError("boom")

    monkeypatch.setattr(commands, "run_validate", broken)

    assert cli.main(["ct", "validate", "x.hcl"]) == 2
    assert "internal error: RuntimeError: boom" in capsys.readouterr().err
    with pytest.raises(RuntimeError):
        cli.main(["--debug", "ct", "validate", "x.hcl"])


def test_a_termination_signal_is_named_and_restores_the_handlers():
    before = {signum: signal.getsignal(signum) for signum in interrupts.HANDLED_SIGNALS}

    with pytest.raises(interrupts.Terminated) as caught, interrupts.termination_signals_as_interrupts():
        signal.raise_signal(signal.SIGTERM)

    assert caught.value.name == "SIGTERM"
    assert interrupts.exit_status(caught.value) == 128 + signal.SIGTERM
    assert interrupts.exit_status(KeyboardInterrupt()) == interrupts.EXIT_INTERRUPTED
    assert {signum: signal.getsignal(signum) for signum in interrupts.HANDLED_SIGNALS} == before


def test_a_readable_env_file_is_warned_about(tmp_path, caplog):
    env_file = tmp_path / ".env"
    env_file.write_text("PROXMOX_HOST=x\n", encoding="utf-8")
    env_file.chmod(0o644)

    with caplog.at_level(logging.WARNING, logger="proxmox"):
        warn_if_readable_by_others(env_file)

    assert "accessible by other users" in caplog.text


def test_a_ssl_fingerprint_that_is_not_sha256_is_refused():
    with pytest.raises(ConfigError, match="must be the SHA-256 fingerprint"):
        config._fingerprint("zz")
    assert config._fingerprint(None) is None
    assert config._fingerprint("AB:" * 31 + "AB") == "ab" * 32


def test_a_plan_file_over_the_size_limit_is_refused():
    with pytest.raises(PlanFileError, match="not a diff file: larger than"):
        planfile.loads(b"\0" * (planfile.MAX_PLAN_SIZE + 1), None)


def test_a_network_address_must_have_a_prefix_or_be_a_keyword_and_no_zone_id():
    validation_common.check_network_addressing("net0", {"ip": "dhcp", "ip6": "auto"})
    with pytest.raises(ConfigError, match="ip must be an IPv4 address with prefix length"):
        validation_common.check_network_addressing("net0", {"ip": "10.0.0.1"})
    with pytest.raises(ConfigError, match="ip6 must be an IPv6 address"):
        validation_common.check_network_addressing("net0", {"ip6": "fe80::1%eth0/64"})


def test_sizes_and_property_strings_read_and_write_both_ways():
    assert model_common.parse_size("8G") == 8 * 1024**3
    assert model_common.parse_size("512") == 512
    assert model_common.format_size(8 * 1024**3) == "8G"
    assert model_common.format_size(1000) == "1000"
    with pytest.raises(ValueError, match="not a size"):
        model_common.parse_size("eight")

    assert model_common.parse_property_string("size=8G,ro=1") == {"size": "8G", "ro": "1"}
    assert model_common.parse_property_string("vol,size=1G", default_key="volume") == {"volume": "vol", "size": "1G"}
    with pytest.raises(ValueError, match="unexpected value"):
        model_common.parse_property_string("vol,size=1G")


def test_an_ip_that_is_not_an_address_comes_back_as_it_was():
    assert model_common.canonical_ip("2001:DB8::1") == "2001:db8::1"
    assert model_common.canonical_ip("dhcp") == "dhcp"


def test_the_guest_types_are_found_by_kind_and_an_unknown_kind_is_refused():
    assert guest_types.guest_type("lxc") is guest_types.CT_TYPE
    with pytest.raises(guest_types.UnmanagedKindError, match="unknown kind of guest 'bogus'"):
        guest_types.guest_type("bogus")


def test_a_terminal_line_shows_what_follows_the_last_carriage_return():
    assert report.terminal_line("10%\rdone\r") == "done"
    assert report.sanitize("x\x1b") == "x\\x1b"
