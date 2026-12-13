import io
import logging
import sys

import pytest

from proxmox import report
from proxmox.report import (
    HIDDEN,
    configure_logging,
    hide_secrets,
    is_sensitive,
    path_is_sensitive,
    redact,
    sanitize,
    terminal_line,
)

# --- terminal safety ---------------------------------------------------------------------


def test_sanitize_shows_control_characters_instead_of_sending_them():
    assert sanitize("a\x1b]0;title\x07b") == "a\\x1b]0;title\\x07b"
    assert sanitize("\x00\x7f\x9b") == "\\x00\\x7f\\x9b"  # NUL, DEL and a C1 control (CSI)


def test_sanitize_keeps_newlines_tabs_and_text():
    assert sanitize("line 1\n\tline 2 äöü €") == "line 1\n\tline 2 äöü €"


def test_a_terminal_line_is_what_a_progress_bar_leaves_behind():
    assert terminal_line("10%\r50%\r100%") == "100%"
    assert terminal_line("done\r") == "done"
    assert terminal_line("\x1b[2Kok") == "\\x1b[2Kok"


# --- secrets -------------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["password", "PASSWORD", "token", "api_token", "PROXMOX_TOKEN_VALUE", "client-secret"])
def test_sensitive_keys(key):
    assert is_sensitive(key)


@pytest.mark.parametrize(
    "key",
    [
        "root_password",
        "db_password",
        "passwd",
        "DB_PASS",
        "api_key",
        "API-KEY",
        "apikey",
        "private_key",
        "passphrase",
        "wg_psk",
        "key",
        "credentials",
    ],
)
def test_names_that_say_what_they_hold_are_sensitive(key):
    assert is_sensitive(key)


@pytest.mark.parametrize(
    "key",
    [
        "hostname",
        "ssh-public-keys",
        "ssh_public_key",
        "digest",
        "description",
        "keyctl",
        "unprivileged",
        "pre_enrolled_keys",
        "password_env",
        "password_file",
        "bypass",
    ],
)
def test_ordinary_keys(key):
    assert not is_sensitive(key)


def test_a_path_is_sensitive_if_any_part_of_it_is():
    assert path_is_sensitive("password")
    assert path_is_sensitive("network[net0].token")
    assert path_is_sensitive("secret[x]")
    assert not path_is_sensitive("network[net0].ip")


def test_hide_secrets_at_any_depth():
    value = {"password": "x", "a": [{"token": "t", "b": 1}], "c": "d"}
    assert hide_secrets(value) == {"password": HIDDEN, "a": [{"token": HIDDEN, "b": 1}], "c": "d"}
    assert value["password"] == "x"  # not changed in place


def test_every_bootstrap_variable_is_hidden_whatever_its_name():
    config = {
        "bootstrap": [{"variables": {"GREETING": "hi", "PORT": 22}, "chroot": ["echo x"]}],
        "variables": {"A": "b"},
    }
    assert hide_secrets(config) == {
        "bootstrap": [{"variables": {"GREETING": HIDDEN, "PORT": HIDDEN}, "chroot": ["echo x"]}],
        "variables": {"A": "b"},  # only the variables of bootstrap
    }
    assert redact(config)["bootstrap"][0]["variables"] == {"GREETING": HIDDEN, "PORT": HIDDEN}
    assert hide_secrets({"bootstrap": {"variables": "not a map"}}) == {"bootstrap": {"variables": HIDDEN}}


def test_redact_hides_secrets_and_shortens_noise():
    params = {"password": "x", "ssh-public-keys": "ssh-ed25519 AAAA", "digest": "abc", "nested": [{"token": 1}], "a": 1}
    assert redact(params) == {
        "password": HIDDEN,
        "ssh-public-keys": "(...)",
        "digest": "(...)",
        "nested": [{"token": HIDDEN}],
        "a": 1,
    }
    assert redact("plain") == "plain"


# --- logging -------------------------------------------------------------------------------


def test_configure_logging_writes_warnings_to_the_current_stderr(monkeypatch):
    configure_logging(report.NORMAL)
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)

    logging.getLogger("proxmox.something").warning("look at %s", "this\x1b[31m")
    logging.getLogger("proxmox.something").debug("hidden")

    assert stream.getvalue() == "warning: look at this\\x1b[31m\n"


def test_verbose_logging_shows_debug_detail(monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)
    configure_logging(report.VERBOSE)
    configure_logging(report.VERBOSE)  # set up again: still one handler

    logging.getLogger("proxmox.x").debug("detail")

    assert stream.getvalue() == "debug: detail\n"
    handler = logging.getLogger("proxmox").handlers[0]
    handler.stream = io.StringIO()  # ignored: always the current sys.stderr
    assert handler.stream is stream


def test_verbose_logging_includes_the_ssh_library_and_normal_logging_does_not(monkeypatch):
    stream = io.StringIO()
    monkeypatch.setattr(sys, "stderr", stream)
    paramiko_log = logging.getLogger("paramiko.transport")

    configure_logging(report.VERBOSE)
    paramiko_log.debug("Auth rejected: pubkey")
    configure_logging(report.NORMAL)  # set up again: the library goes back to its defaults
    paramiko_log.debug("not shown")

    assert stream.getvalue() == "debug: Auth rejected: pubkey\n"
    assert logging.getLogger("paramiko").handlers == [] and logging.getLogger("paramiko").propagate is True


def test_a_log_file_also_gets_the_ssh_library_log(tmp_path):
    log_file = tmp_path / "proxmox.log"

    configure_logging(report.NORMAL, log_file)
    logging.getLogger("paramiko.transport").debug("userauth is OK")
    configure_logging(report.NORMAL)  # closes the file

    assert "userauth is OK" in log_file.read_text(encoding="utf-8")


def test_the_default_sleeps_look_time_sleep_up_when_they_run(no_real_sleep):
    from proxmox import ssh_session, tasks

    tasks.real_sleep(0.5)
    ssh_session._real_sleep(0.25)

    assert no_real_sleep == [0.5, 0.25]  # the test suite's stand-in was used


def test_a_test_that_waits_too_long_with_the_real_clock_fails(no_real_sleep):
    import time

    with pytest.raises(AssertionError, match="waited 31 seconds with the real clock"):
        time.sleep(31)


def test_the_reporter_writes_to_standard_error_unless_quiet(capsys):
    report.Reporter()("progress")
    report.Reporter().output("  | a script line")
    report.Reporter(report.QUIET).info("hidden")
    report.Reporter(report.QUIET).output("hidden too")

    assert capsys.readouterr() == ("", "progress\n  | a script line\n")
