"""The rules for the PVE login variables, through a command that needs them (``ct list``). The error comes before
anything is sent, so these are offline like the validation tests (``pytest --end-to-end``; developers only).
"""

import os

import pytest

from proxmox import cli

BASE = {
    "PROXMOX_HOST": "pve.example.invalid",
    "PROXMOX_USER": "root@pam",
    "PROXMOX_TOKEN_NAME": "proxmox-cli",
    "PROXMOX_TOKEN_VALUE": "00000000-0000-0000-0000-000000000000",
}


@pytest.fixture
def login(monkeypatch, tmp_path):
    """Only the variables of BASE are set (none of the developer's PROXMOX_* ones), and the directory is empty."""
    for name in list(os.environ):
        if name.startswith("PROXMOX_"):
            monkeypatch.delenv(name)
    for name, value in BASE.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(tmp_path)
    return monkeypatch


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"PROXMOX_HOST": "http://pve.example.invalid"}, "must use https://"),
        ({"PROXMOX_HOST": "pve.example.invalid/api"}, "must be a host name or https:// URL"),
        ({"PROXMOX_VERIFY_SSL": "maybe"}, "must be one of true/false"),
        ({"PROXMOX_VERIFY_SSL": "false", "PROXMOX_CA_BUNDLE": "/etc/hosts"}, "has no meaning with PROXMOX_VERIFY_SSL"),
        ({"PROXMOX_CA_BUNDLE": "/nonexistent/ca.pem"}, "is not a file"),
        ({"PROXMOX_USER": ""}, "missing required environment variables: PROXMOX_USER"),
        ({"PROXMOX_API_TIMEOUT": "abc"}, "PROXMOX_API_TIMEOUT must be a number of seconds from 1 to 3600"),
        ({"PROXMOX_API_TIMEOUT": "0"}, "PROXMOX_API_TIMEOUT must be a number of seconds from 1 to 3600"),
    ],
)
def test_a_wrong_login_variable_is_named_before_anything_is_sent(login, capsys, change, message):
    for name, value in change.items():
        login.setenv(name, value)

    assert cli.main(["ct", "list"]) == 1
    assert message in capsys.readouterr().err


def test_the_host_and_the_token_must_come_from_the_same_place(login, tmp_path, capsys):
    login.delenv("PROXMOX_TOKEN_VALUE")
    (tmp_path / ".env").write_text("PROXMOX_TOKEN_VALUE=00000000-0000-0000-0000-000000000000\n", encoding="utf-8")

    assert cli.main(["ct", "list"]) == 1
    assert "set both in the same place" in capsys.readouterr().err
