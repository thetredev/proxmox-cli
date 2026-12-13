"""Introspection of the library internals this tool relies on (DP3 in FINDINGS.md).

The other tests replace these classes with fakes, so an upgrade that renames an internal would pass them while the
real code path breaks (for example the proxmoxer session that carries the certificate pin). These tests look at the
real classes, without any network access, and fail at upgrade time instead of in the lab or in production.
"""

import inspect

import requests
from proxmoxer import ProxmoxAPI
from proxmoxer.backends.ssh_paramiko import SshParamikoSession

from proxmox import pve, ssh_session
from proxmox.pyinfra_connector import PveLxcConnector

FINGERPRINT = "AA:" * 31 + "AA"


def real_api() -> ProxmoxAPI:
    """A real proxmoxer client. Creating it makes no connection."""
    return ProxmoxAPI("pve.invalid", user="u@pam", token_name="t", token_value="v", backend="https", verify_ssl=True)


def test_proxmoxer_keeps_a_requests_session_in_its_store():
    session = real_api()._store["session"]
    assert isinstance(session, requests.Session)
    assert callable(session.mount)
    assert callable(session.get_adapter)


def test_the_certificate_pin_takes_effect_on_the_real_proxmoxer_client():
    # the same check pve.create_client makes: the pin must be visible on the adapter of the real client
    api = real_api()
    pve._pin_fingerprint(api, FINGERPRINT)
    pinned = api._store["session"].get_adapter("https://pinned.invalid").poolmanager.connection_pool_kw
    assert pinned.get("assert_fingerprint") == FINGERPRINT


def test_the_ssh_session_base_class_still_connects_in_its_constructor():
    # ssh_session.PublicKeySession overrides _connect; proxmoxer's __init__ must still call it and keep the client
    assert issubclass(ssh_session.PublicKeySession, SshParamikoSession)
    assert "self.ssh_client = self._connect()" in inspect.getsource(SshParamikoSession.__init__)
    assert "_connect" in vars(ssh_session.PublicKeySession)
    assert "run" in vars(ssh_session.PublicKeySession)


def test_pyinfra_connector_methods_used_by_the_tool_exist():
    from pyinfra.connectors.base import BaseConnector
    from pyinfra.connectors.ssh import SSHConnector

    assert issubclass(PveLxcConnector, BaseConnector)
    for name in ("connect", "disconnect", "run_shell_command", "put_file", "get_file"):
        assert callable(getattr(PveLxcConnector, name)), name
        assert callable(getattr(SSHConnector, name)), name


def test_pyinfra_helpers_used_by_the_connector_keep_their_arguments():
    from pyinfra.connectors.util import CommandOutput, extract_control_arguments, make_unix_command_for_host

    assert list(inspect.signature(extract_control_arguments).parameters) == ["arguments"]
    assert list(inspect.signature(make_unix_command_for_host).parameters)[:3] == ["state", "host", "command"]
    assert list(inspect.signature(CommandOutput.__init__).parameters) == ["self", "combined_lines"]


def test_pyinfra_connector_constructor_takes_state_and_host():
    from pyinfra.connectors.ssh import SSHConnector

    assert list(inspect.signature(SSHConnector.__init__).parameters) == ["self", "state", "host"]
    # the annotations name State and Host under TYPE_CHECKING only, so the names are read from the code object
    assert PveLxcConnector.__init__.__code__.co_varnames[:3] == ("self", "state", "host")


def test_pyinfra_errors_and_command_types_the_connector_raises_exist():
    from pyinfra.api import QuoteString, StringCommand
    from pyinfra.api.exceptions import ConnectError, InventoryError

    assert issubclass(ConnectError, Exception)
    assert issubclass(InventoryError, Exception)
    assert callable(QuoteString)
    assert callable(StringCommand)
