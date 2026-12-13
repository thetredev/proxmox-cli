"""The SSH login to the node and running one command in its own channel (see ``proxmox.ssh``).

A separate module so that paramiko is only imported when a command actually runs on the node:
``proxmox.ssh`` imports this module lazily.
"""

import base64
import hashlib
import os
import shlex
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Never

import paramiko
from proxmoxer.backends.ssh_paramiko import SshParamikoSession

from proxmox.config import SshConfig
from proxmox.report import Output
from proxmox.ssh import CONNECT_TIMEOUT, DEFAULT_TIMEOUT, READ_INTERVAL, ShellError

_CHUNK = 32768
KEEPALIVE_INTERVAL = 30  # seconds of silence before a keepalive packet is sent on the connection (see _connect)


def _real_sleep(seconds: float) -> None:
    time.sleep(seconds)  # looked up when called: the test suite replaces time.sleep


class _RefuseUnknownHost(paramiko.RejectPolicy):
    """``RejectPolicy`` that says what is wrong (paramiko's own message is only "not found in known_hosts")."""

    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> Never:
        raise ShellError(
            f"the host key of {hostname} is not in ~/.ssh/known_hosts: unknown hosts are refused "
            "(log in once with ssh, or add the key with ssh-keyscan)"
        )


class PublicKeySession(SshParamikoSession):
    """proxmoxer's paramiko session, logging in with the agent key that matches a public key.

    ``accept_unknown_host_keys`` (``proxmox check --prepare-e2e`` only: the lab VM has a new host key on every
    boot): the host key is not checked against known_hosts. Nothing is saved either; the login is still by key.
    """

    def __init__(
        self,
        host: str,
        user: str,
        public_key: Path,
        port: int,
        timeout: int,
        *,
        accept_unknown_host_keys: bool = False,
    ):
        """Create the session; the connection is made by ``connect``."""
        self.public_key_file = public_key
        self.accept_unknown_host_keys = accept_unknown_host_keys
        super().__init__(host, user, port=port, timeout=timeout)  # connects

    def _connect(self) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        if self.accept_unknown_host_keys:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # noqa: S507 - the lab only, in memory
        else:
            client.load_system_host_keys()
            client.set_missing_host_key_policy(_RefuseUnknownHost())
        agent = paramiko.Agent()
        try:
            key = self._agent_key(agent)
            try:
                # The key signs the login through the agent, so the agent stays open until connected.
                client.connect(
                    self.host,
                    username=self.user,
                    pkey=key,
                    allow_agent=False,
                    look_for_keys=False,
                    timeout=self.timeout,
                    port=self.port,
                )
                transport = client.get_transport()
                if transport is None:
                    raise ShellError(f"the connection to {self.host} was lost right after the login")
                # A keepalive packet on an idle connection: a path that has died gets noticed by the TCP stack, which
                # closes the connection (see ``_collect``). Paramiko does not check the replies itself.
                transport.set_keepalive(KEEPALIVE_INTERVAL)
            except paramiko.BadAuthenticationType as exc:  # the host key was accepted before this
                offered = ", ".join(exc.allowed_types) or "nothing"
                raise ShellError(
                    f"{self.host} does not allow a login with a key as {self.user}: it offers {offered}"
                ) from exc
            except paramiko.AuthenticationException as exc:
                raise ShellError(
                    f"{self.host} rejected the SSH key {fingerprint(key)} ({self.public_key_file}) "
                    f"for {self.user}: {exc}"
                ) from exc
        finally:
            agent.close()
        return client

    def _agent_key(self, agent: paramiko.Agent) -> paramiko.AgentKey:
        return find_agent_key(agent, self.public_key_file)

    def close(self) -> None:
        """Close the connection (the process ends it anyway; a library user that opens many sessions should)."""
        self.ssh_client.close()

    def run(
        self,
        command: list[str],
        *,
        stdin: bytes | None = None,
        timeout: float | None = DEFAULT_TIMEOUT,
        on_output: Output | None = None,
        sleep: Callable[[float], None] = _real_sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> tuple[str, str, int]:
        """Run a command; returns its output, error output and exit status.

        ``stdin`` is sent to the command, then its standard input is closed (also without
        ``stdin``, so nothing waits for input). ``on_output`` gets every line of output as it
        arrives. A command that runs longer than ``timeout`` seconds (None: no limit) is
        abandoned with a ShellError; it may still run on the node.
        """
        transport = self.ssh_client.get_transport()
        if transport is None:
            raise paramiko.SSHException("the connection is closed")
        channel = transport.open_session()
        try:
            channel.settimeout(timeout)
            channel.exec_command(shlex.join(command))
            if stdin:
                channel.sendall(stdin)
            channel.shutdown_write()
            return _collect(channel, command, timeout, on_output, sleep, monotonic, alive=transport.is_active)
        finally:
            channel.close()


def _collect(
    channel: Any,
    command: list[str],
    timeout: float | None,
    on_output: Output | None,
    sleep: Callable[[float], None],
    monotonic: Callable[[], float],
    *,
    alive: Callable[[], bool],
) -> tuple[str, str, int]:
    """Read both streams of ``channel`` until the command has exited and everything is read.

    ``alive`` tells whether the connection is still up: when it is not, the command is abandoned at once (it may
    still run on the node), not at the deadline.
    """
    streams = {"stdout": _Stream(on_output), "stderr": _Stream(on_output)}
    deadline = None if timeout is None else monotonic() + timeout
    while True:
        # Looked at before reading: the exit status arrives after all output, so once it is
        # there, a read that finds nothing means everything has been read.
        exited = channel.exit_status_ready()
        busy = False
        if channel.recv_ready():
            streams["stdout"].feed(channel.recv(_CHUNK))
            busy = True
        if channel.recv_stderr_ready():
            streams["stderr"].feed(channel.recv_stderr(_CHUNK))
            busy = True
        if exited and not busy:
            break
        if not alive():
            raise ShellError(f"the connection to the node was lost while {_short(command)} ran; it may still run")
        if deadline is not None and monotonic() >= deadline:
            raise ShellError(f"{_short(command)} did not finish within {timeout:g} seconds; it was abandoned")
        if not busy:
            sleep(READ_INTERVAL)
    return streams["stdout"].text(), streams["stderr"].text(), channel.recv_exit_status()


MAX_KEPT_OUTPUT = 1024 * 1024  # bytes of a stream that ``_Stream`` keeps (the end of it); the rest has been passed on


class _Stream:
    """The output of one stream, collected; complete lines go to ``on_output`` as they arrive.

    Only the last ``MAX_KEPT_OUTPUT`` bytes are kept: a script that prints without end must not use up the memory
    of this process. Every caller reads the end of the output (its last line, an error text); ``on_output`` gets
    everything, a line that is longer than the limit in pieces.
    """

    def __init__(self, on_output: Output | None) -> None:
        self._data = bytearray()
        self._on_output = on_output
        self._sent = 0  # bytes already passed on as lines
        self._truncated = False

    def feed(self, data: bytes) -> None:
        self._data += data
        if self._on_output is not None:
            end = self._data.rfind(b"\n", self._sent) + 1
            if end > self._sent:
                # split at newlines only: a "\r" (a progress bar) stays part of its line
                for line in self._data[self._sent : end - 1].decode("utf-8", "replace").split("\n"):
                    self._on_output(line)
                self._sent = end
            if len(self._data) - self._sent > MAX_KEPT_OUTPUT:  # no end of line in sight: pass it on in pieces
                self._on_output(self._data[self._sent :].decode("utf-8", "replace"))
                self._sent = len(self._data)
        excess = len(self._data) - MAX_KEPT_OUTPUT
        if excess > 0:  # what is dropped has been passed on (or nobody wants lines): ``_sent`` never exceeds it
            del self._data[:excess]
            self._sent = max(0, self._sent - excess)
            self._truncated = True

    def text(self) -> str:
        if self._on_output is not None and self._sent < len(self._data):
            self._on_output(self._data[self._sent :].decode("utf-8", "replace"))
            self._sent = len(self._data)
        text = self._data.decode("utf-8", "replace")
        return f"[... earlier output left out ...]\n{text}" if self._truncated else text


def _short(command: list[str]) -> str:
    text = shlex.join(command)
    return f"`{text}`" if len(text) <= 80 else f"`{text[:77]}...`"


def fingerprint(key: paramiko.PKey) -> str:
    """The key's SHA-256 fingerprint as ``ssh-add -l`` and ``ssh-keygen -l`` print it."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")


def find_agent_key(agent: paramiko.Agent, public_key_file: Path) -> paramiko.AgentKey:
    """The agent's private key that belongs to the public key file; ShellError if there is none."""
    try:
        fields = public_key_file.read_text(encoding="utf-8").split()
        wanted = base64.b64decode(fields[1], validate=True)
    except (OSError, IndexError, ValueError) as exc:
        raise ShellError(f"{public_key_file} is not an OpenSSH public key file") from exc
    for key in agent.get_keys():
        if key.asbytes() == wanted:
            return key
    raise ShellError(
        f"the SSH agent has no private key for {public_key_file}; load it with ssh-add (is SSH_AUTH_SOCK set?)"
    )


def agent_has_key(public_key_file: Path) -> None:
    """Return if the SSH agent holds the private key of the public key file and signs correctly with it.

    The login is a signature by the agent, so the agent is asked for one over random data, which is verified
    with the public key. Otherwise ShellError.
    """
    agent = paramiko.Agent()
    try:
        key = find_agent_key(agent, public_key_file)
        _check_signature(key, public_key_file)
    finally:
        agent.close()


def _check_signature(key: paramiko.AgentKey, public_key_file: Path) -> None:
    data = os.urandom(32)
    try:
        signature = key.sign_ssh_data(data, "rsa-sha2-256" if key.get_name() == "ssh-rsa" else None)
    except paramiko.SSHException as exc:
        raise ShellError(f"the SSH agent would not sign with the key {fingerprint(key)}: {exc}") from exc
    raw: Any = signature  # the agent's reply: bytes (paramiko's stub says Message)
    public = paramiko.PKey.from_type_string(key.get_name(), key.asbytes())
    if not public.verify_ssh_sig(data, paramiko.Message(raw)):
        raise ShellError(
            f"the SSH agent signed with the key {fingerprint(key)}, but the signature does not verify with "
            f"{public_key_file}: a login with it would be rejected"
        )


def connect_with_public_key(config: SshConfig, *, accept_unknown_host_keys: bool = False) -> PublicKeySession:
    """Log in with the agent key matching the configured public key."""
    return PublicKeySession(
        config.host,
        config.user,
        config.public_key,
        config.port,
        CONNECT_TIMEOUT,
        accept_unknown_host_keys=accept_unknown_host_keys,
    )
