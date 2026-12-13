import base64
import hashlib
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import paramiko
import pytest

from proxmox import ssh, ssh_session
from proxmox.config import Settings, SshConfig
from proxmox.plan_model import CHECK_FAILED, CHECK_OK
from proxmox.ssh import NodeShell, ShellError
from proxmox.ssh_session import PublicKeySession, agent_has_key, connect_with_public_key

PUBLIC_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@b"
BLOB = base64.b64decode(PUBLIC_KEY.split()[1])


@pytest.fixture
def pubkey(tmp_path: Path) -> Path:
    path = tmp_path / "id_ed25519.pub"
    path.write_text(PUBLIC_KEY + "\n", encoding="utf-8")
    return path


@pytest.fixture
def ssh_config(pubkey: Path) -> SshConfig:
    return SshConfig(host="pve.example.invalid", user="root", port=22, public_key=pubkey)


class FakeAgentKey:
    def __init__(self, blob: bytes) -> None:
        self._blob = blob

    def asbytes(self) -> bytes:
        return self._blob


class FakeAgent:
    keys: list[FakeAgentKey] = []
    closed = 0
    open_now = 0

    def __init__(self):
        type(self).open_now += 1

    def get_keys(self):
        return tuple(self.keys)

    def close(self):
        type(self).closed += 1
        type(self).open_now -= 1


class FakeChannel:
    """A paramiko channel whose output arrives in ``chunks`` of ("stdout"|"stderr", bytes).

    One chunk becomes readable per look (``recv_ready`` / ``recv_stderr_ready``); the exit status
    is ready once every chunk has arrived (``exit_after``: after that many looks, even earlier).
    """

    def __init__(self, stdout: bytes, stderr: bytes, status: int, chunks=None, exit_after=None) -> None:
        self.pending = list(chunks) if chunks is not None else [("stdout", stdout), ("stderr", stderr)]
        self.pending = [(stream, data) for stream, data in self.pending if data]
        self.arrived: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
        self._status = status
        self._exit_after = exit_after
        self.looks = 0
        self.command = None
        self.timeout = "unset"
        self.sent = b""
        self.write_shut = False
        self.closed = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def exec_command(self, command):
        self.command = command

    def sendall(self, data):
        assert not self.write_shut
        self.sent += data

    def shutdown_write(self):
        self.write_shut = True

    def _arrive(self):
        if self.pending:
            stream, data = self.pending.pop(0)
            self.arrived[stream] += data

    def exit_status_ready(self):
        self.looks += 1
        if self._exit_after is not None and self.looks > self._exit_after:
            while self.pending:  # the exit status comes after all output: it has all arrived
                self._arrive()
            return True
        self._arrive()
        return not self.pending

    def recv_ready(self):
        return bool(self.arrived["stdout"])

    def recv_stderr_ready(self):
        return bool(self.arrived["stderr"])

    def recv(self, size):
        data = bytes(self.arrived["stdout"][:size])
        del self.arrived["stdout"][:size]
        return data

    def recv_stderr(self, size):
        data = bytes(self.arrived["stderr"][:size])
        del self.arrived["stderr"][:size]
        return data

    def recv_exit_status(self):
        return self._status

    def close(self):
        self.closed = True


class FakeSshClient:
    instances: list[FakeSshClient] = []
    connect_error: Exception | None = None
    reply = (b"ok\n", b"", 0)
    channel: FakeChannel | None = None  # used instead of one made from `reply`
    closed_transport = False
    transport_dead = False  # the connection was lost (the transport is no longer active)

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple, dict]] = []
        self.channels: list[FakeChannel] = []
        self.keepalive_interval: float | None = None
        type(self).instances.append(self)

    def load_system_host_keys(self):
        self.calls.append(("load_system_host_keys", (), {}))

    def close(self):
        self.calls.append(("close", (), {}))

    def set_missing_host_key_policy(self, policy):
        self.calls.append(("policy", (policy,), {}))

    def connect(self, *args, **kwargs):
        # logging in signs through the agent, so it must still be open (the key uses it)
        assert FakeAgent.open_now == 1, "the SSH agent was closed before the login"
        if self.connect_error:
            raise self.connect_error
        self.calls.append(("connect", args, kwargs))

    def get_transport(self):
        if self.closed_transport:
            return None
        return SimpleNamespace(
            open_session=self._open,
            set_keepalive=lambda interval: setattr(self, "keepalive_interval", interval),
            is_active=lambda: not FakeSshClient.transport_dead,
        )

    def _open(self):
        channel = self.channel or FakeChannel(*self.reply)
        self.channels.append(channel)
        return channel


@pytest.fixture
def fake_paramiko(monkeypatch):
    FakeSshClient.instances = []
    FakeSshClient.connect_error = None
    FakeSshClient.reply = (b"ok\n", b"", 0)
    FakeSshClient.channel = None
    FakeSshClient.closed_transport = False
    FakeSshClient.transport_dead = False
    FakeAgent.keys = [FakeAgentKey(b"another key"), FakeAgentKey(BLOB)]
    FakeAgent.closed = 0
    FakeAgent.open_now = 0
    monkeypatch.setattr(ssh.paramiko, "SSHClient", FakeSshClient)
    monkeypatch.setattr(ssh.paramiko, "Agent", FakeAgent)
    return FakeSshClient


# --- the login -------------------------------------------------------------------------


def test_the_session_logs_in_with_the_agent_key_of_the_public_key(fake_paramiko, pubkey):
    PublicKeySession("pve.example.invalid", "root", pubkey, 2222, 7)

    (client,) = fake_paramiko.instances
    names = [name for name, _, _ in client.calls]
    assert names == ["load_system_host_keys", "policy", "connect"]
    assert isinstance(client.calls[1][1][0], paramiko.RejectPolicy)  # unknown hosts are refused
    _, args, kwargs = client.calls[2]
    assert args == ("pve.example.invalid",)
    assert kwargs["username"] == "root" and kwargs["port"] == 2222 and kwargs["timeout"] == 7
    assert kwargs["pkey"].asbytes() == BLOB
    assert kwargs["allow_agent"] is False and kwargs["look_for_keys"] is False
    assert FakeAgent.closed == 1
    assert client.keepalive_interval == ssh_session.KEEPALIVE_INTERVAL  # a dead path is noticed, not waited for


def test_a_key_that_the_agent_does_not_have_is_an_error(fake_paramiko, pubkey):
    FakeAgent.keys = [FakeAgentKey(b"another key")]

    with pytest.raises(ShellError, match=r"agent has no private key for .*id_ed25519\.pub.*ssh-add"):
        PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)

    assert FakeAgent.closed == 1


@pytest.mark.parametrize("content", ["", "ssh-ed25519\n", "ssh-ed25519 not-base64!!\n"])
def test_a_file_that_is_not_a_public_key_is_an_error(fake_paramiko, tmp_path, content):
    path = tmp_path / "key.pub"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ShellError, match="is not an OpenSSH public key file"):
        PublicKeySession("pve.example.invalid", "root", path, 22, 5)


def test_a_missing_public_key_file_is_an_error(fake_paramiko, tmp_path):
    with pytest.raises(ShellError, match="is not an OpenSSH public key file"):
        PublicKeySession("pve.example.invalid", "root", tmp_path / "missing.pub", 22, 5)


def test_a_command_is_quoted_and_its_result_returned(fake_paramiko, pubkey):
    fake_paramiko.reply = (b"out\n", b"err\n", 3)
    session = PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)

    result = session.run(["printf", "%s", "a b'c"], sleep=lambda seconds: pytest.fail("it slept"))

    assert result == ("out\n", "err\n", 3)
    channel = fake_paramiko.instances[0].channels[0]
    assert channel.command == "printf %s 'a b'\"'\"'c'"
    assert channel.timeout == ssh.DEFAULT_TIMEOUT
    assert channel.sent == b"" and channel.write_shut  # nothing waits for input
    assert channel.closed


def session_with(fake_paramiko, pubkey, channel: FakeChannel) -> PublicKeySession:
    fake_paramiko.channel = channel
    return PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)


def test_stdin_is_sent_and_then_closed(fake_paramiko, pubkey):
    channel = FakeChannel(b"", b"", 0)
    session = session_with(fake_paramiko, pubkey, channel)

    session.run(["cat"], stdin=b"the script\n")

    assert channel.sent == b"the script\n" and channel.write_shut


def test_both_streams_are_read_as_they_arrive(fake_paramiko, pubkey):
    chunks = [("stderr", b"e1\n"), ("stdout", b"o1\no"), ("stderr", b"e2\n"), ("stdout", b"2\n"), ("stdout", b"tail")]
    channel = FakeChannel(b"", b"", 0, chunks=chunks)
    session = session_with(fake_paramiko, pubkey, channel)
    lines = []

    stdout, stderr, status = session.run(["x"], on_output=lines.append, sleep=lambda seconds: None)

    assert (stdout, stderr, status) == ("o1\no2\ntail", "e1\ne2\n", 0)
    assert lines == ["e1", "o1", "e2", "o2", "tail"]  # in the order they arrived; the rest at the end


def test_output_that_arrives_with_the_exit_status_is_not_lost(fake_paramiko, pubkey):
    # the exit status is ready before the last chunks were read
    channel = FakeChannel(b"", b"", 0, chunks=[("stdout", b"a"), ("stdout", b"b"), ("stderr", b"c")], exit_after=1)
    session = session_with(fake_paramiko, pubkey, channel)

    assert session.run(["x"], sleep=lambda seconds: None) == ("ab", "c", 0)


def test_a_quiet_channel_is_waited_for_without_spinning(fake_paramiko, pubkey):
    channel = FakeChannel(b"", b"", 0, chunks=[("stdout", b""), ("stdout", b"late")])
    channel.pending = [("stdout", b"")] * 3 + [("stdout", b"late")]
    session = session_with(fake_paramiko, pubkey, channel)
    sleeps = []

    assert session.run(["x"], sleep=sleeps.append)[0] == "late"
    assert sleeps and set(sleeps) == {ssh.READ_INTERVAL}


def test_a_command_that_takes_too_long_is_abandoned(fake_paramiko, pubkey):
    channel = FakeChannel(b"", b"", 0, chunks=[("stdout", b"")] * 100)
    channel.pending = [("stdout", b"")] * 100  # never finishes
    session = session_with(fake_paramiko, pubkey, channel)
    clock = iter(range(1000))

    with pytest.raises(ShellError, match=r"`sleep 99` did not finish within 3 seconds; it was abandoned"):
        session.run(["sleep", "99"], timeout=3, sleep=lambda seconds: None, monotonic=lambda: next(clock))

    assert channel.closed and channel.timeout == 3


def test_without_a_timeout_a_command_may_take_as_long_as_it_needs(fake_paramiko, pubkey):
    channel = FakeChannel(b"done", b"", 0)
    session = session_with(fake_paramiko, pubkey, channel)

    assert session.run(["x"], timeout=None, monotonic=lambda: pytest.fail("it looked at the clock"))[0] == "done"
    assert channel.timeout is None


def test_a_long_command_is_shortened_in_the_timeout_message(fake_paramiko, pubkey):
    channel = FakeChannel(b"", b"", 0)
    channel.pending = [("stdout", b"")] * 10
    session = session_with(fake_paramiko, pubkey, channel)
    clock = iter(range(1000))

    with pytest.raises(ShellError, match=r"`echo a{72}\.\.\.` did not finish"):
        session.run(["echo", "a" * 200], timeout=1, sleep=lambda seconds: None, monotonic=lambda: next(clock))


def test_a_closed_connection_is_an_ssh_error(fake_paramiko, pubkey):
    session = PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)
    fake_paramiko.closed_transport = True

    with pytest.raises(paramiko.SSHException, match="the connection is closed"):
        session.run(["true"])


def test_output_that_is_not_utf8_is_still_shown(fake_paramiko, pubkey):
    channel = FakeChannel(b"caf\xe9\n", b"", 0)
    session = session_with(fake_paramiko, pubkey, channel)
    lines = []

    assert session.run(["x"], on_output=lines.append)[0] == "caf\ufffd\n"
    assert lines == ["caf\ufffd"]


# --- the shell -------------------------------------------------------------------------


class FakeSession:
    """What ``connect`` returns: answers commands from a script of (stdout, stderr, status)."""

    def __init__(self, *replies: tuple[str, str, int], local: str = "nodes/pve\n") -> None:
        self.replies = list(replies)
        self.commands: list[list[str]] = []
        self.options: list[dict] = []
        self.local = local  # what ``readlink /etc/pve/local`` answers: the node the login reaches
        self.lookups = 0
        self.closed = 0

    def close(self):
        self.closed += 1

    def run(self, command, **options):
        if command == ["readlink", "/etc/pve/local"]:  # not a reply of the script, and not in ``commands``
            self.lookups += 1
            return self.local, "", 0
        self.commands.append(command)
        self.options.append(options)
        return self.replies.pop(0)


def shell_with(session: FakeSession, config: SshConfig) -> tuple[NodeShell, list[SshConfig]]:
    connections: list[SshConfig] = []

    def connect(used: SshConfig) -> FakeSession:
        connections.append(used)
        return session

    return NodeShell(config, connect), connections


def test_the_connection_is_made_once_and_only_when_needed(ssh_config):
    session = FakeSession(("a", "", 0), ("b", "", 0))
    shell, connections = shell_with(session, ssh_config)
    assert connections == []

    assert shell.run(["echo", "a"])[0] == "a"
    assert shell.run(["echo", "b"])[0] == "b"

    assert connections == [ssh_config]


def test_script_arguments_are_logged_as_their_size_and_digest():
    digest = hashlib.sha256(b"set -eu\nexit 0\n").hexdigest()[:12]
    assert ssh.loggable(["sh", "-c", "set -eu\nexit 0\n", "sh", "/a b"]) == (
        f"sh -c <script: 15 bytes, sha256 {digest}> sh '/a b'"
    )


def test_the_write_script_never_reaches_the_debug_log(ssh_config, caplog):
    caplog.set_level("DEBUG", logger="proxmox")
    shell, _ = shell_with(FakeSession(("", "", 0)), ssh_config)

    shell.write_ct_config("pve", 100, "old\n", "lxc.secret: x\n")

    assert "ssh sh -c <script: " in caplog.text and "on stdin>" in caplog.text
    assert "flock" not in caplog.text and "lxc.secret" not in caplog.text


def test_the_shell_passes_stdin_timeout_and_output_on_and_logs_the_command(ssh_config, caplog):
    caplog.set_level("DEBUG", logger="proxmox")
    session = FakeSession(("", "", 0), ("", "", 5))
    shell, _ = shell_with(session, ssh_config)

    shell.run(["sh", "-s"], stdin=b"echo hi\n", timeout=7, on_output=print)
    shell.run(["true"])

    assert session.options == [
        {"stdin": b"echo hi\n", "timeout": 7, "on_output": print},
        {"stdin": None, "timeout": ssh.DEFAULT_TIMEOUT, "on_output": None},
    ]
    assert "ssh sh -s <8 bytes on stdin>: exit status 0" in caplog.text
    assert "ssh true: exit status 5" in caplog.text


@pytest.mark.parametrize("error", [paramiko.SSHException("bad host key"), OSError("no route"), EOFError()])
def test_connection_errors_are_shell_errors_and_the_next_call_reconnects(ssh_config, error):
    attempts = []

    def connect(config):
        attempts.append(config)
        if len(attempts) == 1:
            raise error
        return FakeSession(("ok", "", 0))

    shell = NodeShell(ssh_config, connect)

    with pytest.raises(ShellError, match=r"SSH to root@pve\.example\.invalid:22 failed"):
        shell.run(["true"])
    assert shell.run(["true"])[0] == "ok"
    assert len(attempts) == 2


def test_a_dropped_connection_is_a_shell_error(ssh_config):
    class Broken(FakeSession):
        def run(self, command, **options):
            raise paramiko.SSHException("session closed")

    shell, _ = shell_with(Broken(), ssh_config)

    with pytest.raises(ShellError, match="session closed"):
        shell.run(["true"])


def test_check_passes_for_root(ssh_config):
    shell, _ = shell_with(FakeSession(("0\n", "", 0)), ssh_config)

    check = shell.check()

    assert (check.subject, check.status) == ("lxc", CHECK_OK)
    assert "over SSH as root@pve.example.invalid" in check.detail


@pytest.mark.parametrize("reply", [("1000\n", "", 0), ("", "id: oops", 1)])
def test_check_fails_for_anyone_but_root(ssh_config, reply):
    shell, _ = shell_with(FakeSession(reply), ssh_config)

    check = shell.check()

    assert check.status == CHECK_FAILED
    assert "must be root to edit CT configs over SSH" in check.detail


def test_check_fails_when_the_node_cannot_be_reached(ssh_config):
    def connect(config):
        raise OSError("connection refused")

    check = NodeShell(ssh_config, connect).check()

    assert check.status == CHECK_FAILED and "connection refused" in check.detail


def test_reading_a_ct_config(ssh_config):
    session = FakeSession(("arch: amd64\n", "", 0))
    shell, _ = shell_with(session, ssh_config)

    assert shell.read_ct_config("pve", 100) == "arch: amd64\n"
    assert session.commands == [["cat", "/etc/pve/nodes/pve/lxc/100.conf"]]


def test_a_ct_config_that_cannot_be_read_is_an_error(ssh_config):
    shell, _ = shell_with(FakeSession(("", "cat: No such file or directory\n", 1)), ssh_config)

    with pytest.raises(ShellError, match=r"cannot read /etc/pve/nodes/pve/lxc/100\.conf: cat: No such"):
        shell.read_ct_config("pve", 100)


def test_writing_a_ct_config_sends_the_digest_of_what_was_read(ssh_config):
    session = FakeSession(("", "", 0))
    shell, _ = shell_with(session, ssh_config)

    shell.write_ct_config("pve", 100, "old\n", "new\n")

    (command,) = session.commands
    assert command[:3] == ["sh", "-c", ssh.WRITE_SCRIPT.format(timeout=ssh.LOCK_TIMEOUT)]
    assert command[3:] == [
        "sh",
        "/etc/pve/nodes/pve/lxc/100.conf",
        "/run/lock/lxc/pve-config-100.lock",
        hashlib.sha256(b"old\n").hexdigest(),
    ]
    assert session.options[0]["stdin"] == b"new\n"  # the content is never an argument


def test_a_config_that_changed_is_reported_as_such(ssh_config):
    shell, _ = shell_with(FakeSession(("", "the CT config changed\n", ssh.EXIT_CHANGED)), ssh_config)

    with pytest.raises(ShellError, match="changed while it was being updated; nothing was written"):
        shell.write_ct_config("pve", 100, "old", "new")


def test_a_failing_write_is_an_error(ssh_config):
    shell, _ = shell_with(FakeSession(("", "cannot lock the CT config\n", 4)), ssh_config)

    with pytest.raises(ShellError, match=r"cannot write .*100.conf: cannot lock the CT config"):
        shell.write_ct_config("pve", 100, "old", "new")


def test_a_failing_write_without_a_message_shows_the_status(ssh_config):
    shell, _ = shell_with(FakeSession(("", "", 9)), ssh_config)

    with pytest.raises(ShellError, match="exit status 9"):
        shell.write_ct_config("pve", 100, "old", "new")


# --- the script that writes the file (run for real, on temporary files) -----------------


def run_script(tmp_path: Path, conf: Path, expected: str, text: str) -> subprocess.CompletedProcess:
    digest = hashlib.sha256(expected.encode()).hexdigest()
    lock = tmp_path / "locks" / "pve-config-100.lock"
    script = ssh.WRITE_SCRIPT.format(timeout=1)
    return subprocess.run(
        ["sh", "-c", script, "sh", str(conf), str(lock), digest],
        input=text,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_script_replaces_a_file_that_is_as_expected(tmp_path):
    conf = tmp_path / "100.conf"
    conf.write_text("a: 1\n\n", encoding="utf-8")

    result = run_script(tmp_path, conf, "a: 1\n\n", "a: 1\nlxc.x: $y 'z' \"q\"\n\n")

    assert result.returncode == 0, result.stderr
    assert conf.read_text(encoding="utf-8") == "a: 1\nlxc.x: $y 'z' \"q\"\n\n"
    assert (tmp_path / "locks" / "pve-config-100.lock").exists()
    assert sorted(path.name for path in tmp_path.iterdir()) == ["100.conf", "locks"]  # no temporary file left


def test_the_script_replaces_the_file_instead_of_rewriting_it(tmp_path):
    conf = tmp_path / "100.conf"
    conf.write_text("a: 1\n", encoding="utf-8")
    before = conf.stat().st_ino

    assert run_script(tmp_path, conf, "a: 1\n", "b: 2\n").returncode == 0

    assert conf.stat().st_ino != before  # a new file was renamed into place


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write into a read-only directory")
def test_a_write_that_fails_keeps_the_old_file(tmp_path):
    folder = tmp_path / "nodes"
    folder.mkdir()
    conf = folder / "100.conf"
    conf.write_text("a: 1\n", encoding="utf-8")
    folder.chmod(0o555)  # the temporary file cannot be created
    try:
        result = run_script(tmp_path, conf, "a: 1\n", "b: 2\n")
    finally:
        folder.chmod(0o755)

    assert result.returncode != 0
    assert conf.read_text(encoding="utf-8") == "a: 1\n"
    assert sorted(path.name for path in folder.iterdir()) == ["100.conf"]


def test_a_script_from_stdin_runs_and_commands_in_it_do_not_eat_the_rest(tmp_path):
    script = 'read line || true\necho "after: [$line]"\nfalse\necho never\n'

    result = subprocess.run(
        ["sh", "-e", "-c", ssh.STDIN_SCRIPT], input=script, capture_output=True, text=True, check=False
    )

    assert result.stdout == "after: []\n"  # `read` got end-of-file, not the next line of the script
    assert result.returncode == 1  # `sh -e` stops at the first failing command


def test_the_script_refuses_a_file_that_changed(tmp_path):
    conf = tmp_path / "100.conf"
    conf.write_text("someone else was here\n", encoding="utf-8")

    result = run_script(tmp_path, conf, "a: 1\n", "new\n")

    assert result.returncode == ssh.EXIT_CHANGED
    assert "the CT config changed" in result.stderr
    assert conf.read_text(encoding="utf-8") == "someone else was here\n"


def test_the_script_does_not_wait_forever_for_the_lock(tmp_path):
    conf = tmp_path / "100.conf"
    conf.write_text("a: 1\n", encoding="utf-8")
    lock = tmp_path / "locks" / "pve-config-100.lock"
    lock.parent.mkdir()
    holder = subprocess.Popen(["flock", str(lock), "sleep", "5"])
    try:
        while not lock.exists():
            pass
        result = run_script(tmp_path, conf, "a: 1\n", "new\n")
    finally:
        holder.kill()
        holder.wait()

    assert result.returncode == 4 and "cannot lock" in result.stderr
    assert conf.read_text(encoding="utf-8") == "a: 1\n"


# --- from the environment --------------------------------------------------------------


def test_create_shell_is_none_without_a_public_key(pve_env):
    assert ssh.create_shell(Settings.from_env().ssh) is None


def test_create_shell_uses_the_configured_login(pve_env, pubkey, monkeypatch):
    monkeypatch.setenv("PROXMOX_SSH_PUBKEY", str(pubkey))

    shell = ssh.create_shell(Settings.from_env().ssh)

    assert isinstance(shell, NodeShell)
    assert shell._config == SshConfig(host="pve.example.invalid", user="root", port=22, public_key=pubkey)


def test_connect_with_public_key_uses_the_login(fake_paramiko, ssh_config):
    session = connect_with_public_key(SshConfig(host="h", user="admin", port=2200, public_key=ssh_config.public_key))

    assert isinstance(session, PublicKeySession)
    _, args, kwargs = fake_paramiko.instances[0].calls[-1]
    assert args == ("h",) and kwargs["username"] == "admin" and kwargs["port"] == 2200
    assert kwargs["timeout"] == ssh.CONNECT_TIMEOUT


def test_the_agent_is_closed_after_the_login_even_if_it_fails(fake_paramiko, pubkey):
    fake_paramiko.connect_error = paramiko.AuthenticationException("denied")

    with pytest.raises(
        ShellError,
        match=r"pve\.example\.invalid rejected the SSH key",
    ):
        PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)

    assert FakeAgent.closed == 1 and FakeAgent.open_now == 0


def test_a_rejected_key_is_reported_with_its_fingerprint_and_what_the_server_said(fake_paramiko, pubkey):
    fake_paramiko.connect_error = paramiko.AuthenticationException("Authentication failed.")

    with pytest.raises(
        ShellError,
        match=r"pve\.example\.invalid rejected the SSH key",
    ) as error:
        PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)

    expected = "SHA256:" + base64.b64encode(hashlib.sha256(BLOB).digest()).decode().rstrip("=")
    assert str(error.value) == (
        f"pve.example.invalid rejected the SSH key {expected} ({pubkey}) for root: Authentication failed."
    )


def test_a_server_that_does_not_allow_keys_says_what_it_offers(fake_paramiko, pubkey):
    fake_paramiko.connect_error = paramiko.BadAuthenticationType("bad type", ["password", "keyboard-interactive"])

    with pytest.raises(
        ShellError,
        match=r"pve\.example\.invalid does not allow a login with a key as root: it",
    ) as error:
        PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)

    assert str(error.value) == (
        "pve.example.invalid does not allow a login with a key as root: it offers password, keyboard-interactive"
    )


def test_a_server_that_offers_nothing_is_reported_as_such(fake_paramiko, pubkey):
    fake_paramiko.connect_error = paramiko.BadAuthenticationType("bad type", [])

    with pytest.raises(ShellError, match="it offers nothing"):
        PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5)


def test_an_unknown_host_is_refused_with_a_message_that_says_so():
    policy = ssh_session._RefuseUnknownHost()

    with pytest.raises(ShellError, match=r"host key of pve\.example\.invalid is not in ~/\.ssh/known_hosts"):
        policy.missing_host_key(paramiko.SSHClient(), "pve.example.invalid", paramiko.ECDSAKey.generate())


class SigningAgentKey(FakeAgentKey):
    """An agent key that signs with a real generated key: correctly, badly (``corrupt``) or not at all (``refuse``)."""

    def __init__(self, key: paramiko.PKey, *, corrupt: bool = False, refuse: bool = False) -> None:
        super().__init__(key.asbytes())
        self.key, self.corrupt, self.refuse = key, corrupt, refuse
        self.algorithms: list[str | None] = []

    def get_name(self) -> str:
        return self.key.get_name()

    def sign_ssh_data(self, data: bytes, algorithm: str | None = None) -> bytes:
        self.algorithms.append(algorithm)
        if self.refuse:
            raise paramiko.SSHException("key cannot be used for signing")
        return self.key.sign_ssh_data(data + b"x" if self.corrupt else data, algorithm).asbytes()


def key_file(tmp_path: Path, key: paramiko.PKey) -> Path:
    path = tmp_path / "agent_key.pub"
    path.write_text(f"{key.get_name()} {key.get_base64()} test\n", encoding="utf-8")
    return path


def test_agent_has_key_returns_when_the_agent_holds_the_key_and_signs_with_it(fake_paramiko, tmp_path):
    key = paramiko.ECDSAKey.generate()
    agent_key = SigningAgentKey(key)
    FakeAgent.keys = [FakeAgentKey(b"another key"), agent_key]

    agent_has_key(key_file(tmp_path, key))

    assert FakeAgent.closed == 1 and agent_key.algorithms == [None]


def test_an_rsa_key_is_asked_for_a_sha2_signature(fake_paramiko, tmp_path):
    key = paramiko.RSAKey.generate(2048)
    agent_key = SigningAgentKey(key)
    FakeAgent.keys = [agent_key]

    agent_has_key(key_file(tmp_path, key))

    assert agent_key.algorithms == ["rsa-sha2-256"]


def test_a_signature_that_does_not_verify_is_reported(fake_paramiko, tmp_path):
    key = paramiko.ECDSAKey.generate()
    FakeAgent.keys = [SigningAgentKey(key, corrupt=True)]
    path = key_file(tmp_path, key)

    with pytest.raises(ShellError, match=r"signed with the key SHA256:\S+, but the signature does not verify"):
        agent_has_key(path)

    assert FakeAgent.closed == 1


def test_an_agent_that_refuses_to_sign_is_reported(fake_paramiko, tmp_path):
    key = paramiko.ECDSAKey.generate()
    FakeAgent.keys = [SigningAgentKey(key, refuse=True)]

    with pytest.raises(ShellError, match=r"agent would not sign with the key SHA256:\S+: key cannot be used"):
        agent_has_key(key_file(tmp_path, key))


def test_agent_has_key_raises_and_closes_the_agent_without_it(fake_paramiko, pubkey):
    FakeAgent.keys = []
    with pytest.raises(ShellError, match="no private key"):
        agent_has_key(pubkey)
    assert FakeAgent.closed == 1


def test_the_lab_login_accepts_an_unknown_host_key_and_saves_nothing(fake_paramiko, pubkey):
    PublicKeySession("pve.example.invalid", "root", pubkey, 22, 5, accept_unknown_host_keys=True)

    (client,) = fake_paramiko.instances
    names = [name for name, _, _ in client.calls]
    assert names == ["policy", "connect"]  # no known_hosts is read
    assert isinstance(client.calls[0][1][0], paramiko.AutoAddPolicy)
    assert client.calls[1][2]["pkey"].asbytes() == BLOB  # still a key login


def test_the_shell_for_the_lab_accepts_unknown_host_keys(fake_paramiko, ssh_config):
    shell = ssh.create_shell(ssh_config, accept_unknown_host_keys=True)
    assert shell is not None and shell._connect is not None
    shell._connect(ssh_config)  # what the shell does on its first command

    assert isinstance(fake_paramiko.instances[0].calls[0][1][0], paramiko.AutoAddPolicy)
    strict = ssh.create_shell(ssh_config)
    assert strict is not None and strict._connect is None  # the default login is the strict one
    assert ssh.create_shell(None, accept_unknown_host_keys=True) is None


# --- a stream keeps the end of the output, not all of it ---------------------------------------


def test_a_stream_keeps_everything_that_is_small():
    lines: list[str] = []
    stream = ssh_session._Stream(lines.append)

    stream.feed(b"one\ntwo\npart")
    stream.feed(b"ial")

    assert lines == ["one", "two"]
    assert stream.text() == "one\ntwo\npartial"
    assert lines[-1] == "partial"


def test_a_stream_keeps_only_the_end_of_a_long_output_and_passes_every_line_on(monkeypatch):
    monkeypatch.setattr(ssh_session, "MAX_KEPT_OUTPUT", 100)
    lines: list[str] = []
    stream = ssh_session._Stream(lines.append)

    for number in range(1000):
        stream.feed(f"line {number:04d}\n".encode())

    assert lines == [f"line {number:04d}" for number in range(1000)]  # nothing is lost for the progress output
    text = stream.text()
    assert text.startswith("[... earlier output left out ...]\n")
    assert text.endswith("line 0999\n")
    assert len(text) < 200


def test_a_stream_without_a_listener_keeps_the_end_too(monkeypatch):
    monkeypatch.setattr(ssh_session, "MAX_KEPT_OUTPUT", 10)
    stream = ssh_session._Stream(None)

    stream.feed(b"0123456789abcdef")

    assert stream.text().endswith("6789abcdef")
    assert "left out" in stream.text()


def test_an_endless_line_is_passed_on_in_pieces_and_does_not_grow_the_buffer(monkeypatch):
    monkeypatch.setattr(ssh_session, "MAX_KEPT_OUTPUT", 50)
    pieces: list[str] = []
    stream = ssh_session._Stream(pieces.append)

    for _ in range(20):
        stream.feed(b"x" * 30)  # never a newline

    assert sum(len(piece) for piece in pieces) >= 450
    assert len(stream._data) <= 50


def test_the_node_the_login_reaches_is_looked_up_once(ssh_config):
    session = FakeSession(("arch: amd64\n", "", 0), ("arch: amd64\n", "", 0))
    shell, _ = shell_with(session, ssh_config)

    shell.read_ct_config("pve", 100)
    shell.read_ct_config("pve", 100)

    assert session.lookups == 1
    assert shell.local_node() == "pve"


def test_a_guest_on_another_node_is_refused_before_anything_is_read_or_written(ssh_config):
    session = FakeSession(local="nodes/other\n")
    shell, _ = shell_with(session, ssh_config)

    with pytest.raises(ShellError, match=r"the guest is on node pve, but the SSH login .* reaches node other"):
        shell.read_ct_config("pve", 100)
    with pytest.raises(ShellError, match="this step needs a host of node pve"):
        shell.write_ct_config("pve", 100, "old\n", "new\n")
    assert session.commands == []


def test_a_login_whose_node_cannot_be_named_is_an_error(ssh_config):
    class NoLink(FakeSession):
        def run(self, command, **options):
            if command == ["readlink", "/etc/pve/local"]:
                return "", "readlink: not a symlink\n", 1
            return super().run(command, **options)

    shell, _ = shell_with(NoLink(), ssh_config)

    with pytest.raises(
        ShellError, match=r"cannot tell which node root@pve.example.invalid is: readlink: not a symlink"
    ):
        shell.ensure_node("pve")


def test_a_login_with_no_node_name_is_an_error(ssh_config):
    shell, _ = shell_with(FakeSession(local="\n"), ssh_config)

    with pytest.raises(ShellError, match="cannot tell which node"):
        shell.local_node()


@pytest.mark.parametrize("value", ["backup", "snapshot", "rollback", "migrate"])
def test_the_script_refuses_a_config_that_is_locked_by_proxmox(tmp_path, value):
    conf = tmp_path / "100.conf"
    conf.write_text(f"cores: 2\nlock: {value}\n", encoding="utf-8")
    before = conf.read_text(encoding="utf-8")

    result = run_script(tmp_path, conf, before, "cores: 4\n")

    assert result.returncode == ssh.EXIT_LOCKED
    assert f"the CT is locked ({value}) by Proxmox; nothing was written" in result.stderr
    assert conf.read_text(encoding="utf-8") == before


def test_a_lock_line_in_a_snapshot_section_does_not_block_the_write(tmp_path):
    conf = tmp_path / "100.conf"
    conf.write_text("cores: 2\n\n[before]\nlock: backup\n", encoding="utf-8")

    result = run_script(tmp_path, conf, conf.read_text(encoding="utf-8"), "cores: 4\n\n[before]\nlock: backup\n")

    assert result.returncode == 0, result.stderr
    assert conf.read_text(encoding="utf-8").startswith("cores: 4\n")


def test_a_locked_config_is_reported_as_a_shell_error(ssh_config):
    shell, _ = shell_with(
        FakeSession(("", "the CT is locked (backup) by Proxmox; nothing was written\n", 5)), ssh_config
    )

    with pytest.raises(ShellError, match=r"cannot write .*locked \(backup\) by Proxmox"):
        shell.write_ct_config("pve", 100, "old", "new")


class SilentChannel(FakeChannel):
    """A command that never finishes and never prints: only a lost connection ends its wait."""

    def exit_status_ready(self):
        return False


def test_a_lost_connection_abandons_the_command_at_once(fake_paramiko, pubkey):
    fake_paramiko.channel = SilentChannel(b"", b"", 0)
    fake_paramiko.transport_dead = True
    session = PublicKeySession("pve.example.invalid", "root", pubkey, 22, 7)

    with pytest.raises(ShellError, match=r"the connection to the node was lost while .* ran; it may still run"):
        session.run(["sleep", "999"], timeout=None)


def test_a_connection_that_is_gone_right_after_the_login_is_an_error(fake_paramiko, pubkey):
    fake_paramiko.closed_transport = True

    with pytest.raises(ShellError, match="was lost right after the login"):
        PublicKeySession("pve.example.invalid", "root", pubkey, 22, 7)


def test_closing_a_shell_closes_its_session_once_and_the_next_command_connects_again(ssh_config):
    session = FakeSession(("a\n", "", 0), ("b\n", "", 0))
    connections = []

    def connect(config):
        connections.append(session)
        return session

    shell = NodeShell(ssh_config, connect)
    shell.run(["echo", "a"])
    shell.close()
    shell.close()  # nothing is open the second time
    shell.run(["echo", "b"])

    assert session.closed == 1
    assert len(connections) == 2  # the command after the close made a new connection


def test_a_shell_that_never_connected_has_nothing_to_close(ssh_config):
    NodeShell(ssh_config, lambda config: pytest.fail("no connection")).close()


def test_closing_a_public_key_session_closes_the_paramiko_client(fake_paramiko, pubkey):
    session = PublicKeySession("pve.example.invalid", "root", pubkey, 22, 7)

    session.close()

    assert ("close", (), {}) in fake_paramiko.instances[0].calls
