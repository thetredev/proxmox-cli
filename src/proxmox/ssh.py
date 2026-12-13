"""Running commands on the node over SSH, for what the Proxmox API cannot do.

That is: reading and writing the raw ``lxc.*`` and ``devN`` lines of a CT's config file (see
``ct_raw``), the ``bootstrap`` scripts (``pct mount``, ``systemd-nspawn``, ``pct exec``) and the
internet check (``ping`` inside the CT). The login uses the key from ``PROXMOX_SSH_PUBKEY``: the
public key file picks the matching private key from the SSH agent, so no private key is read from
disk or stored here. The node's host key must already be in ``known_hosts`` (the user's file or the
system-wide one); an unknown
host is refused instead of trusted.

Every command runs in its own SSH channel. Data the command needs (a script, a config file) is
sent on its standard input, never as an argument: arguments are visible to every user of the node
(``ps``) and limited in size. Standard output and error are read as they arrive, both at once,
so a chatty command cannot block on a full channel, and every command has a timeout.

The connection is made when the first command runs.
"""

import hashlib
import logging
import shlex
import time
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Protocol

lazy import paramiko

from proxmox.config import SshConfig
from proxmox.ct_raw import conf_path
from proxmox.plan_model import CHECK_FAILED, CHECK_OK, Check
from proxmox.report import Output
lazy from proxmox.ssh_session import connect_with_public_key

log = logging.getLogger(__name__)

CONNECT_TIMEOUT = 10  # seconds
LOCK_TIMEOUT = 10  # seconds to wait for Proxmox's own lock on the CT config
DEFAULT_TIMEOUT = 120.0  # seconds a command may take, unless the caller says otherwise
READ_INTERVAL = 0.05  # seconds between looks at a channel that has nothing to read

# Arguments: the config file, the lock file, the digest the file must have. The new content comes
# on standard input. Refuses to write if the file changed since it was read (Proxmox and this tool
# take the same lock). Like Proxmox's own file_set_contents, the new content goes to a temporary
# file next to the config, which then replaces it: a failure halfway leaves the old file intact.
WRITE_SCRIPT = """\
set -eu
mkdir -p "$(dirname "$2")"
exec 9>"$2"
timeout {timeout} flock 9 || {{ echo "cannot lock the CT config" >&2; exit 4; }}
locked=$(sed -n '/^\\[/q; /^lock:/{{s/^lock: *//p;q}}' "$1")
[ -z "$locked" ] || {{ echo "the CT is locked ($locked) by Proxmox; nothing was written" >&2; exit 5; }}
[ "$(sha256sum "$1" | cut -d' ' -f1)" = "$3" ] || {{ echo "the CT config changed" >&2; exit 3; }}
tmp="$1.tmp.$$"
trap 'rm -f "$tmp"' EXIT
cat > "$tmp"
mv -f "$tmp" "$1"
"""
EXIT_CHANGED = 3
EXIT_LOCKED = 5  # the main section of the config has a ``lock:`` line (a backup, snapshot, migration, ...)

# A shell script for ``sh -e -c`` that runs the script it reads from standard input. The script is
# read completely first, so a command in it that reads standard input gets end-of-file instead of
# the rest of the script; it is never an argument (see the module docstring).
STDIN_SCRIPT = 'script=$(cat)\neval "$script"\n'


class ShellError(Exception):
    """A command on the node could not be run, or failed."""


def loggable(command: list[str]) -> str:
    """``command`` for a log line: a script argument (one with a newline) is shown as its size and
    SHA-256 instead of its text, which is long and not for the log."""
    shown = [
        f"<script: {len(argument.encode())} bytes, sha256 {hashlib.sha256(argument.encode()).hexdigest()[:12]}>"
        if "\n" in argument
        else shlex.quote(argument)
        for argument in command
    ]
    return " ".join(shown)


class Session(Protocol):
    """What ``NodeShell`` runs commands with (``PublicKeySession``; a fake in tests)."""

    def run(
        self,
        command: list[str],
        *,
        stdin: bytes | None = ...,
        timeout: float | None = ...,
        on_output: Output | None = ...,
    ) -> tuple[str, str, int]:
        """Run ``command`` on the node; return its output, error output and exit status."""
        ...

    def close(self) -> None:
        """Close the connection."""
        ...


Connect = Callable[[SshConfig], Session]


class Shell(Protocol):
    """What the rest of the code needs of the node's shell (``NodeShell``; a fake in tests)."""

    def run(
        self,
        command: list[str],
        *,
        stdin: bytes | None = ...,
        timeout: float | None = ...,
        on_output: Output | None = ...,
    ) -> tuple[str, str, int]:
        """Run ``command`` on the node; return its output, error output and exit status."""
        ...

    def check(self) -> Check:
        """Check that the login works."""
        ...

    def ensure_node(self, node: str) -> None:
        """Raise ``ShellError`` unless the login reaches ``node`` (a guest on another node cannot be reached)."""
        ...

    def read_ct_config(self, node: str, vmid: int) -> str:
        """Read the config file of the CT."""
        ...

    def write_ct_config(self, node: str, vmid: int, previous: str, text: str) -> None:
        """Replace the config file of the CT, if it is still ``previous``."""
        ...


class NodeShell:
    """Reads and writes CT config files on the node as the configured SSH user (root)."""

    def __init__(self, config: SshConfig, connect: Connect | None = None) -> None:
        """Remember the login settings; the connection opens on first use."""
        self._config = config
        self._connect = connect  # None: ssh_session.connect_with_public_key, imported when needed
        self._session: Session | None = None
        self._local_node: str | None = None  # looked up once: the node the login reaches

    def close(self) -> None:
        """Close the connection, if one is open; the next command connects again.

        A short-lived command ends the connection with its process; a library user that makes many shells should
        call this for each one.
        """
        if self._session is not None:
            self._session.close()
            self._session = None

    def run(
        self,
        command: list[str],
        *,
        stdin: bytes | None = None,
        timeout: float | None = DEFAULT_TIMEOUT,
        on_output: Output | None = None,
    ) -> tuple[str, str, int]:
        """Run a command on the node; arguments are quoted, never interpreted by a shell.

        See ``PublicKeySession.run`` for ``stdin``, ``timeout`` and ``on_output``.
        """
        started = time.monotonic()
        try:
            if self._session is None:
                self._session = (self._connect or connect_with_public_key)(self._config)
            result = self._session.run(command, stdin=stdin, timeout=timeout, on_output=on_output)
        except (paramiko.SSHException, OSError, EOFError) as exc:
            self._session = None
            raise ShellError(
                f"SSH to {self._config.user}@{self._config.host}:{self._config.port} failed: {exc}"
            ) from exc
        log.debug(
            "ssh %s%s: exit status %d (%.2f s)",
            loggable(command),
            f" <{len(stdin)} bytes on stdin>" if stdin else "",
            result[2],
            time.monotonic() - started,
        )
        return result

    def check(self) -> Check:
        """Whether the node can be reached and the user may change CT configs (root)."""
        subject = "lxc"
        try:
            stdout, _, status = self.run(["id", "-u"])
        except ShellError as exc:
            return Check(subject, CHECK_FAILED, str(exc))
        where = f"{self._config.user}@{self._config.host}"
        if status != 0 or stdout.strip() != "0":
            return Check(subject, CHECK_FAILED, f"{where} must be root to edit CT configs over SSH")
        return Check(subject, CHECK_OK, f"raw LXC options are written over SSH as {where}")

    def local_node(self) -> str:
        """The name of the node the SSH login reaches: ``/etc/pve/local`` links to its own directory.

        A host of a cluster reaches only its own node's guests through ``pct`` and its own lock files, so the
        login's node and a guest's node have to be the same for SSH work on the guest.
        """
        if self._local_node is None:
            stdout, stderr, status = self.run(["readlink", "/etc/pve/local"])
            name = PurePosixPath(stdout.strip()).name
            if status != 0 or not name:
                where = f"{self._config.user}@{self._config.host}"
                raise ShellError(f"cannot tell which node {where} is: {stderr.strip() or f'exit status {status}'}")
            self._local_node = name
        return self._local_node

    def ensure_node(self, node: str) -> None:
        """Raise ``ShellError`` unless the SSH login reaches ``node``, the node the guest is on."""
        local = self.local_node()
        if local != node:
            raise ShellError(
                f"the guest is on node {node}, but the SSH login (PROXMOX_HOST={self._config.host}) reaches node "
                f"{local}: this step needs a host of node {node}"
            )

    def read_ct_config(self, node: str, vmid: int) -> str:
        """The text of the CT's config file, read over SSH."""
        self.ensure_node(node)
        path = conf_path(node, vmid)
        stdout, stderr, status = self.run(["cat", path])
        if status != 0:
            raise ShellError(f"cannot read {path}: {stderr.strip() or f'exit status {status}'}")
        return stdout

    def write_ct_config(self, node: str, vmid: int, previous: str, text: str) -> None:
        """Replace the config file, but only if it still has the content ``previous``."""
        self.ensure_node(node)
        path = conf_path(node, vmid)
        digest = hashlib.sha256(previous.encode("utf-8")).hexdigest()
        lock = f"/run/lock/lxc/pve-config-{vmid}.lock"
        script = WRITE_SCRIPT.format(timeout=LOCK_TIMEOUT)
        _, stderr, status = self.run(["sh", "-c", script, "sh", path, lock, digest], stdin=text.encode("utf-8"))
        if status == EXIT_CHANGED:
            raise ShellError(f"{path} changed while it was being updated; nothing was written")
        if status == EXIT_LOCKED:
            raise ShellError(f"cannot write {path}: {stderr.strip()}")
        if status != 0:
            raise ShellError(f"cannot write {path}: {stderr.strip() or f'exit status {status}'}")


def create_shell(ssh: SshConfig | None, *, accept_unknown_host_keys: bool = False) -> NodeShell | None:
    """A shell on the node with the SSH login (``Settings.ssh``), or None if none is configured.

    ``accept_unknown_host_keys``: only for the lab VM of ``check --prepare-e2e`` (see ``PublicKeySession``).
    """
    if ssh is None:
        return None
    if not accept_unknown_host_keys:
        return NodeShell(ssh)
    return NodeShell(ssh, connect=_connect_accepting_host_keys)


def _connect_accepting_host_keys(config: SshConfig) -> Session:
    return connect_with_public_key(config, accept_unknown_host_keys=True)
