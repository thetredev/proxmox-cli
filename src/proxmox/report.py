"""How this tool reports what it does, and how it keeps that output safe.

Library code never prints:

- progress for the user goes through a ``progress`` callback (``Progress``); the CLI passes a
  ``Reporter``, which also takes script output (``Reporter.output``);
- warnings and debug detail go through the standard ``logging`` module, under the ``proxmox``
  logger (``logging.getLogger(__name__)`` in each module). ``configure_logging`` sets it up once,
  in ``cli.main``.

Text that comes from the node (a CT description, a task log line, script output) can contain
terminal escape sequences: ``sanitize`` makes them visible instead of letting them act. Secrets
never reach the output: ``redact`` hides them in parameters and values.
"""

import logging
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol, TextIO

Progress = Callable[[str], None]
Output = Callable[[str], None]  # one line of a command's output

LOGGER_NAME = "proxmox"
SSH_LOGGER_NAME = "paramiko"  # its debug log shows how a login went (-v / --log-file): keys tried, methods offered

# How much is shown: QUIET (warnings and errors), NORMAL (progress too) or VERBOSE (debug detail:
# every API call and SSH command). DEBUG is VERBOSE plus where an error was raised.
QUIET = 0
NORMAL = 1
VERBOSE = 2
DEBUG = 3

HIDDEN = "(sensitive)"
# Canonical (HCL) and API names of options whose values are secrets. A key is also sensitive when
# it contains one of SECRET_PARTS, or when it has one of SECRET_WORDS as a whole word (``api_key``,
# ``private-key``, not ``keyctl`` or ``ssh-public-keys``), so a future option is covered by its name.
SENSITIVE_KEYS = frozenset({"password"})
SECRET_PARTS = ("password", "passwd", "passphrase", "token", "secret", "credential", "private", "apikey")
SECRET_WORDS = frozenset({"pass", "pwd", "psk", "key"})
# Names of where a secret is read from, not secrets themselves: they stay visible.
NOT_SECRETS = frozenset({"password_env", "password_file"})
# The values of this map are the author's own, and are secrets as often as not (`db_pass`, `api_key`, ...).
ALL_SECRET_MAPS = (("bootstrap", "variables"),)
_WORDS = re.compile(r"[^a-z0-9]+")
# Not secret, but long and of no help in a log line.
_NOISY_KEYS = frozenset({"ssh-public-keys", "ssh_public_keys", "digest"})
_PATH_SEGMENT = re.compile(r"[.\[\]]")
# C0 and C1 control characters and DEL, except newline and tab.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sanitize(text: str) -> str:
    """``text`` with control characters shown as ``\\xNN``, so it cannot drive the terminal.

    Newlines and tabs stay. Use it on text from the node; colour codes are added afterwards.
    """
    return _CONTROL.sub(lambda match: f"\\x{ord(match[0]):02x}", text)


def terminal_line(line: str) -> str:
    """A line of command output as a terminal would leave it: what follows the last ``\\r``."""
    return sanitize(line.rstrip("\r").rsplit("\r", 1)[-1])


def is_sensitive(key: str) -> bool:
    """Whether an option or parameter named ``key`` holds a secret."""
    lowered = key.lower()
    if lowered in NOT_SECRETS:
        return False
    if lowered in SENSITIVE_KEYS or any(part in lowered for part in SECRET_PARTS):
        return True
    words = {word for word in _WORDS.split(lowered) if word}
    return bool(words & SECRET_WORDS) and "public" not in words


def path_is_sensitive(path: str) -> bool:
    """Whether a change path (``password``, ``a[b].password``) names a secret."""
    return any(is_sensitive(segment) for segment in _PATH_SEGMENT.split(path) if segment)


def _secret_map(parent: str | None, key: str) -> bool:
    return (parent, key) in ALL_SECRET_MAPS


def hide_secrets(value: Any, _parent: str | None = None) -> Any:
    """``value`` with the values of sensitive keys replaced by ``(sensitive)``, at any depth.

    Every value of ``bootstrap.variables`` is hidden whatever its name (see ``ALL_SECRET_MAPS``).
    """
    if isinstance(value, dict):
        return {
            key: HIDDEN
            if is_sensitive(str(key))
            else _all_hidden(item)
            if _secret_map(_parent, str(key))
            else hide_secrets(item, str(key))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [hide_secrets(item, _parent) for item in value]
    return value


def _all_hidden(value: Any) -> Any:
    """A map of the author's own variables with every value hidden (its names stay: they are not secret)."""
    if isinstance(value, dict):
        return dict.fromkeys(value, HIDDEN)
    return HIDDEN


def redact(params: Any, _parent: str | None = None) -> Any:
    """Parameters for a log line or an error message: secrets hidden, noisy values shortened."""
    if isinstance(params, dict):
        return {
            key: HIDDEN
            if is_sensitive(str(key))
            else _all_hidden(item)
            if _secret_map(_parent, str(key))
            else "(...)"
            if key in _NOISY_KEYS
            else redact(item, str(key))
            for key, item in params.items()
        }
    if isinstance(params, list):
        return [redact(item, _parent) for item in params]
    return params


class Terminal(Protocol):
    """Anything that can say whether it is a terminal (a stream)."""

    def isatty(self) -> bool:
        """Whether the stream is a terminal."""
        ...


def use_color(stream: Terminal) -> bool:
    """Colour on a terminal, unless NO_COLOR is set (https://no-color.org)."""
    return stream.isatty() and not os.environ.get("NO_COLOR")


class Reporter:
    """What the CLI passes as ``progress`` (it is a ``Progress``): messages for the user.

    Everything goes to standard error, so standard output only carries a command's result (a
    plan, JSON, a version, a binary diff file). QUIET drops progress and script output; warnings
    (``logging``) and errors still show.
    """

    def __init__(self, verbosity: int = NORMAL) -> None:
        """Create a reporter with the given verbosity."""
        self.verbosity = verbosity

    def __call__(self, text: str) -> None:
        """Report ``text`` (same as ``info``)."""
        self.info(text)

    def info(self, text: str) -> None:
        """Write ``text`` to standard error unless quiet."""
        if self.verbosity > QUIET:
            print(text, file=sys.stderr, flush=True)  # noqa: T201 - the one place messages are printed

    def output(self, line: str) -> None:
        """A line of a command's output on the node (a bootstrap script)."""
        self.info(line)

    @property
    def color(self) -> bool:
        """Whether what goes to standard error may be coloured."""
        return use_color(sys.stderr)


class _Formatter(logging.Formatter):
    """``warning: text`` / ``error: text`` / ``debug: text``; node text is sanitized."""

    def format(self, record: logging.LogRecord) -> str:
        return f"{record.levelname.lower()}: {sanitize(record.getMessage())}"


class _StderrHandler(logging.StreamHandler):
    """Writes to whatever ``sys.stderr`` is when a record is emitted (tests replace it)."""

    def __init__(self) -> None:
        super().__init__(sys.stderr)

    @property  # type: ignore[override]
    def stream(self) -> TextIO:
        return sys.stderr

    @stream.setter
    def stream(self, _value: TextIO) -> None:
        pass


def configure_logging(verbosity: int, log_file: Path | None = None) -> logging.Logger:
    """Set up the ``proxmox`` logger for the CLI: warnings always, debug detail with VERBOSE.

    ``log_file`` also gets everything at debug level, with timestamps (an audit trail of what was
    done to the node). Calling it again replaces the earlier setup (``main`` can run several times
    in a process).
    """
    ssh_logger = logging.getLogger(SSH_LOGGER_NAME)
    for handler in list(ssh_logger.handlers):  # the same handlers as below: closed there
        ssh_logger.removeHandler(handler)
    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    console = _StderrHandler()
    console.setFormatter(_Formatter())
    console.setLevel(logging.DEBUG if verbosity >= VERBOSE else logging.WARNING)
    logger.addHandler(console)
    if log_file is not None:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        file_handler.setLevel(logging.DEBUG)
        logger.addHandler(file_handler)
    debug = verbosity >= VERBOSE or log_file is not None
    logger.setLevel(logging.DEBUG if debug else logging.WARNING)
    logger.propagate = False
    if debug:  # paramiko's own log of the login and the channels goes where ours goes
        for handler in logger.handlers:
            ssh_logger.addHandler(handler)
        ssh_logger.setLevel(logging.DEBUG)
        ssh_logger.propagate = False
    else:
        ssh_logger.setLevel(logging.NOTSET)
        ssh_logger.propagate = True
    return logger
