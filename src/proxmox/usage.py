"""What one command cost on the node: API requests and their time, and the time spent waiting for Proxmox tasks.

``collecting()`` makes a ``Usage`` for the code that runs inside it; the CLI wraps every command in it. The API
client (``pve.LoggedApi``) and the task waits (``tasks.wait_for_task``) add to the ``Usage`` that was current when
they were made, so the counts also come from threads that the command starts (the firewall reads, P2). Outside
``collecting()`` nothing is counted. When the block ends, one summary line goes to the debug log.
"""

import contextlib
import contextvars
import logging
import threading
from collections.abc import Generator
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

_current: contextvars.ContextVar[Usage | None] = contextvars.ContextVar("usage", default=None)


@dataclass
class Usage:
    """Totals of one command. ``request`` and ``task`` may be called from several threads at once."""

    requests: int = 0
    writes: int = 0
    api_seconds: float = 0.0
    tasks: int = 0
    task_seconds: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def request(self, seconds: float, *, write: bool) -> None:
        """One API call that took ``seconds`` (a change when ``write``)."""
        with self._lock:
            self.requests += 1
            self.writes += int(write)
            self.api_seconds += seconds

    def task(self, seconds: float) -> None:
        """One Proxmox task that was waited for, for ``seconds``."""
        with self._lock:
            self.tasks += 1
            self.task_seconds += seconds

    def summary(self) -> str:
        """The one-line account of the command, as the debug log shows it."""
        return (
            f"{self.requests} API requests ({self.writes} changes), {self.api_seconds:.2f} s in the API; "
            f"{self.tasks} tasks waited for, {self.task_seconds:.2f} s"
        )


def current() -> Usage | None:
    """The ``Usage`` of the command that is running in this context, or None when nothing is collected."""
    return _current.get()


@contextlib.contextmanager
def collecting() -> Generator[Usage]:
    """Collect the usage of the block; its summary is logged at debug level when the block ends (if anything ran)."""
    usage = Usage()
    token = _current.set(usage)
    try:
        yield usage
    finally:
        _current.reset(token)
        if usage.requests or usage.tasks:
            log.debug("command finished: %s", usage.summary())
