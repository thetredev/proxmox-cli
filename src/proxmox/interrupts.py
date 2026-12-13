"""Interrupts: Ctrl-C and the termination signals, handled the same way.

SIGTERM (a job cancelled in CI, ``kill``) and SIGHUP (a closed terminal) are turned into ``Terminated``, which is a
``KeyboardInterrupt``: every ``finally`` block and every ``except KeyboardInterrupt`` that handles Ctrl-C handles them
too, so cleanup (unmounting a CT, naming the snapshots that were kept) runs before the process ends. The exit status
differs: 128 plus the signal number, as a shell reports a signal, where Ctrl-C is 130.
"""

import signal
from collections.abc import Generator
from contextlib import contextmanager

EXIT_INTERRUPTED = 130  # 128 + SIGINT, as shells report it
HANDLED_SIGNALS = (signal.SIGTERM, signal.SIGHUP)


class Terminated(KeyboardInterrupt):
    """A termination signal arrived; it is handled like an interrupt, with the exit status of the signal."""

    def __init__(self, signum: int) -> None:
        """Remember which signal it was."""
        super().__init__(signum)
        self.signum = signum

    @property
    def name(self) -> str:
        """The name of the signal, for the message (``SIGTERM``)."""
        return signal.Signals(self.signum).name


def exit_status(interrupt: KeyboardInterrupt) -> int:
    """The exit status of an interrupt: 130 for Ctrl-C, 128 plus the signal number for a termination signal."""
    return 128 + interrupt.signum if isinstance(interrupt, Terminated) else EXIT_INTERRUPTED


@contextmanager
def termination_signals_as_interrupts() -> Generator[None]:
    """While the block runs, SIGTERM and SIGHUP raise ``Terminated``; the previous handlers come back afterwards.

    Signal handlers can only be set in the main thread: the command line runs there, so that is the only caller.
    """

    def raise_terminated(signum: int, _frame: object) -> None:
        raise Terminated(signum)

    previous = {signum: signal.signal(signum, raise_terminated) for signum in HANDLED_SIGNALS}
    try:
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
