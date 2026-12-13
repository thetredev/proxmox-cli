"""Ctrl-C and the termination signals: exit statuses, and that the signals reach the cleanup code like Ctrl-C does."""

import os
import signal

import pytest

from proxmox import interrupts
from proxmox.interrupts import EXIT_INTERRUPTED, Terminated, exit_status, termination_signals_as_interrupts


def test_ctrl_c_is_exit_status_130():
    assert exit_status(KeyboardInterrupt()) == EXIT_INTERRUPTED == 130


def test_a_termination_signal_is_exit_status_128_plus_its_number():
    assert exit_status(Terminated(signal.SIGTERM)) == 143
    assert exit_status(Terminated(signal.SIGHUP)) == 129


def test_a_terminated_interrupt_names_its_signal_and_is_a_keyboard_interrupt():
    error = Terminated(signal.SIGTERM)

    assert error.name == "SIGTERM"
    assert error.signum == signal.SIGTERM
    assert isinstance(error, KeyboardInterrupt)  # so every Ctrl-C handler and finally block handles it too


def test_inside_the_block_a_termination_signal_raises_terminated_and_the_handlers_come_back():
    before = {signum: signal.getsignal(signum) for signum in interrupts.HANDLED_SIGNALS}

    with pytest.raises(Terminated) as caught, termination_signals_as_interrupts():
        os.kill(os.getpid(), signal.SIGTERM)  # delivered to the handler at once, in this thread
        raise AssertionError("the signal was not raised")  # pragma: no cover

    assert caught.value.signum == signal.SIGTERM
    assert {signum: signal.getsignal(signum) for signum in interrupts.HANDLED_SIGNALS} == before


def test_the_handlers_come_back_even_when_the_block_fails_with_another_error():
    before = signal.getsignal(signal.SIGHUP)

    with pytest.raises(ValueError, match="unrelated"), termination_signals_as_interrupts():
        raise ValueError("unrelated")

    assert signal.getsignal(signal.SIGHUP) == before
