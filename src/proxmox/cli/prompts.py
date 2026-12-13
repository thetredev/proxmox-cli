"""Questions the CLI asks: on a terminal it asks, ``--yes`` answers yes, and without a terminal
and without ``--yes`` it is an error (it never waits for an answer that cannot come).

Questions go to standard error, like all messages: standard output is for results only.
"""

import sys
from collections.abc import Callable

from proxmox.bootstrap import ConfirmOffline
from proxmox.ct_state import Guest
from proxmox.plan import Confirm, PlanError
from proxmox.power import SHUTDOWN, STOP
from proxmox.validation_common import MAX_VMID, MIN_VMID

STOP_PROMPT = (
    "{noun} {vmid} is running and has to be stopped first. Shut it down? "
    "[Y/stop/n] (y or Enter: shut down; stop: stop it forcefully; anything else: cancel)"
)


def ask(question: str) -> str:
    """Ask on standard error; the answer, stripped and in lower case."""
    print(question, end=" ", file=sys.stderr, flush=True)
    return input().strip().lower()


def say(text: str) -> None:
    """Write a line to standard error (questions and notes never go to standard output)."""
    print(text, file=sys.stderr, flush=True)


def can_ask() -> bool:
    """Whether a question can be asked: standard input is a terminal."""
    return sys.stdin.isatty()


def confirmer(assume_yes: bool) -> Confirm:
    """Ask whether an existing CT is the one meant (or answer yes without asking)."""

    def confirm(guest: Guest) -> bool:
        question = (
            f"A {guest.noun} named {guest.name!r} already exists: {guest.label} (node {guest.node}). "
            f"Is this the {guest.noun} you mean?"
        )
        if assume_yes:
            say(f"{question} yes (--yes)")
            return True
        if not can_ask():
            raise PlanError(f"{question} Cannot ask here; pass --yes to confirm, or set vmid in the configuration")
        return ask(f"{question} [y/N]") in ("y", "yes")

    return confirm


def replan_confirmer(assume_yes: bool) -> Callable[[str], bool]:
    """Ask before something that ``--replan`` brings in (the configuration planned again, a resumed bootstrap).

    ``--force`` does not ask at all (the apply is not given this confirmer then); ``--yes`` answers yes;
    without a terminal and without either it is an error.
    """

    def confirm(question: str) -> bool:
        if assume_yes:
            say(f"{question} yes (--yes)")
            return True
        if not can_ask():
            raise PlanError(f"{question} Cannot ask here; pass --yes (or --force) to go on")
        return ask(f"{question} [y/N]") in ("y", "yes")

    return confirm


def vmid_chooser(assume_yes: bool) -> Callable[[str, int, int], int]:
    """Ask for another ID when the one a new guest was to get is taken: ``(noun, taken, suggested) -> ID``.

    ``suggested`` (what ``cluster/nextid`` answered) is the default, taken on Enter. ``--yes`` / ``--force``
    take it without asking; without a terminal and without either it is an error.
    """

    def choose(noun: str, taken: int, suggested: int) -> int:
        question = f"{noun} ID {taken} is already in use. Use ID: [{suggested}]"
        if assume_yes:
            say(f"{question} {suggested} (--yes)")
            return suggested
        if not can_ask():
            raise PlanError(f"{noun} ID {taken} is already in use. Cannot ask here; pass --yes to use ID {suggested}")
        for _ in range(3):
            answer = ask(question)
            if not answer:
                return suggested
            if answer.isdigit() and MIN_VMID <= int(answer) <= MAX_VMID:
                return int(answer)
            say(f"{answer!r} is not an ID ({MIN_VMID} to {MAX_VMID}).")
        raise PlanError("no valid ID was given; nothing was applied")

    return choose


def offline_confirmer(assume_yes: bool) -> ConfirmOffline:
    """Ask whether the ``boot`` scripts should run although the CT has no internet access.

    The default is no.
    """

    def confirm(problem: str) -> bool:
        question = f"{problem}. Run the boot scripts anyway, without internet access?"
        if assume_yes:
            say(f"{question} yes (--yes)")
            return True
        if not can_ask():
            raise PlanError(f"{problem}. Cannot ask here; pass --yes to run the scripts anyway")
        return ask(f"{question} [y/N]") in ("y", "yes")

    return confirm


def confirm_destroy(guest: Guest, force: bool) -> bool:
    """Like the web UI: the ID of the CT (or VM) has to be typed.

    ``force`` skips that (``--force``, and ``ct destroy --id``, where the ID was typed already);
    ``--yes`` does not.
    """
    if force:
        return True
    if not can_ask():
        raise PlanError("cannot ask for the ID here; pass --force to destroy without asking")
    return ask(f"Type the ID of the {guest.noun} to confirm ({guest.vmid}):") == str(guest.vmid)


def ask_how_to_stop(guest: Guest, assume_yes: bool) -> str | None:
    """How to stop a running CT or VM before destroying it: ``"shutdown"``, ``"stop"``, or None (cancel).

    ``y`` and Enter shut it down; only the word ``stop`` stops it forcefully. ``--yes`` shuts down.
    """
    if assume_yes:
        return SHUTDOWN
    if not can_ask():
        raise PlanError(f"cannot ask whether to stop the running {guest.noun} here; pass --yes to shut it down")
    answer = ask(STOP_PROMPT.format(noun=guest.noun, vmid=guest.vmid))
    if answer in ("", "y", "yes"):
        return SHUTDOWN
    return STOP if answer == STOP else None


def confirm_rollback(guest: Guest, snapshot: str, assume_yes: bool, detail: str = "") -> bool:
    """Ask whether to throw away what the CT did since ``snapshot`` (default: no); ``detail`` tells which it is."""
    shown = f"{snapshot} ({detail})" if detail else snapshot
    question = f"Roll {guest.label} back to snapshot {shown}? Everything since then is lost."
    if assume_yes:
        say(f"{question} yes (--yes)")
        return True
    if not can_ask():
        raise PlanError(f"{question} Cannot ask here; pass --yes to roll back")
    return ask(f"{question} [y/N]") in ("y", "yes")


def confirm_start(guest: Guest, assume_yes: bool) -> None:
    """Ask whether to start a stopped CT for ``configure`` (default: yes); PlanError if not."""
    if assume_yes:
        return
    if not can_ask():
        raise PlanError(f"{guest.label} is stopped; start it first, or pass --yes to start it")
    if ask(f"{guest.label} is stopped. Start it? [Y/n]") not in ("", "y", "yes"):
        raise PlanError(f"{guest.label} is stopped; configure needs a running CT")
