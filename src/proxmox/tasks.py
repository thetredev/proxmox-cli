"""Calls that change the node, and waiting for what they start: Proxmox tasks and CT states.

A call that starts a Proxmox task (creating a CT, starting it, resizing a disk, ...) returns the
task's ID (a ``UPID:`` string); ``run_task`` waits for it. ``wait_until`` waits for anything else
that takes a moment to settle (a CT that reports ``stopped`` after its shutdown task).

Every wait takes a ``Timing``: the clock and the pause are injectable, so tests never sleep.
"""

import logging
import re
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

lazy import requests
lazy from proxmoxer import ResourceException

from proxmox.ct_state import Guest, GuestKind
from proxmox.pve import Api, UnknownOutcome, is_transient
from proxmox.report import sanitize
from proxmox.usage import current as current_usage

log = logging.getLogger(__name__)

DEFAULT_TASK_TIMEOUT = 1800.0  # seconds; creating a CT from a large template can take a while
DEFAULT_POLL_INTERVAL = 2.0  # the longest pause between two looks
FIRST_POLL_INTERVAL = 0.25  # most tasks end within a second: look early, then less often
FLAT_POLL_UNTIL = 2.0  # seconds: the first looks are FIRST_POLL_INTERVAL apart, so a short task is noticed soon
SHORT_POLL_UNTIL = 10.0  # seconds: then SHORT_POLL_INTERVAL apart, before the pauses double up to the longest one
SHORT_POLL_INTERVAL = 0.5
MAX_POLL_ERRORS = 5  # failed looks at a task, one after the other, before the wait gives up (the task goes on)
DEFAULT_LOCK_TIMEOUT = 600.0  # seconds a guest may stay locked (a backup, a snapshot) before a call gives up
MAX_LOCK_RETRIES = 3  # calls refused because of a lock that is then gone are made again, this many times at most
_LOCKED = re.compile(r"is locked \(([^)]*)\)")
_GUEST_PATH = re.compile(r"(nodes/[^/]+/(?:lxc|qemu)/[0-9]+)(?:/|$)")


def real_sleep(seconds: float) -> None:
    """``time.sleep``, looked up when called (the test suite replaces it so no test sleeps)."""
    time.sleep(seconds)


def api_errors() -> tuple[type[Exception], ...]:
    """What a failed API call raises. A function, not a tuple, so that proxmoxer and requests are
    only imported once an error is matched (an ``except`` clause evaluates it only then)."""
    return (ResourceException, requests.RequestException, UnknownOutcome)


class ApplyError(Exception):
    """A change on the node failed, or did not finish in time."""


class TaskUnfinished(ApplyError):
    """The task's end was not seen (it did not finish in time, or its state could not be read): it may still run."""


@dataclass(frozen=True, slots=True)
class Timing:
    """How long to wait and how: the clock and the pause are injectable (tests never sleep)."""

    task_timeout: float = DEFAULT_TASK_TIMEOUT
    poll_interval: float = DEFAULT_POLL_INTERVAL
    lock_timeout: float = DEFAULT_LOCK_TIMEOUT
    sleep: Callable[[float], None] = real_sleep
    monotonic: Callable[[], float] = time.monotonic

    def intervals(self) -> Iterator[float]:
        """The pauses between looks: ``FIRST_POLL_INTERVAL`` until ``FLAT_POLL_UNTIL`` seconds have passed,
        ``SHORT_POLL_INTERVAL`` until ``SHORT_POLL_UNTIL``, then doubling up to ``poll_interval``."""
        elapsed, doubling = 0.0, 1.0
        while True:
            if elapsed < FLAT_POLL_UNTIL:
                pause = FIRST_POLL_INTERVAL
            elif elapsed < SHORT_POLL_UNTIL:
                pause = SHORT_POLL_INTERVAL
            else:
                pause, doubling = doubling, min(doubling * 2, self.poll_interval)
            pause = min(pause, self.poll_interval)
            yield pause
            elapsed += pause


DEFAULT_TIMING = Timing()


def is_upid(result: Any) -> bool:
    """Whether an API call answered with the ID of a task it started."""
    return isinstance(result, str) and result.startswith("UPID:")


def require_kind(guest: Guest, kind: str) -> None:
    """A command acts on guests of one kind (``ct ...`` on CTs); the API lists both kinds under one ID space."""
    if guest.kind != kind:
        what = GuestKind(guest.kind).description
        raise ApplyError(f"ID {guest.vmid} is {what} ({guest.name}), not a {GuestKind(kind).noun}")


def run_task(
    api: Api,
    method: str,
    path: str,
    params: dict[str, Any] | None = None,
    *,
    failure: str = "",
    timing: Timing = DEFAULT_TIMING,
) -> Any:
    """Call ``method path`` and, if that starts a task, wait until it has finished.

    A call that Proxmox refuses because the guest is locked (a backup or another snapshot runs) is made again once
    the lock is gone, up to ``MAX_LOCK_RETRIES`` times. Proxmox refuses such a call before it does anything, so
    repeating it cannot repeat a change. API errors become an ApplyError that starts with ``failure``
    (``"booting CT 100 failed"``), if given.
    """
    retries = 0
    while True:
        try:
            result = getattr(api(path), method.lower())(**(params or {}))
            break
        except UnknownOutcome as exc:
            state = _state_now(api, method, path, params)
            text = f"{failure}: {exc}" if failure else str(exc)
            raise ApplyError(f"{text}. {state}" if state else text) from exc
        except api_errors() as exc:
            holder = _lock_holder(exc)
            config = _guest_config(path)
            if holder is None or config is None or retries >= MAX_LOCK_RETRIES:
                raise ApplyError(f"{failure}: {exc}" if failure else str(exc)) from exc
            retries += 1
            log.info("%s is locked (%s); waiting for the lock to go, then trying again", config, holder)
            _wait_for_unlock(api, config, path, timing)
    if is_upid(result):
        wait_for_task(api, result, timing)
    return result


def _state_now(api: Api, method: str, path: str, params: dict[str, Any] | None) -> str:
    """What one fresh read of the guest shows about a change that got no answer; "" when it shows nothing.

    A settings write (``PUT .../config``) reports which of its settings the config already has, and a guest's
    ``DELETE`` reports whether the guest is gone. Anything else, or a read that fails too, says nothing: the error
    that was got stands.
    """
    try:
        if method == "PUT" and path.endswith("/config"):
            return _settings_now(api(path).get(), params or {})
        found = _GUEST_PATH.fullmatch(path)
        if method == "DELETE" and found:
            api(f"{found.group(1)}/config").get()
            return "The guest still exists."
    except api_errors() as exc:
        if method == "DELETE" and isinstance(exc, ResourceException) and exc.status_code == 404:
            return "The guest no longer exists, so the delete took effect."
        log.debug("could not read %s after the change got no answer: %s", path, exc)
    return ""


def _settings_now(config: Mapping[str, Any], params: Mapping[str, Any]) -> str:
    """Which settings of a write the config has as written, and which it does not (or still has, for ``delete``)."""
    wanted = {key: value for key, value in params.items() if key not in ("digest", "delete")}
    differs = [key for key, value in wanted.items() if key not in config or _api_text(config[key]) != _api_text(value)]
    still = [key for key in str(params.get("delete", "")).split(",") if key and key in config]
    if not differs and not still:
        return "Read again, every setting is as written: the change seems to have taken effect."
    names = ", ".join(sorted([*differs, *still]))
    return f"Read again, not as written: {names}. The change may still be pending or may not have happened."


def _api_text(value: Any) -> str:
    """A value as the node's config text has it (a flag is 1 or 0)."""
    if isinstance(value, bool):
        return "1" if value else "0"
    return str(value)


def _lock_holder(exc: Exception) -> str | None:
    """What holds the lock, from a refusal of the form ``CT is locked (backup)``; None for any other error."""
    found = _LOCKED.search(str(exc))
    return found.group(1) if found else None


def _guest_config(path: str) -> str | None:
    """The config path of the guest a call is about, or None for a call that is not about one guest."""
    found = _GUEST_PATH.match(path)
    return f"{found.group(1)}/config" if found else None


def _wait_for_unlock(api: Api, config: str, path: str, timing: Timing) -> None:
    """Wait until the guest's config no longer carries a ``lock``; ApplyError if it still does after the timeout."""

    def look() -> str | None:
        try:
            return api(config).get().get("lock") or None
        except api_errors() as exc:
            raise ApplyError(f"cannot read the lock of {config}: {exc}") from exc

    wait_until(
        look,
        timeout=timing.lock_timeout,
        timing=timing,
        timed_out=lambda holder: (
            f"{config} is still locked ({holder}) after {timing.lock_timeout:g} s; the call to {path} was not made"
        ),
    )


def wait_until(
    look: Callable[[], str | None],
    *,
    timeout: float,
    timing: Timing = DEFAULT_TIMING,
    timed_out: Callable[[str], str],
    error: type[ApplyError] = ApplyError,
) -> None:
    """Call ``look`` until it returns None (done), for at most ``timeout`` seconds.

    ``look`` returns None when the wait is over, else what it saw (``"running"``); after the
    timeout the ApplyError says ``timed_out(<what look saw last>)``.
    """
    deadline = timing.monotonic() + timeout
    intervals = timing.intervals()
    while (seen := look()) is not None:
        if timing.monotonic() >= deadline:
            raise error(timed_out(seen))
        timing.sleep(next(intervals))


def wait_for_task(api: Api, upid: str, timing: Timing = DEFAULT_TIMING) -> None:
    """Wait for the task ``upid`` to end; ApplyError if it failed, TaskUnfinished if its end was not seen.

    A look that fails for a moment (no answer, a server error) is repeated: up to ``MAX_POLL_ERRORS`` looks in a
    row, within the timeout. The task itself goes on whatever happens to the looks, so giving up says so.
    """
    node = upid.split(":")[1]
    started = timing.monotonic()
    failures = 0

    def look() -> str | None:
        nonlocal failures
        try:
            status = api(f"nodes/{node}/tasks/{upid}/status").get() or {}
        except api_errors() as exc:
            failures += 1
            if not is_transient(exc):
                raise ApplyError(f"cannot read the state of task {upid}: {exc}") from exc
            if failures >= MAX_POLL_ERRORS:
                raise TaskUnfinished(
                    f"cannot read the state of task {upid} ({failures} tries): {exc}; the task may still be running"
                ) from exc
            log.debug("looking at task %s failed (try %d of %d): %s", upid, failures, MAX_POLL_ERRORS, exc)
            return "unreadable"
        failures = 0
        if status.get("status") != "stopped":
            return "running"
        exitstatus = str(status.get("exitstatus", ""))
        if exitstatus == "OK" or exitstatus.startswith("WARNINGS"):
            return None
        raise ApplyError(f"task failed ({exitstatus}){_task_log_tail(api, node, upid)}")

    usage = current_usage()
    try:
        wait_until(
            look,
            timeout=timing.task_timeout,
            timing=timing,
            timed_out=lambda _seen: (
                f"task {upid} did not finish within {timing.task_timeout:g} seconds; "
                "it may still be running on the node"
            ),
            error=TaskUnfinished,
        )
    finally:
        if usage is not None:
            usage.task(timing.monotonic() - started)
    log.debug("task %s finished (%.2f s)", upid, timing.monotonic() - started)


def _task_log_tail(api: Api, node: str, upid: str) -> str:
    try:
        lines = api(f"nodes/{node}/tasks/{upid}/log").get(limit=20) or []
    except api_errors() as exc:
        return f" (the task log is not available: {exc})"
    text = "\n".join(f"    {sanitize(str(line.get('t', '')))}" for line in lines[-10:])
    return f"; last log lines:\n{text}" if text else ""
