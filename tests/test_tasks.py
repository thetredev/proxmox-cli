"""``tasks.run_task``: a call refused because the guest is locked is made again once the lock is gone.

Proxmox refuses such a call before it does anything, so repeating it cannot repeat a change. The waits take a clock
the test moves (``Timing``), so no test sleeps.
"""

import itertools

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeApi
from proxmox import tasks
from proxmox.pve import UnknownOutcome
from proxmox.tasks import MAX_LOCK_RETRIES, ApplyError, Timing, run_task

CONFIG = "nodes/pve/lxc/100/config"
PUT = f"PUT {CONFIG}"


def locked(holder: str = "backup") -> ResourceException:
    return ResourceException(500, "Internal Server Error", f"CT is locked ({holder})")


class Clock:
    """Time that moves only when something sleeps; ``on_sleep`` runs after each pause."""

    def __init__(self, on_sleep=None) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []
        self.on_sleep = on_sleep

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        if self.on_sleep is not None:
            self.on_sleep(self)

    def timing(self, **options) -> Timing:
        return Timing(sleep=self.sleep, monotonic=lambda: self.now, **options)


def test_a_call_refused_for_a_lock_is_made_once_the_lock_has_gone():
    lock = {"lock": "backup"}
    refusals = iter([locked()])
    api = FakeApi({CONFIG: lambda **_: dict(lock), PUT: lambda **_: next(refusals, None)})
    clock = Clock(on_sleep=lambda clock: lock.clear() if len(clock.sleeps) == 2 else None)

    run_task(api, "PUT", CONFIG, {"memory": 1}, timing=clock.timing())

    # refused; the lock is read (still there), paused, read, paused, read (gone); then the call is made again
    assert [method for method, *_ in api.requests] == ["PUT", "GET", "GET", "GET", "PUT"]
    assert clock.sleeps == [0.25, 0.25]  # the short pauses of the first seconds


def test_a_lock_that_never_goes_is_an_error_after_the_lock_timeout_and_nothing_is_changed():
    api = FakeApi({CONFIG: {"lock": "backup"}, PUT: locked()})
    clock = Clock()

    with pytest.raises(ApplyError, match=r"still locked \(backup\) after 600 s; the call to .* was not made"):
        run_task(api, "PUT", CONFIG, {"memory": 1}, timing=clock.timing())

    assert clock.now >= 600
    assert [method for method, *_ in api.writes] == ["PUT"]  # refused, not repeated once it is clear it stays


def test_the_lock_timeout_is_a_setting_of_the_timing():
    api = FakeApi({CONFIG: {"lock": "backup"}, PUT: locked()})
    clock = Clock()

    with pytest.raises(ApplyError, match=r"after 30 s"):
        run_task(api, "PUT", CONFIG, {}, timing=clock.timing(lock_timeout=30.0))


def test_a_call_refused_again_after_the_lock_went_is_tried_a_limited_number_of_times():
    api = FakeApi({CONFIG: {}, PUT: locked("snapshot")})  # the lock is gone at each look, but Proxmox refuses anyway

    with pytest.raises(ApplyError, match=r"CT is locked \(snapshot\)") as error:
        run_task(api, "PUT", CONFIG, {}, failure="resizing failed", timing=Clock().timing())

    assert str(error.value).startswith("resizing failed: ")
    assert len(api.writes) == MAX_LOCK_RETRIES + 1  # the first try and the retries, no more


def test_a_refusal_that_is_no_lock_is_not_repeated():
    api = FakeApi({CONFIG: {}, PUT: ResourceException(403, "Forbidden", "Permission check failed")})

    with pytest.raises(ApplyError, match="Permission check failed"):
        run_task(api, "PUT", CONFIG, {}, timing=Clock().timing())

    assert len(api.writes) == 1 and api.requests == [("PUT", CONFIG, {})]


def test_a_lock_refusal_of_a_call_about_no_guest_is_not_repeated():
    api = FakeApi({"POST nodes/pve/lxc": locked()})

    with pytest.raises(ApplyError, match="is locked"):
        run_task(api, "POST", "nodes/pve/lxc", {"vmid": 101}, timing=Clock().timing())

    assert len(api.writes) == 1


def test_a_lock_whose_state_cannot_be_read_is_an_error_that_says_so():
    class Unreadable(FakeApi):
        def request(self, method, path, params):
            if method == "GET":
                raise ResourceException(500, "Internal Server Error", "boom")
            return super().request(method, path, params)

    api = Unreadable({PUT: locked()})

    with pytest.raises(ApplyError, match=rf"cannot read the lock of {CONFIG}"):
        run_task(api, "PUT", CONFIG, {}, timing=Clock().timing())


@pytest.mark.parametrize(
    ("message", "holder"),
    [
        ("500 Internal Server Error: CT is locked (backup)", "backup"),
        ("CT is locked (snapshot-delete)", "snapshot-delete"),
    ],
)
def test_the_holder_of_a_lock_is_named_in_the_refusal(message, holder):
    assert tasks._lock_holder(Exception(message)) == holder


def test_a_refusal_without_a_lock_has_no_holder():
    assert tasks._lock_holder(Exception("Permission check failed")) is None


@pytest.mark.parametrize(
    ("path", "config"),
    [
        ("nodes/pve/lxc/100/status/start", "nodes/pve/lxc/100/config"),
        ("nodes/pve/qemu/200/config", "nodes/pve/qemu/200/config"),
        ("nodes/pve/lxc", None),
        ("cluster/nextid", None),
    ],
)
def test_the_config_of_the_guest_a_call_is_about(path, config):
    assert tasks._guest_config(path) == config


def test_the_pauses_between_looks_are_short_first_and_then_double_up_to_the_longest():
    # P1: 0.25 s for 2 s (a task of up to a second or two is seen soon), 0.5 s until 10 s, then 1, 2, 2 ...
    pauses = list(itertools.islice(Timing(poll_interval=2.0).intervals(), 8 + 16 + 4))

    assert pauses[:8] == [0.25] * 8
    assert pauses[8:24] == [0.5] * 16
    assert pauses[24:] == [1.0, 2.0, 2.0, 2.0]
    assert list(itertools.islice(Timing(poll_interval=0.1).intervals(), 3)) == [0.1, 0.1, 0.1]  # capped


def test_a_change_without_an_answer_fails_the_task_with_the_outcome_unknown():
    api = FakeApi({"POST nodes/pve/lxc/100/status/start": UnknownOutcome("POST x got no answer")})

    with pytest.raises(ApplyError, match="booting CT 100 failed: POST x got no answer"):
        run_task(api, "POST", "nodes/pve/lxc/100/status/start", failure="booting CT 100 failed", timing=Timing())
