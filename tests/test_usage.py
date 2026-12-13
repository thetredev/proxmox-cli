"""The usage of a command (proxmox.usage): what the API client and the task waits add, and the debug summary."""

import logging
import threading

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeApi
from proxmox import usage
from proxmox.pve import LoggedApi
from proxmox.tasks import Timing, wait_for_task


def test_nothing_is_counted_outside_a_collecting_block():
    assert usage.current() is None
    LoggedApi(FakeApi({"nodes": []}))("nodes").get()  # no collector: no error, nothing kept


def test_a_block_collects_its_own_usage_and_forgets_it_afterwards():
    with usage.collecting() as collected:
        assert usage.current() is collected
    assert usage.current() is None
    assert collected == usage.Usage()


def test_requests_and_tasks_add_up_and_the_summary_says_so():
    collected = usage.Usage()
    collected.request(0.5, write=False)
    collected.request(0.25, write=True)
    collected.task(3.0)

    assert (collected.requests, collected.writes, collected.tasks) == (2, 1, 1)
    assert collected.summary() == ("2 API requests (1 changes), 0.75 s in the API; 1 tasks waited for, 3.00 s")


def test_the_summary_is_logged_at_debug_level_when_the_block_ends(caplog):
    caplog.set_level(logging.DEBUG, logger="proxmox")
    with usage.collecting():
        LoggedApi(FakeApi({"nodes": [{"node": "pve"}]}))("nodes").get()

    assert "command finished: 1 API requests (0 changes)" in caplog.text


def test_a_block_without_any_call_logs_nothing(caplog):
    caplog.set_level(logging.DEBUG, logger="proxmox")
    with usage.collecting():
        pass

    assert "command finished" not in caplog.text


def test_the_summary_is_logged_even_when_the_command_fails(caplog):
    caplog.set_level(logging.DEBUG, logger="proxmox")
    with pytest.raises(ResourceException), usage.collecting():
        api = LoggedApi(FakeApi({"nodes": ResourceException(404, "Not Found", "boom")}))  # not retried: one request
        api("nodes").get()

    assert "command finished: 1 API requests" in caplog.text


def test_a_call_made_in_another_thread_is_counted_in_the_command_that_made_the_client():
    with usage.collecting() as collected:
        api = LoggedApi(FakeApi({"a": 1, "b": 2}))  # the client belongs to the command that creates it
    worker = threading.Thread(target=lambda: [api("a").get(), api("b").post()])
    worker.start()
    worker.join()

    assert (collected.requests, collected.writes) == (2, 1)


def test_a_wait_for_a_task_is_counted_with_its_duration():
    clock = [0.0]

    def monotonic() -> float:
        return clock[0]

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    api = FakeApi({"nodes/pve/tasks/UPID:pve:1/status": {"status": "stopped", "exitstatus": "OK"}})
    with usage.collecting() as collected:
        wait_for_task(api, "UPID:pve:1", Timing(sleep=sleep, monotonic=monotonic))

    assert collected.tasks == 1
    assert collected.task_seconds == 0.0  # the task was seen stopped at once
