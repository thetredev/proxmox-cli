"""Questions, waiting for tasks and snapshot removal, with fakes and no node (``pytest --end-to-end``; developers only).

Nothing here is sent anywhere: it keeps the end-to-end run's coverage honest for code that the lab tests only reach
on a failure path.
"""

import pytest
import requests
from proxmoxer import ResourceException

from fake_pve import FakeApi, alma_responses, alma_shell
from hcl_helpers import parse
from plan_samples import build, new_ct_responses
from proxmox.apply import apply_plan
from proxmox.cli import prompts
from proxmox.ct_state import Guest
from proxmox.plan import PlanError
from proxmox.snapshot import SnapshotOptions, Snapshots
from proxmox.tasks import ApplyError, TaskUnfinished, Timing, is_transient, wait_for_task

UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzcreate:101:root@pam:"
STATUS = f"nodes/pve/tasks/{UPID}/status"
GUEST = Guest(vmid=100, name="alma", node="pve", kind="lxc", status="stopped")


@pytest.fixture
def terminal(monkeypatch):
    """A terminal that answers with what the test queues."""
    answers: list[str] = []
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: answers.pop(0))
    return answers


@pytest.fixture
def no_terminal(monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr("builtins.input", lambda: pytest.fail("a question was asked"))


def test_every_confirmer_answers_yes_with_yes(no_terminal, capsys):
    assert prompts.confirmer(True)(GUEST)
    assert prompts.replan_confirmer(True)("Go on?")
    assert prompts.offline_confirmer(True)("no internet")
    assert prompts.confirm_rollback(GUEST, "snap", True)
    assert prompts.ask_how_to_stop(GUEST, True) == "shutdown"
    prompts.confirm_start(GUEST, True)
    assert prompts.vmid_chooser(True)("CT", 100, 108) == 108
    assert capsys.readouterr().err.count("(--yes)") == 5


@pytest.mark.parametrize(
    "ask",
    [
        lambda: prompts.confirmer(False)(GUEST),
        lambda: prompts.replan_confirmer(False)("Go on?"),
        lambda: prompts.offline_confirmer(False)("no internet"),
        lambda: prompts.confirm_rollback(GUEST, "snap", False),
        lambda: prompts.ask_how_to_stop(GUEST, False),
        lambda: prompts.confirm_start(GUEST, False),
        lambda: prompts.confirm_destroy(GUEST, False),
        lambda: prompts.vmid_chooser(False)("CT", 100, 108),
    ],
)
def test_nothing_can_be_asked_without_a_terminal(no_terminal, ask):
    with pytest.raises(PlanError, match="pass --"):
        ask()


@pytest.mark.parametrize("answer, expected", [("y", True), ("yes", True), ("", False), ("n", False)])
def test_yes_no_questions_default_to_no(terminal, answer, expected):
    terminal.extend([answer] * 5)

    assert prompts.confirmer(False)(GUEST) is expected
    assert prompts.replan_confirmer(False)("Go on?") is expected
    assert prompts.offline_confirmer(False)("no internet") is expected
    assert prompts.confirm_rollback(GUEST, "snap", False) is expected


def test_destroy_needs_the_id_typed_unless_forced(terminal):
    terminal.extend(["100", "nope"])

    assert prompts.confirm_destroy(GUEST, True)
    assert prompts.confirm_destroy(GUEST, False)
    assert not prompts.confirm_destroy(GUEST, False)


@pytest.mark.parametrize("answer, expected", [("", "shutdown"), ("y", "shutdown"), ("stop", "stop"), ("n", None)])
def test_how_to_stop(terminal, answer, expected):
    terminal.append(answer)

    assert prompts.ask_how_to_stop(GUEST, False) == expected


def test_start_asks_and_refuses_on_no(terminal):
    terminal.extend(["", "n"])

    prompts.confirm_start(GUEST, False)
    with pytest.raises(PlanError, match="configure needs a running CT"):
        prompts.confirm_start(GUEST, False)


def test_the_id_chooser_takes_enter_a_number_or_gives_up(terminal, capsys):
    terminal.extend(["", "abc", "150", "x", "x", "x"])
    choose = prompts.vmid_chooser(False)

    assert choose("CT", 100, 108) == 108
    assert choose("CT", 100, 108) == 150
    with pytest.raises(PlanError, match="no valid ID was given"):
        choose("CT", 100, 108)
    assert "Use ID: [108]" in capsys.readouterr().err


def waiting(statuses, *, errors=()):
    """An API whose task status answers with ``statuses`` in turn, after the failures of ``errors``."""
    queue = [*errors, *statuses]

    def status(**_):
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    return FakeApi({STATUS: status})


TIMING = Timing(sleep=lambda seconds: None)


def test_a_task_is_waited_for_through_a_failed_look():
    api = waiting([{"status": "stopped", "exitstatus": "OK"}], errors=[requests.ConnectionError("reset")])

    wait_for_task(api, UPID, TIMING)


def test_a_refused_look_fails_at_once():
    api = waiting([], errors=[ResourceException(403, "Forbidden", "no")])

    with pytest.raises(ApplyError, match="cannot read the state of task"):
        wait_for_task(api, UPID, TIMING)


def test_too_many_failed_looks_say_the_task_may_still_run():
    api = waiting([], errors=[ResourceException(502, "Bad Gateway", "x")] * 5)

    with pytest.raises(TaskUnfinished, match="may still be running"):
        wait_for_task(api, UPID, TIMING)


def test_a_failed_task_is_an_error_and_a_warning_is_fine():
    wait_for_task(waiting([{"status": "stopped", "exitstatus": "WARNINGS: 1"}]), UPID, TIMING)
    with pytest.raises(ApplyError, match="task failed"):
        wait_for_task(waiting([{"status": "stopped", "exitstatus": "boom"}]), UPID, TIMING)


def test_what_may_be_tried_again():
    assert is_transient(ResourceException(500, "Error", "x"))
    assert not is_transient(ResourceException(404, "Not Found", "x"))
    assert is_transient(requests.Timeout("slow"))
    assert not is_transient(ValueError("x"))


def test_snapshots_of_an_earlier_run_are_removed_and_a_failure_is_a_warning(caplog):
    snap = "nodes/pve/lxc/100/snapshot"
    api = FakeApi(
        {
            f"DELETE {snap}/old-1": UPID,
            f"DELETE {snap}/old-2": ResourceException(500, "E", "busy"),
            STATUS: {"status": "stopped", "exitstatus": "OK"},
        }
    )
    messages: list[str] = []
    snapshots = Snapshots(api, options=SnapshotOptions(), progress=messages.append, timing=TIMING)
    snapshots.bind("pve", 100)

    snapshots.remove_earlier(("old-1", "old-2"))

    assert "Removed snapshot old-1 of the earlier run." in messages
    assert "the snapshot old-2 of CT 100 stays (remove it yourself)" in caplog.text


# --- a new guest whose ID is taken -----------------------------------------------------

ALMA_HCL = (
    'hostname = "alma"\nostemplate = "local:vztmpl/almalinux-10-default_20250930_amd64.tar.xz"\n'
    'rootfs {\n  storage = "ct"\n  size = "8G"\n  mount_options = ["discard", "lazytime", "noatime", "nosuid"]\n}\n'
)


def creation(vmid_free: int, *, taken: int | None = None):
    """A node on which a CT is created as ``vmid_free``; ``taken`` is used by another guest."""
    responses = new_ct_responses()
    responses["cluster/nextid"] = str(vmid_free)
    responses["POST nodes/pve/lxc"] = UPID
    responses[STATUS] = {"status": "stopped", "exitstatus": "OK"}
    if taken is not None:
        responses["cluster/resources"] = [{"type": "lxc", "vmid": taken, "name": "other", "node": "pve"}]

    def after_write(method, path, params):
        if (method, path) == ("POST", "nodes/pve/lxc"):
            responses.update(alma_responses(vmid=params["vmid"]))

    return responses, FakeApi(responses, on_write=after_write)


def apply_new(plan, api, **options):
    messages: list[str] = []
    result = apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda guest: True,
        progress=messages.append,
        timing=TIMING,
        shell=alma_shell(),
        **options,
    )
    return result, messages


def test_a_taken_fixed_id_is_replaced_by_the_chosen_one():
    plan = build(new_ct_responses(), parse(ALMA_HCL + "vmid = 205\n"))[0]
    _, api = creation(108, taken=205)
    asked = []

    def choose(noun, taken, suggested):
        asked.append((noun, taken, suggested))
        return suggested

    result, _ = apply_new(plan, api, choose_vmid=choose)

    assert asked == [("CT", 205, 108)] and result.vmid == 108
    assert api.writes[0][2]["vmid"] == 108


def test_an_id_taken_while_creating_goes_on_with_the_chosen_one():
    plan = build(new_ct_responses())[0]
    responses, _ = creation(102)
    ids = iter([101, 102])
    responses["cluster/nextid"] = lambda **_: str(next(ids))
    posts = []

    def create(**params):
        posts.append(params["vmid"])
        if len(posts) == 1:
            responses["cluster/resources"] = [{"type": "lxc", "vmid": 101, "name": "other", "node": "pve"}]
            return ResourceException(500, "Server Error", "CT 101 already exists")
        return UPID

    responses["POST nodes/pve/lxc"] = create
    api = FakeApi(
        responses,
        on_write=lambda method, path, params: responses.update(alma_responses(vmid=102)) if len(posts) == 2 else None,
    )

    result, messages = apply_new(plan, api, choose_vmid=lambda noun, taken, suggested: suggested)

    assert posts == [101, 102] and result.vmid == 102
    assert "Creating the CT with ID 102 instead." in messages


def test_without_a_way_to_choose_a_taken_id_is_an_error():
    plan = build(new_ct_responses(), parse(ALMA_HCL + "vmid = 205\n"))[0]
    _, api = creation(108, taken=205)

    with pytest.raises(ApplyError, match="ID 205 is now used"):
        apply_new(plan, api)
