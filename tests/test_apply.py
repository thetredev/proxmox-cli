import copy
import signal
import time
from dataclasses import replace
from typing import Any

import pytest
import requests
from proxmoxer import ResourceException

from fake_pve import ALMA_CONF, FakeApi, FakeShell, alma_responses, alma_shell, forbidden
from hcl_helpers import parse
from plan_samples import alma_config, build, drifted_responses, new_ct_responses
from proxmox import apply as apply_module
from proxmox.apply import ApplyError, ApplyInterrupted, StateChangedError, _needs_the_guests_node, apply_plan
from proxmox.interrupts import Terminated
from proxmox.plan import PlanError
from proxmox.plan_model import Check, Step, state_digest
from proxmox.selection import Selection, SelectionError
from proxmox.snapshot import Snapshots
from proxmox.ssh import ShellError
from proxmox.tasks import Timing

UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzcreate:101:root@pam:"
STATUS = f"nodes/pve/tasks/{UPID}/status"
ALMA_HCL = (
    'hostname = "alma"\nostemplate = "local:vztmpl/almalinux-10-default_20250930_amd64.tar.xz"\n'
    'rootfs {\n  storage = "ct"\n  size = "8G"\n  mount_options = ["discard", "lazytime", "noatime", "nosuid"]\n}\n'
)


@pytest.fixture
def forged_steps_allowed(monkeypatch):
    """For tests of how a step runs: their steps are not what the configuration gives (see the tests of the check)."""
    monkeypatch.setattr(apply_module, "_require_steps_of_desired", lambda *_: None)


def run(
    plan, api, *, force=False, confirm=lambda guest: True, task_timeout=1800.0, monotonic=time.monotonic, **options
):
    """Apply a plan without sleeping; returns the result, the messages and the sleeps."""
    messages: list[str] = []
    sleeps: list[float] = []
    options.setdefault("shell", alma_shell())
    timing = Timing(task_timeout=task_timeout, sleep=sleeps.append, monotonic=monotonic)
    result = apply_plan(
        plan,
        api,
        force=force,
        confirm=confirm,
        progress=messages.append,
        timing=timing,
        **options,
    )
    return result, messages, sleeps


def converging(responses: dict[str, Any], final) -> FakeApi:
    """A node that looks like ``final()`` as soon as something has been written to it."""
    return FakeApi(responses, on_write=lambda *_: responses.update(final()))


def drifted_plan():
    return build(drifted_responses())[0]


def write_paths(api: FakeApi) -> list[str]:
    return [f"{method} {path}" for method, path, _ in api.writes]


# --- applying an unchanged node --------------------------------------------------------


def test_an_update_runs_every_step_in_order():
    api = converging(drifted_responses(), alma_responses)

    result, messages, _ = run(drifted_plan(), api)

    assert write_paths(api) == [
        "PUT nodes/pve/lxc/100/config",
        "PUT nodes/pve/lxc/100/resize",
        "PUT nodes/pve/lxc/100/firewall/options",
        "PUT nodes/pve/lxc/100/firewall/rules/3",
        "POST nodes/pve/lxc/100/firewall/rules",
        "POST nodes/pve/lxc/100/firewall/rules",
    ]
    assert (result.vmid, result.executed, result.replanned) == (100, 6, False)
    assert result.remaining == []
    assert "Applying 6 step(s) to CT 100 on node pve:" in messages[1]
    assert "[1/6] update the configuration" in messages
    assert "[6/6] add rule #5" in messages
    assert "Changes:" in messages[0]  # the plan is shown before anything runs


def test_nothing_is_written_before_the_node_was_checked():
    api = converging(drifted_responses(), alma_responses)

    run(drifted_plan(), api)

    assert [method for method, _, _ in api.requests[:3]] == ["GET", "GET", "GET"]
    first_write = next(i for i, (method, _, _) in enumerate(api.requests) if method != "GET")
    assert any(path.endswith("/config") for _, path, _ in api.requests[:first_write])


def test_the_current_config_digest_is_used_for_the_lock():
    responses = drifted_responses()
    plan = build(responses)[0]
    assert plan.steps[0].params["digest"] == "cfg-digest-1"
    responses["nodes/pve/lxc/100/config"]["digest"] = "cfg-digest-2"  # same config, new digest
    api = converging(responses, alma_responses)

    run(plan, api)

    assert api.writes[0][2]["digest"] == "cfg-digest-2"


def test_without_a_current_digest_the_planned_one_is_kept():
    responses = drifted_responses()
    plan = build(responses)[0]
    del responses["nodes/pve/lxc/100/config"]["digest"]

    run(plan, converging(responses, alma_responses))

    assert plan.steps[0].params["digest"] == "cfg-digest-1"


def test_remaining_differences_are_reported():
    api = FakeApi(drifted_responses())  # the node never changes, so it never converges

    result, _, _ = run(drifted_plan(), api)

    assert result.executed == 6
    assert {change.path for change in result.remaining} >= {"memory.dedicated", "network[net1]"}


def test_a_plan_without_steps_does_nothing():
    plan = build(alma_responses())[0]
    api = FakeApi(alma_responses())

    result, messages, _ = run(plan, api)

    assert result.executed == 0
    assert messages == ["Nothing to apply: the plan has no steps."]
    assert api.requests == []


def test_a_plan_with_failed_checks_is_refused():
    plan = replace(drifted_plan(), checks=[Check("ostemplate", "failed", "missing")])
    api = FakeApi(drifted_responses())

    with pytest.raises(ApplyError, match="failed checks"):
        run(plan, api)

    assert api.requests == []


# --- the node changed since the plan ---------------------------------------------------


def changed_memory() -> dict[str, Any]:
    responses = drifted_responses()
    responses["nodes/pve/lxc/100/config"]["memory"] = 1024
    return responses


def test_a_changed_node_stops_the_apply_without_force():
    api = FakeApi(changed_memory())

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ) as raised:
        run(drifted_plan(), api)

    assert raised.value.lines == ["memory.dedicated: was 256 when planned, now 1024"]
    assert "nothing was applied" in str(raised.value)
    assert "--replan" in str(raised.value)
    assert api.writes == []


def test_force_plans_the_configuration_again_and_applies_that():
    responses = changed_memory()
    api = converging(responses, alma_responses)

    result, messages, _ = run(drifted_plan(), api, force=True)

    assert result.replanned is True
    assert any("(--replan)" in message for message in messages)
    assert any("memory.dedicated: was 256 when planned, now 1024" in m for m in messages)
    memory_step = api.writes[0]
    assert memory_step[2]["memory"] == 512  # the configuration wins over the node and the plan
    assert memory_step[2]["digest"] == "cfg-digest-1"


def test_a_plan_made_again_is_confirmed_after_it_is_shown():
    asked: list[str] = []
    messages_when_asked: list[int] = []
    api = converging(changed_memory(), alma_responses)

    def confirm_replan(question):
        asked.append(question)
        messages_when_asked.append(len(api.writes))
        return True

    result, _messages, _ = run(drifted_plan(), api, force=True, confirm_replan=confirm_replan)

    assert asked == ["Apply this plan, made again against the node as it is now?"]
    assert messages_when_asked == [0]  # nothing was written yet
    assert result.replanned is True and result.executed > 0


def test_a_plan_made_again_that_is_not_confirmed_changes_nothing():
    api = converging(changed_memory(), alma_responses)

    with pytest.raises(ApplyError, match="not confirmed; nothing was applied"):
        run(drifted_plan(), api, force=True, confirm_replan=lambda question: False)

    assert api.writes == []


def test_nothing_is_confirmed_when_the_node_is_as_planned():
    asked: list[str] = []
    api = converging(drifted_responses(), alma_responses)

    run(drifted_plan(), api, force=True, confirm_replan=lambda question: asked.append(question) or True)

    assert asked == []  # --replan plans again only if the node changed


def test_force_applies_nothing_if_the_node_already_matches_the_configuration():
    api = FakeApi(alma_responses())  # not what the plan expected, but what the file asks for

    result, messages, _ = run(drifted_plan(), api, force=True)

    assert (result.executed, result.replanned) == (0, True)
    assert messages[-1] == "Nothing to apply: the node already matches the configuration."
    assert api.writes == []


def test_added_and_removed_things_are_described():
    responses = drifted_responses()
    config = responses["nodes/pve/lxc/100/config"]
    del config["mp0"]  # a mount point disappeared
    config["net3"] = "name=eth3,bridge=vmbr0,type=veth"  # one appeared

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ) as raised:
        run(drifted_plan(), FakeApi(responses))

    assert any(
        line.startswith("mount_point[/srv]: was {") and line.endswith("now (unset)") for line in raised.value.lines
    )
    assert any(line.startswith("network[net3]: was (unset) when planned, now {") for line in raised.value.lines)


def test_a_changed_digest_without_a_visible_difference_is_still_a_change():
    plan = replace(drifted_plan(), prior_digest="something else")

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ) as raised:
        run(plan, FakeApi(drifted_responses()))

    assert raised.value.lines == ["the state of the CT changed"]


def test_a_ct_that_disappeared_is_a_change_and_force_creates_it_again():
    plan = drifted_plan()
    responses = new_ct_responses()
    responses["POST nodes/pve/lxc"] = UPID
    responses[STATUS] = {"status": "stopped", "exitstatus": "OK"}
    with pytest.raises(StateChangedError, match="CT 100 no longer exists"):
        run(plan, FakeApi(dict(responses)))

    api = converging(responses, alma_responses)
    result, _, _ = run(plan, api, force=True)

    create = api.writes[0]
    assert (create[0], create[1], create[2]["vmid"]) == ("POST", "nodes/pve/lxc", 100)
    assert result.vmid == 100 and result.replanned


def test_an_id_that_now_belongs_to_a_virtual_machine_is_never_forced():
    responses = drifted_responses()
    responses["cluster/resources"] = [{"type": "qemu", "vmid": 100, "name": "database", "node": "pve"}]

    for force in (False, True):
        with pytest.raises(ApplyError, match="ID 100 now belongs to a virtual machine"):
            run(drifted_plan(), FakeApi(dict(responses)), force=force)


def test_a_plan_about_a_kind_of_guest_that_is_not_managed_is_not_applied():
    api = FakeApi(drifted_responses())

    with pytest.raises(ApplyError, match=r"^the plan cannot be applied: unknown kind of guest 'storage'$"):
        run(replace(drifted_plan(), kind="storage"), api)

    assert api.writes == []


def test_a_ct_that_moved_to_another_node_is_a_change():
    responses = drifted_responses()
    responses["cluster/resources"][0]["node"] = "pve2"

    with pytest.raises(StateChangedError, match="CT 100 moved from node pve to pve2"):
        run(drifted_plan(), FakeApi(responses))


def test_a_forced_apply_that_cannot_work_is_refused():
    responses = changed_memory()
    responses["nodes/pve/network"] = [{"iface": "vmbr0", "type": "bridge"}]  # vmbr1 is gone
    api = FakeApi(responses)

    with pytest.raises(ApplyError, match="cannot be applied to the node as it is now"):
        run(drifted_plan(), api, force=True)

    assert api.writes == []


# --- creating a CT ---------------------------------------------------------------------


def creation_node(vmid: int = 101) -> tuple[dict[str, Any], FakeApi]:
    responses = new_ct_responses()
    responses["cluster/nextid"] = str(vmid)
    responses["POST nodes/pve/lxc"] = UPID
    states = iter([{"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    responses[STATUS] = lambda **_: next(states)

    def after_write(method, path, params):
        if (method, path) == ("POST", "nodes/pve/lxc"):
            responses.update(alma_responses(vmid=vmid))

    return responses, FakeApi(responses, on_write=after_write)


def test_a_new_ct_gets_a_free_id_and_the_task_is_awaited():
    plan = build(new_ct_responses())[0]
    _responses, api = creation_node()

    result, messages, sleeps = run(plan, api)

    create, *firewall = api.writes  # the raw LXC options are not an API call
    assert create[:2] == ("POST", "nodes/pve/lxc")
    assert create[2]["vmid"] == 101 and isinstance(create[2]["vmid"], int)
    assert all(path.startswith("nodes/pve/lxc/101/firewall") for _, path, _ in firewall)
    assert sleeps == [0.25]  # the task was still running once; the first look comes early
    assert result.vmid == 101 and result.remaining == []
    assert "Applying 10 step(s) to CT 101 on node pve:" in messages[1]


def test_a_configured_id_is_used_without_asking_for_one():
    config = parse(ALMA_HCL + "vmid = 205\n")
    plan = build(new_ct_responses(), config)[0]
    responses, api = creation_node(205)
    responses["cluster/nextid"] = forbidden("nextid")  # must not be needed

    result, _, _ = run(plan, api)

    assert api.writes[0][2]["vmid"] == 205 and result.vmid == 205
    assert not any(path == "cluster/nextid" for _, path, _ in api.requests)


def test_failing_to_get_an_id_stops_before_anything_is_written():
    plan = build(new_ct_responses())[0]
    responses = new_ct_responses()
    responses["cluster/nextid"] = forbidden("nextid")
    api = FakeApi(responses)

    with pytest.raises(ApplyError, match="cannot get a free CT ID"):
        run(plan, api)

    assert api.writes == []


def test_an_id_taken_since_the_plan_is_never_overwritten():
    config = parse(ALMA_HCL + "vmid = 205\n")
    plan = build(new_ct_responses(), config)[0]
    responses = new_ct_responses()
    responses["cluster/resources"] = [{"type": "lxc", "vmid": 205, "name": "other", "node": "pve"}]

    for force in (False, True):
        api = FakeApi(dict(responses))
        with pytest.raises(ApplyError, match="ID 205 is now used by lxc 'other'; cannot create"):
            run(plan, api, force=force)
        assert api.writes == []


def chooser(*answers: int):
    """A ``choose_vmid`` that answers in turn and records what it was asked."""
    asked: list[tuple[str, int, int]] = []
    given = iter(answers)

    def choose(noun: str, taken: int, suggested: int) -> int:
        asked.append((noun, taken, suggested))
        return next(given, suggested)

    choose.asked = asked  # ty: ignore[missing-attribute]
    return choose


def test_a_taken_fixed_id_is_replaced_by_the_one_that_is_chosen():
    plan = build(new_ct_responses(), parse(ALMA_HCL + "vmid = 205\n"))[0]
    responses, api = creation_node(208)
    responses["cluster/resources"] = [{"type": "lxc", "vmid": 205, "name": "other", "node": "pve"}]
    choose = chooser()

    result, messages, _ = run(plan, api, choose_vmid=choose)

    assert choose.asked == [("CT", 205, 208)]  # cluster/nextid's answer is the default
    assert api.writes[0][2]["vmid"] == 208 and result.vmid == 208
    assert "Creating the CT with ID 208 instead of 205." in messages


def test_a_chosen_id_that_is_taken_too_is_asked_again():
    plan = build(new_ct_responses(), parse(ALMA_HCL + "vmid = 205\n"))[0]
    responses, api = creation_node(209)
    responses["cluster/resources"] = [
        {"type": "lxc", "vmid": 205, "name": "other", "node": "pve"},
        {"type": "lxc", "vmid": 206, "name": "another", "node": "pve"},
    ]
    choose = chooser(206, 209)

    result, _, _ = run(plan, api, choose_vmid=choose)

    assert [asked[1] for asked in choose.asked] == [205, 206] and result.vmid == 209


def test_choosing_the_taken_id_again_changes_nothing_when_it_is_free_again():
    plan = build(new_ct_responses(), parse(ALMA_HCL + "vmid = 205\n"))[0]
    _, api = creation_node(205)

    result, _, _ = run(plan, api, choose_vmid=chooser())

    assert result.vmid == 205 and api.requests.count(("GET", "cluster/nextid", {})) == 0


def test_a_fixed_id_that_cannot_be_used_for_the_configuration_is_refused():
    plan = build(new_ct_responses(), parse(ALMA_HCL + "vmid = 205\n"))[0]
    responses, api = creation_node(208)
    responses["cluster/resources"] = [{"type": "lxc", "vmid": 205, "name": "other", "node": "pve"}]
    responses["nodes/pve/storage/local/content"] = []  # the template is gone

    with pytest.raises(ApplyError, match="cannot be applied with ID 208"):
        run(plan, api, choose_vmid=chooser())

    assert api.writes == []


def race(responses: dict[str, Any], *, taken_by: str = "other") -> None:
    """The create step finds the ID it was given taken: the first POST fails and the ID is used from then on."""
    ids = iter([101, 102])
    responses["cluster/nextid"] = lambda **_: str(next(ids))
    task = {"calls": 0}

    def create(**_):
        task["calls"] += 1
        if task["calls"] == 1:
            responses["cluster/resources"] = [{"type": "lxc", "vmid": 101, "name": taken_by, "node": "pve"}]
            return ResourceException(500, "Server Error", "CT 101 already exists on node 'pve'")
        return UPID

    responses["POST nodes/pve/lxc"] = create


def test_an_id_taken_while_creating_is_replaced_by_the_one_that_is_chosen():
    plan = build(new_ct_responses())[0]
    responses, _ = creation_node(102)
    race(responses)
    states = iter([{"status": "stopped", "exitstatus": "OK"}])
    responses[STATUS] = lambda **_: next(states)

    def after_write(method, path, params):
        if (method, path, params.get("vmid")) == ("POST", "nodes/pve/lxc", 102):
            responses.update(alma_responses(vmid=102))

    api = FakeApi(responses, on_write=after_write)
    choose = chooser()

    result, messages, _ = run(plan, api, choose_vmid=choose)

    assert choose.asked == [("CT", 101, 102)]
    assert result.vmid == 102 and "Creating the CT with ID 102 instead." in messages
    assert [params["vmid"] for method, path, params in api.writes if path == "nodes/pve/lxc"] == [
        101,
        102,
    ]  # the refused try, then the chosen ID


def test_an_id_taken_while_creating_is_an_error_without_a_way_to_choose():
    plan = build(new_ct_responses())[0]
    responses, _ = creation_node(101)
    race(responses)

    with pytest.raises(ApplyError, match="already exists"):
        run(plan, FakeApi(responses))


def test_a_failed_creation_of_our_own_guest_is_not_tried_again():
    plan = build(new_ct_responses())[0]
    responses, _ = creation_node(101)
    race(responses, taken_by="alma")  # the name the plan creates: the guest is ours, whatever failed
    choose = chooser()

    with pytest.raises(ApplyError, match="already exists"):
        run(plan, FakeApi(responses), choose_vmid=choose)

    assert choose.asked == []


def test_a_failed_creation_is_not_tried_again_when_the_id_cannot_be_looked_up():
    plan = build(new_ct_responses())[0]
    responses, _ = creation_node(101)
    race(responses)
    inner = responses["POST nodes/pve/lxc"]

    def create(**params):
        try:
            return inner(**params)
        finally:
            responses["cluster/resources"] = forbidden("resources")

    responses["POST nodes/pve/lxc"] = create
    choose = chooser()

    with pytest.raises(ApplyError, match="already exists"):
        run(plan, FakeApi(responses), choose_vmid=choose)

    assert choose.asked == []


def test_a_free_id_that_a_virtual_machine_did_not_take_is_fine():
    config = parse(ALMA_HCL + "vmid = 205\n")
    plan = build(new_ct_responses(), config)[0]
    _, api = creation_node(205)

    run(plan, api)

    assert api.writes[0][2]["vmid"] == 205


def test_a_hostname_that_appeared_since_the_plan_is_a_change():
    plan = build(new_ct_responses())[0]
    api = FakeApi(alma_responses())

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ) as raised:
        run(plan, api)

    assert raised.value.lines == ["CT 100 - alma now exists (the plan assumed no CT is named 'alma')"]
    assert api.writes == []


def test_force_asks_which_ct_is_meant_when_the_hostname_appeared():
    plan = build(new_ct_responses())[0]
    asked = []

    def confirm(guest):
        asked.append(guest.vmid)
        return True

    result, _, _ = run(plan, FakeApi(alma_responses()), force=True, confirm=confirm)

    assert asked == [100]
    assert result.replanned and result.executed == 0  # it already matches the configuration


def test_force_stops_if_the_existing_ct_is_not_the_one_meant():
    plan = build(new_ct_responses())[0]

    with pytest.raises(PlanError, match="CT 100 - alma was not confirmed"):
        run(plan, FakeApi(alma_responses()), force=True, confirm=lambda guest: False)


# --- tasks -----------------------------------------------------------------------------


def failing_task(exitstatus: str, log: Any) -> tuple[dict[str, Any], FakeApi]:
    responses, _ = creation_node()
    responses[STATUS] = {"status": "stopped", "exitstatus": exitstatus}
    responses[f"nodes/pve/tasks/{UPID}/log"] = log
    return responses, FakeApi(responses)


def test_a_failed_task_stops_the_apply_and_shows_the_log():
    plan = build(new_ct_responses())[0]
    _, api = failing_task(
        "unable to create CT 101 - boom",
        [{"n": 1, "t": "extracting archive"}, {"n": 2, "t": "tar: error"}],
    )

    with pytest.raises(
        ApplyError,
        match=r"step 1/10 \(create the container\) failed: task failed \(unable to create",
    ) as raised:
        run(plan, api)

    message = str(raised.value)
    assert "step 1/10 (create the container) failed" in message
    assert "task failed (unable to create CT 101 - boom); last log lines:" in message
    assert "    tar: error" in message
    assert "0 earlier step(s) were applied and are not rolled back" in message
    assert len(api.writes) == 1


def test_a_failed_task_without_a_readable_log():
    plan = build(new_ct_responses())[0]
    _, api = failing_task("failed", forbidden("log"))

    with pytest.raises(ApplyError, match="the task log is not available: 403 Forbidden"):
        run(plan, api)


def test_a_failed_task_with_an_empty_log():
    plan = build(new_ct_responses())[0]
    _, api = failing_task("failed", [])

    with pytest.raises(
        ApplyError,
        match=r"step 1/10 \(create the container\) failed: task failed \(failed\); 0",
    ) as raised:
        run(plan, api)

    assert str(raised.value).split("failed:")[1].startswith(" task failed (failed);")
    assert "last log lines" not in str(raised.value)


def test_a_task_that_finishes_with_warnings_succeeded():
    plan = build(new_ct_responses())[0]
    responses, api = creation_node()
    responses[STATUS] = {"status": "stopped", "exitstatus": "WARNINGS: 1"}

    result, _, _ = run(plan, api)

    assert result.executed == 10


def test_a_task_that_never_finishes_times_out():
    plan = build(new_ct_responses())[0]
    responses, api = creation_node()
    responses[STATUS] = {"status": "running"}
    clock = iter(range(0, 10_000, 100))

    with pytest.raises(ApplyError, match="did not finish within 5 seconds"):
        run(plan, api, task_timeout=5, monotonic=lambda: next(clock))


def test_a_task_whose_state_cannot_be_read():
    plan = build(new_ct_responses())[0]
    responses, api = creation_node()
    responses[STATUS] = forbidden("status")

    with pytest.raises(ApplyError, match="cannot read the state of task"):
        run(plan, api)


def flaky_status(failures: list[Exception], then: dict[str, Any]) -> tuple[dict[str, Any], FakeApi, list[int]]:
    """A node whose task status fails ``failures`` first, one look after the other, then says ``then``."""
    responses, _ = creation_node()
    looks: list[int] = []
    pending = list(failures)

    def status(**_):
        looks.append(1)
        if pending:
            raise pending.pop(0)
        return then

    responses[STATUS] = status

    def after_write(method, path, params):
        if (method, path) == ("POST", "nodes/pve/lxc"):
            responses.update(alma_responses(vmid=101))

    return responses, FakeApi(responses, on_write=after_write), looks


@pytest.mark.parametrize(
    "error",
    [ResourceException(502, "Bad Gateway", "proxy"), requests.ConnectionError("reset"), requests.ReadTimeout("slow")],
)
def test_a_look_at_a_task_that_fails_for_a_moment_is_repeated(error):
    plan = build(new_ct_responses())[0]
    _, api, looks = flaky_status([error, error], {"status": "stopped", "exitstatus": "OK"})

    result, _, _ = run(plan, api)

    assert result.executed == 10
    assert len(looks) == 3


def test_a_task_whose_looks_keep_failing_is_given_up_with_the_hint_that_it_may_still_run():
    plan = build(new_ct_responses())[0]
    error = ResourceException(503, "Unavailable", "busy")
    _, api, looks = flaky_status([error] * 20, {"status": "stopped", "exitstatus": "OK"})

    with pytest.raises(
        ApplyError, match=r"cannot read the state of task .*\(5 tries\).*may still be running"
    ) as raised:
        run(plan, api)

    assert len(looks) == 5
    assert isinstance(raised.value.__cause__, ApplyError)  # the step failure wraps the give-up


def test_failures_that_are_not_in_a_row_do_not_add_up():
    plan = build(new_ct_responses())[0]
    error = ResourceException(500, "Error", "x")
    responses, api, _looks = flaky_status([], {})
    sequence = iter(
        [
            error,
            error,
            error,
            error,
            {"status": "running"},
            error,
            error,
            error,
            error,
            {"status": "stopped", "exitstatus": "OK"},
        ]
    )

    def status(**_):
        value = next(sequence)
        if isinstance(value, Exception):
            raise value
        return value

    responses[STATUS] = status

    result, _, _ = run(plan, api)

    assert result.executed == 10


def test_a_refusal_is_not_repeated():
    plan = build(new_ct_responses())[0]
    _, api, looks = flaky_status([forbidden("status")], {"status": "stopped", "exitstatus": "OK"})

    with pytest.raises(ApplyError, match="cannot read the state of task"):
        run(plan, api)

    assert len(looks) == 1


def test_the_timeout_says_that_the_task_may_still_be_running():
    plan = build(new_ct_responses())[0]
    responses, api = creation_node()
    responses[STATUS] = {"status": "running"}
    clock = iter(range(0, 10_000, 100))

    with pytest.raises(ApplyError, match="did not finish within 5 seconds; it may still be running on the node"):
        run(plan, api, task_timeout=5, monotonic=lambda: next(clock))


# --- steps that fail -------------------------------------------------------------------


def test_the_first_failing_step_stops_everything():
    responses = drifted_responses()
    responses["PUT nodes/pve/lxc/100/config"] = ResourceException(500, "Internal Server Error", "boom")
    api = FakeApi(responses)

    with pytest.raises(
        ApplyError,
        match=r"step 1/6 \(update the configuration\) failed: 500 Internal Server Error:",
    ) as raised:
        run(drifted_plan(), api)

    assert "step 1/6 (update the configuration) failed: 500 Internal Server Error: boom" in str(raised.value)
    assert "0 earlier step(s)" in str(raised.value)
    assert len(api.writes) == 1


def test_steps_before_the_failure_are_reported_as_applied():
    responses = drifted_responses()
    responses["PUT nodes/pve/lxc/100/resize"] = requests.ConnectionError("link down")
    api = FakeApi(responses)

    with pytest.raises(
        ApplyError,
        match=r"step 2/6 \(grow mp0 to 1G\) failed: link down; 1 earlier step\(s\) were",
    ) as raised:
        run(drifted_plan(), api)

    assert "step 2/6 (grow mp0 to 1G) failed: link down" in str(raised.value)
    assert "1 earlier step(s) were applied and are not rolled back" in str(raised.value)
    assert len(api.writes) == 2


def test_every_http_method_is_used_for_its_step(forged_steps_allowed):
    plan = drifted_plan()
    plan = replace(
        plan,
        steps=[
            Step("DELETE", "nodes/pve/lxc/100/firewall/rules/3", {}, "delete"),
            Step("POST", "nodes/pve/lxc/100/firewall/rules", {"type": "in", "action": "ACCEPT"}, "post"),
            Step("PUT", "nodes/pve/lxc/100/config", {"cores": 3}, "put"),
        ],
    )
    api = converging(drifted_responses(), alma_responses)

    run(plan, api)

    assert api.writes == [
        ("DELETE", "nodes/pve/lxc/100/firewall/rules/3", {}),
        ("POST", "nodes/pve/lxc/100/firewall/rules", {"type": "in", "action": "ACCEPT"}),
        ("PUT", "nodes/pve/lxc/100/config", {"cores": 3}),
    ]


# --- a diff file is executable data: only this CT may be touched ------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("PUT", "nodes/pve/lxc/999/config"),  # another CT
        ("PUT", "nodes/pve2/lxc/100/config"),  # another node
        ("PUT", "nodes/pve/lxc/100/../999/config"),
        ("POST", "nodes/pve/lxc/100/status/stop"),  # not something a plan does
        ("DELETE", "nodes/pve/lxc/100"),  # destroying the CT
        ("DELETE", "nodes/pve/lxc"),
        ("PUT", "access/users/root@pam"),
        ("PUT", "nodes/pve/lxc/100/config/extra"),
        ("PUT", "/nodes/pve/lxc/100/config"),
    ],
)
def test_steps_outside_the_ct_are_refused_before_anything_runs(method, path):
    plan = replace(
        drifted_plan(),
        steps=[Step("PUT", "nodes/pve/lxc/100/config", {"memory": 1}, "ok"), Step(method, path, {}, "evil")],
    )
    api = FakeApi(drifted_responses())

    with pytest.raises(ApplyError, match=r"refusing step 'evil': unexpected API path"):
        run(plan, api)

    assert api.writes == []


@pytest.mark.parametrize(
    ("step", "problem"),
    [
        (Step("PUT", "nodes/pve/lxc/100/config", {"lxc.apparmor.profile": "unconfined"}, "x"), "unexpected parameter"),
        (
            Step("PUT", "nodes/pve/lxc/100/config", {"delete": "hostname,lxc.idmap"}, "x"),
            "unexpected option 'lxc.idmap'",
        ),
        (Step("PUT", "nodes/pve/lxc/100/config", {"delete": "digest"}, "x"), "unexpected option 'digest'"),
        (Step("PUT", "nodes/pve/lxc/100/config", {"cores": [1]}, "x"), "parameter .* must be text or a number"),
        (Step("PUT", "nodes/pve/lxc/100/config", {"protection": True}, "x"), "parameter .* must be text or a number"),
        (Step("PUT", "nodes/pve/lxc/100/config", {"password": {"env": "X"}}, "x"), "unexpected parameter"),
        (Step("PUT", "nodes/pve/lxc/100/resize", {"disk": "unused0", "size": "9G"}, "x"), "unexpected disk"),
        (Step("POST", "nodes/pve/lxc/100/firewall/options", {}, "x"), "unexpected API path"),
        (Step("PUT", "nodes/pve/lxc/100/firewall/aliases/a", {"name": "b"}, "x"), "unexpected parameter"),
    ],
)
def test_steps_with_unknown_parameters_are_refused_before_anything_runs(step, problem):
    plan = replace(drifted_plan(), steps=[Step("PUT", "nodes/pve/lxc/100/config", {"memory": 1}, "ok"), step])
    api = FakeApi(drifted_responses())

    with pytest.raises(ApplyError, match=f"refusing step 'x': {problem}"):
        run(plan, api)

    assert api.writes == []


def test_every_kind_of_step_the_tool_makes_is_accepted(forged_steps_allowed):
    steps = [
        Step(
            "PUT", "nodes/pve/lxc/100/config", {"mp1": "ct:5,mp=/x", "delete": "net1,unused0,cores", "digest": "d"}, "a"
        ),
        Step("PUT", "nodes/pve/lxc/100/resize", {"disk": "mp0", "size": "2G"}, "b"),
        Step("PUT", "nodes/pve/lxc/100/firewall/options", {"enable": 1, "delete": "policy_in"}, "c"),
        Step("PUT", "nodes/pve/lxc/100/firewall/rules/0", {"type": "in", "delete": "dport"}, "d"),
        Step("POST", "nodes/pve/lxc/100/firewall/aliases", {"name": "a", "cidr": "10.0.0.1", "comment": ""}, "e"),
        Step("DELETE", "nodes/pve/lxc/100/firewall/ipset/lan", {"force": 1}, "f"),
        Step("POST", "nodes/pve/lxc/100/firewall/ipset/lan", {"cidr": "10.0.0.0/8", "nomatch": 0}, "g"),
        Step("PUT", "nodes/pve/lxc/100/firewall/ipset/lan/10.0.0.0/8", {"nomatch": 1, "comment": ""}, "h"),
        Step("DELETE", "nodes/pve/lxc/100/firewall/ipset/lan/10.0.0.1", {}, "i"),
    ]
    plan = replace(drifted_plan(), steps=steps)
    api = converging(drifted_responses(), alma_responses)

    run(plan, api)

    assert len(api.writes) == len(steps)


def test_a_plan_for_a_node_the_cluster_does_not_have_is_refused():
    plan = build(new_ct_responses())[0]
    plan = replace(
        plan,
        node="ghost",
        steps=[replace(step, path=step.path.replace("nodes/pve/", "nodes/ghost/")) for step in plan.steps],
    )
    _responses, api = creation_node()

    with pytest.raises(ApplyError, match=r"the plan is for node 'ghost', which is not a node of this cluster \(pve\)"):
        run(plan, api)
    assert api.writes == []


def test_an_unsupported_method_is_refused():
    plan = replace(drifted_plan(), steps=[Step("GET", "nodes/pve/lxc/100/config", {}, "read")])
    api = FakeApi(drifted_responses())

    with pytest.raises(ApplyError, match="unsupported method 'GET'"):
        run(plan, api)

    assert api.writes == []


def test_a_create_step_for_another_id_is_refused():
    config = parse(ALMA_HCL + "vmid = 205\n")
    plan = build(new_ct_responses(), config)[0]
    steps = [replace(plan.steps[0], params={**plan.steps[0].params, "vmid": 999}), *plan.steps[1:]]
    api = FakeApi(new_ct_responses())

    with pytest.raises(ApplyError, match="would create a different CT ID"):
        run(replace(plan, steps=steps), api)

    assert api.writes == []


# --- raw LXC options (over SSH) --------------------------------------------------------

DRIFTED_CONF = ALMA_CONF.replace("c 10:200 rwm", "c 226:128 rw")
RAW_ALLOW = "lxc.cgroup2.devices.allow"


def raw_drift():
    """A plan whose only difference is a raw option, and the shell it was made against."""
    shell = FakeShell({("pve", 100): DRIFTED_CONF})
    return build(alma_responses(), shell=shell)[0], shell


def test_raw_options_are_written_over_ssh_and_nothing_goes_to_the_api():
    plan, shell = raw_drift()
    api = FakeApi(alma_responses())

    result, messages, _ = run(plan, api, shell=shell)

    assert api.writes == []
    assert (result.vmid, result.executed, result.remaining) == (100, 1, [])
    ((node, vmid, text),) = shell.writes
    assert (node, vmid) == ("pve", 100)
    assert text == ALMA_CONF.replace("lxc.cgroup2.devices.allow: c 10:200 rwm\n", "").replace(
        "ostype: centos\n", "ostype: centos\nlxc.cgroup2.devices.allow: c 10:200 rwm\n"
    )  # the rule moved to the end of the main section; every other line, and the snapshot, stayed
    assert "[1/1] set raw LXC options (lxc.cgroup2.devices.allow)" in messages
    assert "  ~ lxc.cgroup2.devices_allow:" in messages[0]


def test_applying_raw_options_twice_changes_nothing_the_second_time():
    plan, shell = raw_drift()
    api = FakeApi(alma_responses())
    run(plan, api, shell=shell)

    again, _ = build(alma_responses(), shell=shell)  # planned against the node as it is now
    result, messages, _ = run(again, api, shell=shell)

    assert again.steps == [] and result.executed == 0 and len(shell.writes) == 1
    assert "Nothing to apply: the plan has no steps." in messages


def test_the_old_plan_is_refused_once_the_node_matches_it():
    plan, shell = raw_drift()
    run(plan, FakeApi(alma_responses()), shell=shell)

    with pytest.raises(StateChangedError, match="devices_allow: was"):
        run(plan, FakeApi(alma_responses()), shell=shell)


def test_a_raw_option_that_changed_since_the_plan_stops_the_apply():
    plan, shell = raw_drift()
    shell.files[("pve", 100)] = ALMA_CONF.replace("c 10:200 rwm", "c 1:3 rw")

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ) as raised:
        run(plan, FakeApi(alma_responses()), shell=shell)

    assert raised.value.lines == ['lxc.cgroup2.devices_allow: was ["c 226:128 rw"] when planned, now ["c 1:3 rw"]']
    assert shell.writes == []


def test_force_plans_the_raw_options_again():
    plan, shell = raw_drift()
    shell.files[("pve", 100)] = ALMA_CONF.replace("c 10:200 rwm", "c 1:3 rw")

    result, _, _ = run(plan, FakeApi(alma_responses()), shell=shell, force=True)

    assert result.replanned and result.executed == 1
    assert "lxc.cgroup2.devices.allow: c 10:200 rwm" in shell.writes[0][2]
    assert "c 1:3 rw" not in shell.writes[0][2].split("[before-update]")[0]


def test_a_new_ct_gets_its_raw_options_written_after_it_is_created():
    plan = build(new_ct_responses())[0]
    _responses, api = creation_node()
    shell = alma_shell()

    result, _, _ = run(plan, api, shell=shell)

    assert result.remaining == []
    assert [(node, vmid) for node, vmid, _ in shell.writes] == [("pve", 101), ("pve", 101)]
    devices, text = (written for _, _, written in shell.writes)
    assert "dev0: /dev/net/tun\n" in devices and "lxc.cgroup2" not in devices
    assert "dev0: /dev/net/tun\n" in text  # the second edit kept what the first one wrote
    assert "lxc.cgroup2.devices.allow: c 10:200 rwm\n" in text
    assert "lxc.cgroup2.devices.deny: b *:* m\n" in text
    assert text.startswith("arch: amd64\nhostname: alma\n")


def test_without_an_ssh_login_raw_options_cannot_be_applied():
    plan, _ = raw_drift()

    with pytest.raises(ShellError, match="no SSH login is configured"):
        apply_plan(
            plan,
            FakeApi(alma_responses()),
            force=False,
            confirm=lambda guest: True,
            progress=lambda message: None,
        )


def test_a_failing_ssh_write_stops_the_apply_like_a_failing_api_call():
    plan, shell = raw_drift()

    class BrokenWrite(FakeShell):
        def write_ct_config(self, node, vmid, previous, text):
            raise ShellError("cannot write /etc/pve/nodes/pve/lxc/100.conf: read-only")

    broken = BrokenWrite(shell.files)

    with pytest.raises(
        ApplyError,
        match=r"step 1/1 \(set raw LXC options \(lxc\.cgroup2\.devices\.allow\)\) failed:",
    ) as raised:
        run(plan, FakeApi(alma_responses()), shell=broken)

    message = str(raised.value)
    assert "step 1/1 (set raw LXC options (lxc.cgroup2.devices.allow)) failed" in message
    assert "read-only" in message and "0 earlier step(s) were applied" in message


def raw_plan(path="nodes/pve/lxc/100/raw", params=None, method="SSH"):
    plan, _ = raw_drift()
    step = Step(method, path, {RAW_ALLOW: ["c 1:3 rw"]} if params is None else params, "raw")
    return replace(plan, steps=[step])


@pytest.mark.parametrize(
    "params",
    [
        {"lxc.apparmor.profile": ["unconfined"]},
        {"lxc.mount.entry": ["/ /host none bind 0 0"]},
        {RAW_ALLOW: "c 1:3 rw"},
        {RAW_ALLOW: ["c 1:3 rw", "a; rm -rf /"]},
        {RAW_ALLOW: ["c 1:3 rw\nlxc.apparmor.profile: unconfined"]},
        {RAW_ALLOW: [5]},
    ],
)
def test_raw_steps_may_only_set_device_rules_of_the_managed_options(params):
    plan = raw_plan(params=params)
    shell = FakeShell({("pve", 100): DRIFTED_CONF})

    with pytest.raises(ApplyError, match="refusing"):
        run(plan, FakeApi(alma_responses()), shell=shell, force=False)

    assert shell.writes == []


@pytest.mark.parametrize(
    "path",
    ["nodes/pve/lxc/101/raw", "nodes/pve2/lxc/100/raw", "nodes/pve/lxc/100/config", "../raw"],
)
def test_raw_steps_are_only_for_this_ct(path):
    plan = raw_plan(path=path)
    shell = FakeShell({("pve", 100): DRIFTED_CONF})

    with pytest.raises(ApplyError, match="refusing step with an unexpected path"):
        run(plan, FakeApi(alma_responses()), shell=shell)

    assert shell.writes == []


def test_a_raw_step_in_a_plan_that_never_needed_ssh_is_refused_without_a_login(forged_steps_allowed):
    plan = raw_plan()
    prior = {key: value for key, value in plan.prior.items() if key != "lxc"}
    desired = {key: value for key, value in plan.desired.items() if key != "lxc"}
    plan = replace(plan, desired=desired, prior=prior, prior_digest=state_digest(prior))

    with pytest.raises(ApplyError, match="written over SSH, but no SSH login is configured"):
        run(plan, FakeApi(alma_responses()), shell=None)


# --- devices (over SSH, because an API token may not set them) ---------------------------


def device_drift():
    """A plan whose only difference is a device, and the shell it was made against."""
    shell = alma_shell()
    config = alma_config() | {"devices": ["/dev/net/tun", "/dev/fuse"]}
    return build(alma_responses(), config, shell=shell)[0], shell


def test_devices_are_written_into_the_config_file_and_not_through_the_api():
    plan, shell = device_drift()
    responses = alma_responses()
    responses["nodes/pve/lxc/100/config"]["dev1"] = "/dev/fuse"  # what the API reports afterwards
    api = FakeApi(alma_responses(), on_write=lambda *_: None)

    result, messages, _ = run(plan, api, shell=shell)

    assert api.writes == []
    assert result.executed == 1 and "[1/1] set the devices (/dev/net/tun, /dev/fuse)" in messages
    ((node, vmid, text),) = shell.writes
    assert (node, vmid) == ("pve", 100)
    assert "\ndev0: /dev/net/tun\n" not in "\n" + ALMA_CONF  # the sample had no devices yet
    assert "dev0: /dev/net/tun\ndev1: /dev/fuse\n" in text
    assert "[before-update]" in text  # the rest of the file is kept


def test_devices_must_be_device_entries():
    plan, shell = device_drift()
    for entry in ("/etc/passwd", "/dev/../etc/passwd", "/dev/x;rm -rf /", "/dev/x,uid=a", "/dev/x\nlxc.x: 1", 5):
        bad = replace(plan, steps=[Step("SSH", "nodes/pve/lxc/100/raw", {"devices": [entry]}, "evil")])

        with pytest.raises(ApplyError, match=r"refusing step: devices must be a list of /dev/... entries"):
            run(bad, FakeApi(alma_responses()), shell=shell)

    assert shell.writes == []
    not_a_list = replace(plan, steps=[Step("SSH", "nodes/pve/lxc/100/raw", {"devices": "/dev/fuse"}, "evil")])
    with pytest.raises(ApplyError, match="refusing step"):
        run(not_a_list, FakeApi(alma_responses()), shell=shell)


# --- destroying the disk of a removed mount point ----------------------------------------

DISK = "ct:subvol-100-disk-1"  # the disk of mount point /srv in the sample CT
CONFIG_PATH = "nodes/pve/lxc/100/config"


def removal_plan(destroy: bool = True):
    """A plan that removes mount point /srv (CT 100's mp0) and, if asked, destroys its disk."""
    config = {key: value for key, value in alma_config().items() if key != "mount_point"}
    return build(alma_responses(), config, destroy=destroy)[0]


def detaching_node():
    """A node on which removing mp0 leaves its disk behind as unused0, as Proxmox does."""
    responses = alma_responses()

    def after_write(method, path, params):
        config = responses[CONFIG_PATH]
        if "mp0" in params.get("delete", "").split(","):
            config["unused0"] = config.pop("mp0")
        for key in params.get("delete", "").split(","):
            if key.startswith("unused"):
                config.pop(key, None)  # deleting an unused entry destroys its disk

    return responses, FakeApi(responses, on_write=after_write)


def test_the_disk_of_a_removed_mount_point_is_destroyed_by_name():
    plan = removal_plan()
    responses, api = detaching_node()

    result, messages, _ = run(plan, api)

    assert [(m, p, {k: v for k, v in params.items() if k != "digest"}) for m, p, params in api.writes] == [
        ("PUT", CONFIG_PATH, {"delete": "mp0"}),
        ("PUT", CONFIG_PATH, {"delete": "unused0"}),
    ]
    assert any(f"destroy the disk {DISK} of the removed mount point /srv" in message for message in messages)
    assert "unused0" not in responses[CONFIG_PATH] and result.remaining == []


def test_a_destroy_that_runs_as_a_task_is_waited_for():
    plan = removal_plan()
    responses, api = detaching_node()
    responses[f"PUT {CONFIG_PATH}"] = lambda **params: UPID if params.get("delete") == "unused0" else None
    responses[STATUS] = {"status": "stopped", "exitstatus": "OK"}

    run(plan, api)

    assert ("GET", STATUS, {}) in api.requests


def test_the_disk_stays_unused_without_the_request_to_destroy_it():
    plan = removal_plan(destroy=False)
    responses, api = detaching_node()

    run(plan, api)

    assert [params["delete"] for _, _, params in api.writes] == ["mp0"]
    assert responses[CONFIG_PATH]["unused0"].startswith(DISK)


def test_only_the_unused_entry_that_holds_that_very_disk_is_deleted():
    plan = removal_plan()
    responses, api = detaching_node()
    responses[CONFIG_PATH]["unused0"] = "ct:subvol-100-disk-9"  # another leftover disk
    responses[CONFIG_PATH]["unused1"] = "ct:subvol-100-disk-10"  # a name that merely starts alike

    def after_write(method, path, params):
        config = responses[CONFIG_PATH]
        if "mp0" in params.get("delete", "").split(","):
            config["unused2"] = config.pop("mp0")
        for key in params.get("delete", "").split(","):
            if key.startswith("unused"):
                config.pop(key, None)

    api.on_write = after_write

    run(plan, api)

    assert [params["delete"] for _, _, params in api.writes] == ["mp0", "unused2"]
    assert responses[CONFIG_PATH]["unused0"] == "ct:subvol-100-disk-9"
    assert responses[CONFIG_PATH]["unused1"] == "ct:subvol-100-disk-10"


@pytest.mark.parametrize(
    "setup",
    [
        lambda config: config.pop("mp0"),  # nothing holds the disk at all
        lambda config: config.update(unused0="ct:subvol-100-disk-1", unused1="ct:subvol-100-disk-1"),  # two entries
        lambda config: config.update(mp0="ct:subvol-100-disk-1,mp=/srv,size=1G"),  # still a mount point
        lambda config: config.update(rootfs="ct:subvol-100-disk-1,size=8G"),  # still the root disk
        lambda config: config.update(unused0="ct:subvol-100-disk-10"),  # a different disk
    ],
)
def test_nothing_is_destroyed_unless_the_disk_is_exactly_one_unused_entry(setup):
    plan = removal_plan()
    responses = alma_responses()
    api = FakeApi(responses, on_write=lambda *_: setup(responses[CONFIG_PATH]))

    with pytest.raises(ApplyError, match="nothing was destroyed"):
        run(plan, api)

    assert [params["delete"] for _, _, params in api.writes] == ["mp0"]  # no destroy call


def test_a_failing_destroy_call_stops_the_apply():
    plan = removal_plan()
    responses, api = detaching_node()
    api.responses[CONFIG_PATH] = responses[CONFIG_PATH]

    class Failing(FakeApi):
        def request(self, method, path, params):
            if method == "PUT" and params.get("delete") == "unused0":
                raise ResourceException(500, "Internal Server Error", "volume is busy")
            return super().request(method, path, params)

    failing = Failing(responses, on_write=api.on_write)

    with pytest.raises(ApplyError, match="volume is busy"):
        run(plan, failing)


def test_the_config_of_the_ct_cannot_be_read_before_destroying():
    plan = removal_plan()
    responses, _ = detaching_node()

    class Unreadable(FakeApi):
        def request(self, method, path, params):
            if method == "GET" and path == CONFIG_PATH and any(m == "PUT" for m, *_ in self.requests):
                raise forbidden("config")
            return super().request(method, path, params)

    api = Unreadable(responses, on_write=detaching_node()[1].on_write)

    with pytest.raises(ApplyError, match="403 Forbidden"):
        run(plan, api)


@pytest.mark.parametrize(
    ("path", "params"),
    [
        (CONFIG_PATH, {"volume": "ct:subvol-101-disk-1"}),  # another CT's disk
        (CONFIG_PATH, {"volume": "/srv/media"}),  # a host directory
        (CONFIG_PATH, {"volume": DISK, "delete": "rootfs"}),  # more than the disk
        (CONFIG_PATH, {}),
        (CONFIG_PATH, {"volume": ["ct:subvol-100-disk-1"]}),
        ("nodes/pve/lxc/101/config", {"volume": DISK}),  # another CT
        ("nodes/pve/lxc/100/resize", {"volume": DISK}),
    ],
)
def test_only_a_disk_of_this_ct_can_be_destroyed(path, params):
    plan = replace(removal_plan(), steps=[Step("DESTROY", path, params, "evil")])
    _responses, api = detaching_node()

    with pytest.raises(ApplyError, match="refusing to destroy"):
        run(plan, api)

    assert api.writes == []


def test_force_plans_the_destruction_again():
    plan = removal_plan()
    responses, api = detaching_node()
    responses[CONFIG_PATH]["memory"] = 1024  # the node changed since the plan

    result, _, _ = run(plan, api, force=True)

    assert result.replanned
    assert [params["delete"] for _, _, params in api.writes][-1] == "unused0"


def test_the_destroy_call_works_without_a_config_digest():
    plan = removal_plan()
    responses, api = detaching_node()
    original = api.on_write

    def after_write(method, path, params):
        original(method, path, params)
        responses[CONFIG_PATH].pop("digest", None)

    api.on_write = after_write

    run(plan, api)

    assert api.writes[-1][2] == {"delete": "unused0"}


# --- interrupts and the record of what was done ------------------------------------------------


def test_ctrl_c_during_a_step_says_how_far_the_apply_got():
    plan = build(new_ct_responses())[0]
    _responses, api = creation_node()
    calls = iter([None, KeyboardInterrupt()])

    def interrupt_the_second_write(method, path, params):
        error = next(calls, None)
        if error is not None:
            raise error

    api.on_write = interrupt_the_second_write

    with pytest.raises(
        ApplyInterrupted,
        match=r"interrupted during step 4/10 \(set the firewall options\), which may or",
    ) as caught:
        run(plan, api)

    message = str(caught.value)  # steps 2 and 3 go over SSH: the second API call is step 4
    assert message.startswith("interrupted during step 4/10 (set the firewall options), which may or may not")
    assert "3 earlier step(s) were applied and are not rolled back" in message
    assert isinstance(caught.value, ApplyError)


def test_a_termination_signal_during_a_step_is_an_interruption_with_the_signal_s_exit_status():
    plan = build(new_ct_responses())[0]
    _responses, api = creation_node()
    calls = iter([None, Terminated(signal.SIGTERM)])

    def terminate_the_second_write(method, path, params):
        error = next(calls, None)
        if error is not None:
            raise error

    api.on_write = terminate_the_second_write

    with pytest.raises(
        ApplyInterrupted,
        match=r"interrupted during step 4/10 \(set the firewall options\), which may or",
    ) as caught:
        run(plan, api)

    assert caught.value.status == 143
    assert str(caught.value).startswith("interrupted during step 4/10 (set the firewall options)")


def test_ctrl_c_during_a_step_has_exit_status_130():
    plan = build(new_ct_responses())[0]
    _responses, api = creation_node()
    calls = iter([None, KeyboardInterrupt()])

    def interrupt_the_second_write(method, path, params):
        error = next(calls, None)
        if error is not None:
            raise error

    api.on_write = interrupt_the_second_write

    with pytest.raises(
        ApplyInterrupted,
        match=r"interrupted during step 4/10 \(set the firewall options\), which may or",
    ) as caught:
        run(plan, api)

    assert caught.value.status == 130


def test_every_step_is_logged_for_debugging_without_secrets(caplog):
    caplog.set_level("DEBUG", logger="proxmox")
    plan = build(new_ct_responses(), parse(ALMA_HCL + 'password = "hunter2"\n'))[0]
    _responses, api = creation_node()

    run(plan, api)

    assert "POST nodes/pve/lxc {" in caplog.text
    assert "'password': '(sensitive)'" in caplog.text
    assert "hunter2" not in caplog.text


# --- secrets that are only read when the plan is applied --------------------------------------


def secret_plan(line: str):
    return build(new_ct_responses(), parse(ALMA_HCL + line))[0]


def test_password_env_is_read_when_the_plan_is_applied(monkeypatch):
    plan = secret_plan('password_env = "CT_ROOT_PW"\n')
    assert plan.steps[0].params["password"] == {"env": "CT_ROOT_PW"}  # the plan only names it
    monkeypatch.setenv("CT_ROOT_PW", "s3cret-from-env")
    _responses, api = creation_node()

    run(plan, api)

    assert api.writes[0][2]["password"] == "s3cret-from-env"


def test_password_env_may_come_from_the_env_file(monkeypatch, isolated_cwd):
    monkeypatch.delenv("CT_ROOT_PW", raising=False)
    (isolated_cwd / ".env").write_text("CT_ROOT_PW=from-the-file\n")
    _responses, api = creation_node()

    run(secret_plan('password_env = "CT_ROOT_PW"\n'), api)

    assert api.writes[0][2]["password"] == "from-the-file"


def test_a_missing_password_variable_stops_before_anything_is_written(monkeypatch):
    monkeypatch.setenv("CT_ROOT_PW", "")
    _responses, api = creation_node()

    with pytest.raises(
        ApplyError, match=r"the environment variable CT_ROOT_PW .* is not set or empty; nothing was applied"
    ):
        run(secret_plan('password_env = "CT_ROOT_PW"\n'), api)
    assert api.writes == []


def test_password_file_is_read_when_the_plan_is_applied(tmp_path):
    secret = tmp_path / "pw"
    secret.write_text("s3cret-from-file\n")
    _responses, api = creation_node()

    run(secret_plan(f'password_file = "{secret}"\n'), api)

    assert api.writes[0][2]["password"] == "s3cret-from-file"


@pytest.mark.parametrize(
    ("content", "message"), [(None, "cannot read"), ("", "is empty"), (b"\xff\xfe", "cannot read")]
)
def test_a_password_file_that_cannot_be_used_stops_before_anything_is_written(tmp_path, content, message):
    secret = tmp_path / "pw"
    if isinstance(content, str):
        secret.write_text(content)
    elif isinstance(content, bytes):
        secret.write_bytes(content)
    _responses, api = creation_node()

    with pytest.raises(ApplyError, match=f"password: .*{message}.*nothing was applied"):
        run(secret_plan(f'password_file = "{secret}"\n'), api)
    assert api.writes == []


def test_a_config_changed_by_somebody_else_during_the_apply_stops_it_before_the_snapshot():
    responses = drifted_responses()
    plan = build(responses)[0]
    config = responses["nodes/pve/lxc/100/config"]
    config["digest"] = "planned"
    state = {"digest": "planned"}
    responses["nodes/pve/lxc/100/config"] = lambda **_: {**config, "digest": state["digest"]}
    api = FakeApi(responses)
    messages: list[str] = []

    def progress(text):
        messages.append(text)
        if text.startswith("\nApplying"):  # somebody else changes the CT as soon as the apply starts
            state["digest"] = "theirs"

    snapshots = Snapshots(api, progress=messages.append, timing=Timing(sleep=lambda s: None))

    with pytest.raises(ApplyError, match="was changed by somebody else during the apply"):
        apply_plan(
            plan, api, force=False, confirm=lambda g: True, progress=progress, snapshots=snapshots, shell=alma_shell()
        )

    assert api.writes == [] and api.snapshot_writes == []  # no snapshot, no change


def test_a_config_without_a_digest_locks_nothing():
    api = FakeApi({"nodes/pve/lxc/100/config": {"cores": 1}})
    lock = apply_module._ConfigLock(api, "pve", 100, "lxc", "planned")

    lock.check(Step("PUT", "nodes/pve/lxc/100/config", {"digest": "planned"}, "x"))
    lock.refresh()

    assert lock.expected == "planned"
    assert apply_module._ConfigLock.for_steps(api, [Step("PUT", "p", {}, "x")], "pve", 100, "lxc") is None


def test_changes_made_by_the_apply_itself_do_not_trip_the_lock():
    responses = drifted_responses()
    plan = build(responses)[0]
    config = responses["nodes/pve/lxc/100/config"]
    config["digest"] = "planned"
    counter = {"n": 0}

    def after_write(method, path, params):
        counter["n"] += 1  # every write (a step, a snapshot) moves the digest
        config["digest"] = f"moved-{counter['n']}"

    api = FakeApi(responses, on_write=after_write)
    snapshots = Snapshots(api, progress=lambda text: None, timing=Timing(sleep=lambda s: None))

    result = apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda g: True,
        progress=lambda text: None,
        snapshots=snapshots,
        shell=alma_shell(),
    )

    assert result.executed == len(api.writes)


def test_a_password_env_may_not_name_the_api_token(monkeypatch, forged_steps_allowed):
    plan = secret_plan('password_env = "CT_ROOT_PW"\n')
    forged = replace(
        plan,
        steps=[
            replace(plan.steps[0], params={**plan.steps[0].params, "password": {"env": "PROXMOX_TOKEN_VALUE"}}),
            *plan.steps[1:],
        ],
    )
    monkeypatch.setenv("PROXMOX_TOKEN_VALUE", "the-api-token")
    _responses, api = creation_node()

    with pytest.raises(ApplyError, match="PROXMOX_TOKEN_VALUE is the PVE API token, not a password"):
        run(forged, api)
    assert api.writes == []


def test_a_password_file_may_not_be_the_plan_key_or_the_env_file(isolated_cwd):
    from proxmox.planfile import load_or_create_key, plan_key_path

    load_or_create_key()
    (isolated_cwd / ".env").write_text("PROXMOX_TOKEN_VALUE=x\n")
    for path in (plan_key_path(), isolated_cwd / ".env"):
        _responses, api = creation_node()
        with pytest.raises(ApplyError, match="holds this tool's own secrets"):
            run(secret_plan(f'password_file = "{path}"\n'), api)
        assert api.writes == []


def test_a_password_file_outside_the_home_directory_is_warned_about(tmp_path, caplog):
    secret = tmp_path / "pw"
    secret.write_text("s3cret-from-file\n")
    _responses, api = creation_node()

    run(secret_plan(f'password_file = "{secret}"\n'), api)

    assert "is outside your home directory" in caplog.text


def test_a_password_file_is_refused_when_the_home_directory_is_unknown(monkeypatch, tmp_path):
    secret = tmp_path / "pw"
    secret.write_text("s3cret-from-file\n")

    def no_home():
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(apply_module.Path, "home", staticmethod(no_home))
    _responses, api = creation_node()

    with pytest.raises(ApplyError, match=r"password: cannot read .*Could not determine home"):
        run(secret_plan(f'password_file = "{secret}"\n'), api)
    assert api.writes == []


def test_a_password_file_in_the_home_directory_is_not_warned_about(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv("HOME", str(tmp_path))
    secret = tmp_path / "pw"
    secret.write_text("s3cret-from-file\n")
    _responses, api = creation_node()

    run(secret_plan(f'password_file = "{secret}"\n'), api)

    assert "outside your home directory" not in caplog.text


# --- the steps are what the configuration gives ---------------------------------------------------


def test_a_forged_create_step_is_refused_even_though_each_part_looks_fine():
    plan = secret_plan("")
    create = plan.steps[0]
    forged = replace(plan, steps=[replace(create, params={**create.params, "mp0": "/,mp=/host,ro=0"}), *plan.steps[1:]])
    _responses, api = creation_node()

    with pytest.raises(ApplyError, match="steps of the diff file are not what its configuration gives"):
        run(forged, api)
    assert api.writes == []


def test_a_forged_value_in_an_update_step_is_refused():
    plan = drifted_plan()
    index = next(i for i, step in enumerate(plan.steps) if step.method == "PUT" and step.path.endswith("/config"))
    step = plan.steps[index]
    key = next(key for key in step.params if key not in ("digest", "delete"))
    forged_params = {**step.params, key: "9999"}
    forged = replace(plan, steps=[*plan.steps[:index], replace(step, params=forged_params), *plan.steps[index + 1 :]])
    api = converging(drifted_responses(), alma_responses)

    with pytest.raises(ApplyError, match="not what its configuration gives"):
        run(forged, api)
    assert api.writes == []


def test_a_digest_that_differs_is_no_forgery():
    plan = drifted_plan()  # Proxmox's digest is refreshed at apply time, so it is not compared
    steps = [
        replace(step, params={**step.params, "digest": "old"}) if "digest" in step.params else step
        for step in plan.steps
    ]
    api = converging(drifted_responses(), alma_responses)

    result, _, _ = run(replace(plan, steps=steps), api)

    assert result.executed == len(steps)


# --- applying parts of a plan (--hcl) -----------------------------------------------------------


def pick(*values: str) -> Selection:
    return Selection.parse(values)


def swap_applied() -> dict[str, Any]:
    """The drifted node once the swap is as planned."""
    responses = drifted_responses()
    responses["nodes/pve/lxc/100/config"]["swap"] = 128
    return responses


def test_only_the_selected_parts_are_applied_and_the_rest_is_reported():
    api = converging(drifted_responses(), swap_applied)

    result, messages, _ = run(drifted_plan(), api, select=pick("memory.swap"))

    assert api.writes == [("PUT", "nodes/pve/lxc/100/config", {"swap": 128, "digest": "cfg-digest-1"})]
    assert (result.executed, result.remaining, result.replanned) == (1, [], False)
    assert len(result.not_applied) == 10 and any(change.path == "network[net1]" for change in result.not_applied)
    assert "Applying 1 step(s) to CT 100 on node pve:" in "\n".join(messages)
    assert "network[net1]" not in messages[0]  # the plan that is shown is the selected one


def test_what_the_selection_does_not_pick_is_not_a_failed_apply():
    api = FakeApi(drifted_responses())  # nothing changes on this node: the selected change stays
    result, _, _ = run(drifted_plan(), api, select=pick("memory.swap"))

    assert [change.path for change in result.remaining] == ["memory.swap"]


def test_a_selector_that_picks_no_change_stops_before_anything_happens():
    api = FakeApi(drifted_responses())

    with pytest.raises(ApplyError, match=r"^--hcl rootfs.size, tags picks no change of the diff file"):
        run(drifted_plan(), api, select=pick("memory.swap", "rootfs.size", "tags"))

    assert api.requests == [] and api.writes == []


def test_a_new_ct_can_only_be_created_fully():
    plan = build(new_ct_responses())[0]
    api = FakeApi(new_ct_responses())

    with pytest.raises(
        ApplyError, match=r"^CT alma does not exist yet: a new CT can only be created fully \(no --hcl\)"
    ):
        run(plan, api, select=pick("memory"))

    assert api.requests == []


def test_a_new_ct_cannot_be_applied_in_parts_even_when_force_creates_it_again():
    responses = new_ct_responses()  # the CT the plan updates is gone

    with pytest.raises(PlanError, match="a new CT can only be created fully"):
        run(drifted_plan(), FakeApi(responses), force=True, select=pick("memory.swap"))


def test_a_changed_node_still_stops_an_apply_of_parts():
    api = FakeApi(changed_memory())

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ):
        run(drifted_plan(), api, select=pick("memory.swap"))

    assert api.writes == []


def test_force_plans_the_selected_parts_again():
    responses = changed_memory()
    api = converging(responses, lambda: {**swap_applied(), "nodes/pve/lxc/100/config": swapped(responses)})

    result, messages, _ = run(drifted_plan(), api, force=True, select=pick("memory.swap"))

    assert [(method, path) for method, path, _ in api.writes] == [("PUT", "nodes/pve/lxc/100/config")]
    assert result.replanned and len(result.not_applied) == 10
    assert "The node changed since the plan was made (--replan):" in messages[0]


def swapped(responses: dict[str, Any]) -> dict[str, Any]:
    return {**responses["nodes/pve/lxc/100/config"], "swap": 128}


def test_a_failed_check_of_a_part_that_is_left_out_does_not_stop_the_apply():
    responses = drifted_responses()
    responses["nodes/pve/network"] = [{"iface": "vmbr0", "type": "bridge"}]  # vmbr1 of net1 is gone
    plan, _ = build(responses)
    assert not plan.ok

    api = converging(responses, swap_applied)
    result, _, _ = run(plan, api, select=pick("memory.swap"))

    assert result.executed == 1 and result.remaining == []


def test_a_failed_check_of_a_selected_part_stops_the_apply():
    responses = drifted_responses()
    responses["nodes/pve/network"] = [{"iface": "vmbr0", "type": "bridge"}]
    plan, _ = build(responses)
    api = FakeApi(responses)

    with pytest.raises(ApplyError, match=r"^the selected parts cannot be applied: "):
        run(plan, api, select=pick("network.net1"))

    assert api.writes == []


def test_nothing_is_applied_when_the_selected_parts_already_match():
    responses = drifted_responses()
    plan = drifted_plan()
    responses["nodes/pve/lxc/100/config"]["swap"] = 128  # but the prior digest is the plan's: replan finds nothing
    plan = replace(plan, prior_digest=state_digest(plan.prior))
    api = FakeApi(responses)

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ):
        run(plan, api, select=pick("memory.swap"))

    plan, _ = build(responses)
    result, _, _ = run(plan, FakeApi(responses), select=pick("memory.dedicated"))
    assert result.executed == 1


def test_a_selection_that_finds_the_node_already_in_place_applies_nothing(monkeypatch):
    original = apply_module.replan

    def already_in_place(*args, **kwargs):
        return replace(original(*args, **kwargs), steps=[], changes=[])

    monkeypatch.setattr(apply_module, "replan", already_in_place)
    api = FakeApi(drifted_responses())

    result, messages, _ = run(drifted_plan(), api, select=pick("memory.swap"))

    assert (result.executed, api.writes) == (0, [])
    assert "Nothing to apply: the node already matches the configuration (selected parts)." in messages


# --- assignments (--hcl path=value) applied with the plan ----------------------------------------


def test_an_assignment_alone_applies_only_its_option_and_the_stored_plan_is_not_changed():
    plan = drifted_plan()
    stored = copy.deepcopy(plan.desired)
    api = FakeApi(drifted_responses())

    result, _, _ = run(plan, api, select=pick("memory.dedicated=1024"))

    assert api.writes == [("PUT", "nodes/pve/lxc/100/config", {"memory": 1024, "digest": "cfg-digest-1"})]
    assert result.executed == 1 and len(result.not_applied) == 10
    assert plan.desired == stored  # the diff file's plan is what the file said


def test_an_assignment_and_a_selector_together_apply_both():
    api = FakeApi(drifted_responses())

    run(drifted_plan(), api, select=pick("memory.swap,memory.dedicated=1024"))

    ((method, path, body),) = api.writes
    assert (method, path) == ("PUT", "nodes/pve/lxc/100/config")
    assert body["memory"] == 1024 and body["swap"] == 128


def test_an_assignment_of_a_hostname_renames_the_ct_the_file_names():
    api = FakeApi(drifted_responses())

    result, _, _ = run(drifted_plan(), api, select=pick("hostname=web"))

    assert api.writes and "web" in str(api.writes)
    assert result.vmid == 100


def test_an_assignment_adds_the_network_the_node_lacks():
    api = FakeApi(drifted_responses())  # net1 is missing on the node: the plan adds it

    result, _, _ = run(drifted_plan(), api, select=pick("network.net1.bridge=vmbr0"))

    assert any("bridge=vmbr0" in str(params) for _, _, params in api.writes)
    assert [change.path for change in result.not_applied if change.path.startswith("network")] == ["network[net2]"]


def test_an_assignment_whose_value_is_in_place_applies_nothing_and_is_not_an_error():
    api = FakeApi(drifted_responses())

    result, messages, _ = run(drifted_plan(), api, select=pick("hostname=alma"))

    assert (result.executed, api.writes) == (0, [])
    assert "Nothing to apply: the node already matches the configuration (selected parts)." in messages


def test_a_selector_that_picks_nothing_next_to_an_assignment_stops_before_anything_is_written():
    api = FakeApi(drifted_responses())

    with pytest.raises(ApplyError, match=r"^--hcl tags picks no change of the diff file"):
        run(drifted_plan(), api, select=pick("tags,memory.dedicated=1024"))

    assert api.writes == []


@pytest.mark.parametrize(
    ("assignment", "message"),
    [
        ("hostname='not valid!'", "the configuration with these values is not valid"),
        ("memory.dedicated=lots", "is not a whole number"),
        ("nope=1", "unknown option 'nope'"),
    ],
)
def test_an_assignment_that_is_not_valid_stops_before_anything_is_written(assignment, message):
    api = FakeApi(drifted_responses())

    with pytest.raises(SelectionError, match=message):
        run(drifted_plan(), api, select=pick(assignment))

    assert api.writes == []


def test_an_assignment_with_a_node_that_changed_needs_replan_like_a_selection():
    api = FakeApi(alma_responses())  # the node is not as the plan saw it

    with pytest.raises(
        StateChangedError,
        match=r"the node changed since the plan was made; nothing was applied",
    ):
        run(drifted_plan(), api, select=pick("memory.dedicated=1024"))
    assert api.writes == []


def test_an_assignment_with_replan_is_planned_again_with_the_value_given():
    api = FakeApi(alma_responses())

    result, messages, _ = run(drifted_plan(), api, force=True, select=pick("memory.dedicated=1024"))

    assert result.replanned is True
    assert ("PUT", "nodes/pve/lxc/100/config", {"memory": 1024, "digest": "cfg-digest-1"}) in api.writes
    assert any("--replan" in message for message in messages)


def test_an_assignment_cannot_create_a_ct_in_parts():
    plan = build(new_ct_responses())[0]
    api = FakeApi(new_ct_responses())

    with pytest.raises(ApplyError, match=r"^CT alma does not exist yet"):
        run(plan, api, select=pick("hostname=web"))

    assert api.requests == []


# --- the SSH login must reach the guest's node (before anything is changed) ----------------------------


class OtherNodeShell(FakeShell):
    """A login that reaches another node than the guest's: every node check says so (the files are alma's)."""

    def __init__(self):
        super().__init__(alma_shell().files)

    def ensure_node(self, node):
        raise ShellError(f"the guest is on node {node}, but the SSH login reaches node other")


def test_a_plan_with_raw_options_is_refused_before_any_change_when_the_login_reaches_another_node():
    plan = build(new_ct_responses())[0]
    _responses, api = creation_node()

    with pytest.raises(ShellError, match="the guest is on node pve, but the SSH login reaches node other"):
        run(plan, api, shell=OtherNodeShell())

    assert api.writes == []  # not even the CT is created


def test_a_plan_that_needs_no_ssh_applies_without_checking_the_node():
    plan = drifted_plan()  # a memory change is an API call only
    api = FakeApi(drifted_responses())

    run(plan, api, shell=OtherNodeShell())

    assert [path for _, path, _ in api.writes if path.endswith("/config")]  # the change was made


def test_only_raw_options_and_the_bootstrap_of_a_new_ct_need_the_guests_node():
    assert _needs_the_guests_node(build(new_ct_responses())[0])  # raw options (SSH steps)
    assert not _needs_the_guests_node(drifted_plan())
