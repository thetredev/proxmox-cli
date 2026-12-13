import argparse
import time

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeApi, alma_responses, alma_shell, forbidden
from plan_samples import build, drifted_responses
from proxmox import apply, cli, snapshot
from proxmox.apply import ApplyError, apply_plan
from proxmox.cli import commands
from proxmox.plan_model import METHOD_DESTROY, Step
from proxmox.snapshot import Attempt, SnapshotOptions, Snapshots, describe, guarded, snapshot_detail, snapshot_name
from proxmox.tasks import Timing

CT = "nodes/pve/lxc/100"
SNAP = f"{CT}/snapshot"
CT_CONFIG = f"{CT}/config"
UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzsnapshot:100:root@pam:"
NO_SLEEP = Timing(sleep=lambda seconds: None)


@pytest.fixture(autouse=True)
def fixed_run_suffix(monkeypatch):
    monkeypatch.setattr(snapshot.secrets, "token_hex", lambda nbytes: FIRST_RUN)


NOON = 1_800_000_000.0  # any fixed time
FIRST_RUN = "abcdef"  # the random part of a run's snapshot names (see the autouse fixture)


def make(options=None, responses=None):
    options = options or SnapshotOptions()
    api = FakeApi({} if responses is None else responses)
    messages: list[str] = []
    snapshots = Snapshots(api, options=options, progress=messages.append, timing=NO_SLEEP, clock=lambda: NOON)
    snapshots.bind("pve", 100)
    return snapshots, api, messages


def calls(api):
    return [f"{method} {path.removeprefix(SNAP)}".rstrip() for method, path, _ in api.snapshot_writes]


@pytest.mark.parametrize("name", ["a", "proxmox-20260101-1", "A_b-9", "x" * 40])
def test_valid_snapshot_names(name):
    assert snapshot_name(name) == name


@pytest.mark.parametrize("name", ["", "1a", "-a", "a b", "x" * 41, "current", "a/b"])
def test_invalid_snapshot_names(name):
    with pytest.raises(argparse.ArgumentTypeError, match="not a snapshot name"):
        snapshot_name(name)


# --- the routine ------------------------------------------------------------------------


def test_create_takes_a_snapshot_with_a_numbered_name():
    snapshots, api, messages = make()

    first = snapshots.create("because")
    second = snapshots.create("again")

    assert first.startswith("proxmox-") and first.endswith("-1") and second.endswith("-2")
    assert api.snapshot_writes[0] == ("POST", SNAP, {"snapname": first, "description": "because"})
    assert f"--> snapshot: {first}, because" in messages


def test_create_takes_a_given_name_and_waits_for_the_task():
    snapshots, api, _ = make(
        responses={f"POST {SNAP}": UPID, f"nodes/pve/tasks/{UPID}/status": {"status": "stopped", "exitstatus": "OK"}}
    )

    assert snapshots.create("d", "mine") == "mine"
    assert api.requests[-1][1] == f"nodes/pve/tasks/{UPID}/status"


def test_a_failed_snapshot_is_an_error():
    snapshots, _, _ = make(responses={f"POST {SNAP}": ResourceException(500, "Error", "snapshot not supported")})

    with pytest.raises(ApplyError, match=r"cannot take snapshot .* of CT 100: .*not supported"):
        snapshots.create("d")


def test_the_snapshots_come_oldest_first_without_the_current_state():
    listed = [
        {"name": "new", "snaptime": 20},
        {"name": "current", "parent": "new"},
        {"name": "old", "snaptime": 10, "description": "first\x1b[31m"},
    ]
    snapshots, _, _ = make(responses={SNAP: listed})

    found = snapshots.entries()

    assert [entry["name"] for entry in found] == ["old", "new"]
    assert describe(found[0]) == "old (first\\x1b[31m)"
    assert describe(found[1]) == "new"


def test_snapshots_of_the_same_second_are_ordered_by_their_chain():
    listed = [  # snaptime has a resolution of a second: all three were taken within one
        {"name": "third", "snaptime": 5, "parent": "second"},
        {"name": "first", "snaptime": 5},
        {"name": "second", "snaptime": 5, "parent": "first"},
        {"name": "current", "parent": "third"},
    ]
    snapshots, _, _ = make(responses={SNAP: listed})

    assert [entry["name"] for entry in snapshots.entries()] == ["first", "second", "third"]


def test_a_cyclic_chain_does_not_loop():
    listed = [{"name": "a", "snaptime": 1, "parent": "b"}, {"name": "b", "snaptime": 1, "parent": "a"}]

    assert {entry["name"] for entry in snapshot.oldest_first(listed)} == {"a", "b"}


def test_listing_failure_is_an_error():
    snapshots, _, _ = make()  # no GET answer: 404
    with pytest.raises(ApplyError, match="cannot list the snapshots of CT 100"):
        snapshots.entries()


def test_delete_and_rollback_use_the_snapshot_paths():
    snapshots, api, _ = make()

    snapshots.delete("a")
    snapshots.rollback("a")

    assert calls(api) == ["DELETE /a", "POST /a/rollback"]


def test_a_failed_delete_and_rollback_say_which():
    snapshots, _, _ = make(
        responses={
            f"DELETE {SNAP}/a": ResourceException(500, "E", "busy"),
            f"POST {SNAP}/a/rollback": ResourceException(500, "E", "running"),
        }
    )
    with pytest.raises(ApplyError, match="cannot remove snapshot a of CT 100"):
        snapshots.delete("a")
    with pytest.raises(ApplyError, match="cannot roll CT 100 back to snapshot a"):
        snapshots.rollback("a")


def test_snapshots_need_a_ct():
    api = FakeApi({})
    snapshots = Snapshots(api, progress=lambda text: None)
    with pytest.raises(ValueError, match="need to know the CT"):
        snapshots.create("d")


# --- around a change ----------------------------------------------------------------------


def test_by_default_each_change_has_its_own_snapshot_that_is_removed_after_it():
    snapshots, api, messages = make()

    for _ in range(3):
        with snapshots.around("a thing"):
            pass

    assert calls(api) == [
        "POST",
        "DELETE /" + _name(api, 0),
        "POST",
        "DELETE /" + _name(api, 1),
        "POST",
        "DELETE /" + _name(api, 2),
    ]
    assert snapshots.kept == []
    assert api.snapshot_writes[0][2]["description"] == "proxmox-cli: before a thing"
    assert sum(text.startswith("Removed snapshot") for text in messages) == 3


def _name(api, index):
    return [params["snapname"] for method, path, params in api.snapshot_writes if method == "POST"][index]


def test_nested_snapshots_stay_until_everything_succeeded():
    snapshots, api, messages = make(SnapshotOptions(nested=True))

    status = snapshots.run(lambda: _two_changes(snapshots))

    first, second = _name(api, 0), _name(api, 1)
    assert status == 0
    assert calls(api) == ["POST", "POST", f"DELETE /{first}", f"DELETE /{second}"]
    assert snapshots.kept == []
    assert "Removed the snapshots of this run." in messages
    assert not any(text.startswith("Removed snapshot") for text in messages)  # said once, not one by one


def _two_changes(snapshots):
    for what in ("one", "two"):
        with snapshots.around(what):
            pass
    return 0


def test_a_failing_change_keeps_its_snapshot_and_names_it():
    snapshots, api, messages = make()

    def action():
        with snapshots.around("one"):
            pass
        with snapshots.around("two"):
            raise ApplyError("boom")

    with pytest.raises(ApplyError, match="boom"):
        snapshots.run(action)

    kept = _name(api, 1)
    assert snapshots.kept == [kept]
    assert calls(api) == ["POST", f"DELETE /{_name(api, 0)}", "POST"]
    assert f"`proxmox ct rollback 100 --snapshot {kept}`" in messages[-1]


def test_a_kept_vm_snapshot_is_named_with_the_vm_rollback_command():
    api = FakeApi({})
    messages: list[str] = []
    snapshots = Snapshots(
        api, options=SnapshotOptions(), progress=messages.append, timing=NO_SLEEP, clock=lambda: NOON, kind="qemu"
    )
    snapshots.bind("pve", 200)
    snapshots.kept.append("before")

    snapshots.report_kept()

    assert messages == [
        "Kept snapshot(s) of VM 200: before. The last one is the state before the change that failed: "
        "go back with `proxmox vm rollback 200 --snapshot before`."
    ]


def test_an_interrupt_keeps_the_snapshots_too():
    snapshots, _, messages = make(SnapshotOptions(nested=True))

    def action():
        with snapshots.around("one"), snapshots.around("two"):
            raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        snapshots.run(action)

    assert len(snapshots.kept) == 2 and "Kept snapshot(s) of CT 100:" in messages[-1]


def test_a_change_that_fails_with_a_status_keeps_its_snapshot():
    snapshots, api, messages = make()

    def action():
        with snapshots.around("pyinfra") as attempt:
            attempt.failed()
        return 3

    assert snapshots.run(action) == 3
    assert snapshots.kept == [_name(api, 0)] and "Kept snapshot(s)" in messages[-1]


def test_nothing_is_said_when_nothing_was_kept():
    snapshots, _, messages = make()
    assert snapshots.run(lambda: 1) == 1
    assert messages == []


def test_without_snapshots_nothing_is_taken():
    snapshots, api, _ = make(SnapshotOptions(enabled=False))

    assert snapshots.run(lambda: _two_changes(snapshots)) == 0

    assert api.requests == []


def test_guarded_without_snapshots_is_a_no_op():
    with guarded(None, "x") as attempt:
        assert isinstance(attempt, Attempt) and attempt.name is None


FIRST = f"proxmox-{time.strftime('%Y%m%d-%H%M%S', time.gmtime(NOON))}-{FIRST_RUN}-1"


def test_a_failed_removal_after_a_good_change_is_a_warning_and_the_snapshot_stays_named(caplog):
    snapshots, _, messages = make(responses={f"DELETE {SNAP}/{FIRST}": ResourceException(500, "E", "busy")})

    with snapshots.around("x"):
        pass  # the change worked

    assert snapshots.kept == [FIRST]
    assert f"the snapshot {FIRST} of CT 100 stays (remove it yourself): cannot remove snapshot" in caplog.text
    assert not any(text.startswith("Removed snapshot") for text in messages)


def test_nested_snapshots_that_cannot_be_removed_at_the_end_are_named_and_the_run_still_succeeds(caplog):
    snapshots, _, messages = make(
        SnapshotOptions(nested=True), responses={f"DELETE {SNAP}/{FIRST}": ResourceException(500, "E", "busy")}
    )

    def action():
        with snapshots.around("x"):
            pass
        return 0

    status = snapshots.run(action)

    assert status == 0
    assert snapshots.kept == [FIRST]
    assert "Removed the snapshots of this run." not in messages
    assert "stays (remove it yourself)" in caplog.text


def test_a_snapshot_that_is_interrupted_while_it_is_made_stays_named():
    def interrupted(**_):
        raise KeyboardInterrupt

    snapshots, _, _ = make(responses={f"POST {SNAP}": interrupted})

    with pytest.raises(KeyboardInterrupt), snapshots.around("x"):
        pass

    assert snapshots.kept == [FIRST]


def test_a_snapshot_task_that_did_not_finish_in_time_stays_named():
    snapshots, _, _ = make(responses={f"POST {SNAP}": UPID, f"nodes/pve/tasks/{UPID}/status": {"status": "running"}})
    clock = iter(range(0, 100_000, 1000))
    snapshots.timing = Timing(sleep=lambda seconds: None, task_timeout=5, monotonic=lambda: next(clock))

    with pytest.raises(ApplyError, match="may still be running"), snapshots.around("x"):
        pass

    assert snapshots.kept == [FIRST]


def test_a_snapshot_that_failed_to_be_made_is_not_named_when_it_is_not_there():
    snapshots, _, _ = make(responses={f"POST {SNAP}": ResourceException(500, "E", "no space"), SNAP: []})

    with pytest.raises(ApplyError, match="cannot take snapshot"), snapshots.around("x"):
        pass

    assert snapshots.kept == []


def test_a_snapshot_that_failed_but_is_there_stays_named():
    listed = [{"name": FIRST, "snaptime": 1}, {"name": "current"}]
    snapshots, _, _ = make(responses={f"POST {SNAP}": ResourceException(500, "E", "late"), SNAP: listed})

    with (
        pytest.raises(
            ApplyError,
            match=r"cannot take snapshot proxmox-20270115-080000-abcdef-1 of CT 100: 500 E: late",
        ),
        snapshots.around("x"),
    ):
        pass

    assert snapshots.kept == [FIRST]


def test_a_snapshot_that_failed_and_cannot_be_looked_for_stays_named():
    snapshots, _, _ = make(responses={f"POST {SNAP}": ResourceException(500, "E", "late"), SNAP: forbidden()})

    with (
        pytest.raises(
            ApplyError,
            match=r"cannot take snapshot proxmox-20270115-080000-abcdef-1 of CT 100: 500 E: late",
        ),
        snapshots.around("x"),
    ):
        pass

    assert snapshots.kept == [FIRST]


# --- apply ------------------------------------------------------------------------------


def converging(responses, final):
    return FakeApi(responses, on_write=lambda *_: responses.update(final()))


def test_every_step_of_an_update_is_guarded_and_the_digest_follows_the_snapshot():
    responses = drifted_responses()
    plan = build(responses)[0]
    responses[f"{CT}/config"]["digest"] = "before-snapshot"

    def written(method, path, params):
        if path.endswith("/snapshot"):  # a snapshot rewrites the config file: Proxmox's digest moves
            responses[f"{CT}/config"]["digest"] = "after-snapshot"

    api = FakeApi(responses, on_write=written)
    messages: list[str] = []
    snapshots = Snapshots(api, progress=messages.append, timing=NO_SLEEP, clock=lambda: NOON)

    result = apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda g: True,
        progress=messages.append,
        snapshots=snapshots,
        shell=alma_shell(),
    )

    kinds = [method for method, _, _ in api.snapshot_writes]
    assert kinds == ["POST", "DELETE"] * result.executed
    assert api.writes[0][2]["digest"] == "after-snapshot"


def test_a_failing_step_keeps_the_snapshot_before_it():
    responses = drifted_responses()
    plan = build(responses)[0]
    responses[f"PUT {CT}/resize"] = ResourceException(500, "Error", "no space")
    api = converging(responses, alma_responses)
    snapshots = Snapshots(api, progress=lambda text: None, timing=NO_SLEEP, clock=lambda: NOON)

    with pytest.raises(ApplyError, match="step 2/6"):
        apply_plan(
            plan,
            api,
            force=False,
            confirm=lambda g: True,
            progress=lambda text: None,
            snapshots=snapshots,
            shell=alma_shell(),
        )

    assert len(snapshots.kept) == 1


def test_a_new_ct_is_created_first_and_snapshotted_directly_afterwards():
    from plan_samples import new_ct_responses
    from test_apply import creation_node

    plan = build(new_ct_responses())[0]
    _, api = creation_node()
    snapshots = Snapshots(api, progress=lambda text: None, timing=NO_SLEEP, clock=lambda: NOON)

    apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda g: True,
        progress=lambda text: None,
        snapshots=snapshots,
        timing=NO_SLEEP,
        shell=alma_shell(),
    )

    writes = [(method, path) for method, path, _ in api.requests if method != "GET"]
    assert writes[0] == ("POST", "nodes/pve/lxc")
    assert writes[1] == ("POST", "nodes/pve/lxc/101/snapshot")


def test_destroying_a_disk_and_the_creation_run_without_a_snapshot(monkeypatch):
    ran: list[str] = []
    monkeypatch.setattr(apply, "_run", lambda api, step, *rest: ran.append(step.method))
    api = FakeApi({})
    snapshots = Snapshots(api, progress=lambda text: None)
    snapshots.bind("pve", 100)
    step = Step(METHOD_DESTROY, f"{CT}/config", {"volume": "ct:subvol-100-disk-1"}, "destroy")

    apply._run_guarded(api, step, None, "pve", 100, NO_SLEEP, snapshots, "x")

    assert ran == [METHOD_DESTROY] and api.requests == []


def test_a_step_without_a_digest_is_not_changed_and_a_missing_one_is_kept():
    step = Step("PUT", f"{CT}/config", {"digest": "old"}, "x")
    api = FakeApi({f"{CT}/config": {"cores": 1}})
    assert apply._with_fresh_digest(api, step, "pve", 100) is step
    assert apply._with_fresh_digest(api, Step("PUT", "p", {}, "x"), "pve", 100).params == {}


def test_an_unreadable_digest_is_an_error():
    step = Step("PUT", f"{CT}/config", {"digest": "old"}, "x")
    with pytest.raises(ApplyError, match="cannot read the config digest of CT 100"):
        apply._with_fresh_digest(FakeApi({}), step, "pve", 100)


def test_the_snapshots_of_a_guest_are_below_the_path_of_its_kind():
    api = FakeApi({"POST nodes/pve/qemu/200/snapshot": None})
    snapshots = Snapshots(api, progress=lambda text: None, timing=NO_SLEEP, clock=lambda: NOON, kind="qemu")
    snapshots.bind("pve", 200)

    snapshots.create("before", name="first")

    assert [(method, path) for method, path, _ in api.snapshot_writes] == [("POST", "nodes/pve/qemu/200/snapshot")]
    with pytest.raises(ApplyError, match=r"^cannot list the snapshots of VM 200: "):
        snapshots.entries()


def test_a_digest_is_read_again_from_the_config_of_the_guest_s_kind():
    step = Step("PUT", "nodes/pve/qemu/200/config", {"digest": "old"}, "x")
    api = FakeApi({"nodes/pve/qemu/200/config": {"digest": "new"}})

    assert apply._with_fresh_digest(api, step, "pve", 200, "qemu").params == {"digest": "new"}
    with pytest.raises(ApplyError, match="cannot read the config digest of VM 200"):
        apply._with_fresh_digest(FakeApi({}), step, "pve", 200, "qemu")


# --- the commands -------------------------------------------------------------------------


@pytest.fixture
def pve(monkeypatch, pve_env):
    def use(responses):
        api = FakeApi(responses)
        monkeypatch.setattr(commands, "create_client", lambda config: api)
        return api

    return use


def listed(*names):
    return [{"name": name, "snaptime": index} for index, name in enumerate(names, start=1)] + [{"name": "current"}]


def test_ct_snapshot_takes_a_snapshot(pve, capsys):
    api = pve(alma_responses())

    assert cli.main(["ct", "snapshot", "alma", "--name", "before-upgrade", "-m", "why"]) == 0

    assert api.snapshot_writes == [("POST", SNAP, {"snapname": "before-upgrade", "description": "why"})]
    assert "proxmox ct rollback 100 -s before-upgrade" in capsys.readouterr().err


def test_ct_snapshot_names_itself(pve):
    api = pve(alma_responses())
    assert cli.main(["ct", "snapshot", "100"]) == 0
    assert api.snapshot_writes[0][2]["snapname"].startswith("proxmox-")
    assert api.snapshot_writes[0][2]["description"] == "proxmox-cli: ct snapshot"


def test_ct_rollback_goes_back_to_the_newest_snapshot(pve, capsys):
    responses = alma_responses()
    responses[SNAP] = listed("old", "new")
    api = pve(responses)

    assert cli.main(["ct", "rollback", "100", "--yes"]) == 0

    assert api.snapshot_writes == [("POST", f"{SNAP}/new/rollback", {})]
    assert "back at snapshot new" in capsys.readouterr().err


def test_ct_rollback_can_name_the_snapshot(pve):
    responses = alma_responses()
    responses[SNAP] = listed("old", "new")
    api = pve(responses)

    assert cli.main(["ct", "rollback", "100", "-s", "old", "-y"]) == 0

    assert api.snapshot_writes == [("POST", f"{SNAP}/old/rollback", {})]


def test_ct_rollback_to_an_unknown_snapshot_lists_the_known_ones(pve, capsys):
    responses = alma_responses()
    responses[SNAP] = listed("old")
    pve(responses)

    assert cli.main(["ct", "rollback", "100", "-s", "nope", "-y"]) == 1

    assert "has no snapshot 'nope'; it has: old" in capsys.readouterr().err


def test_ct_rollback_without_snapshots(pve, capsys):
    responses = alma_responses()
    responses[SNAP] = listed()
    pve(responses)
    assert cli.main(["ct", "rollback", "100", "-y"]) == 1
    assert "has no snapshots" in capsys.readouterr().err


def test_ct_rollback_asks_and_can_be_declined(pve, monkeypatch, capsys):
    responses = alma_responses()
    responses[SNAP] = listed("old")
    api = pve(responses)
    monkeypatch.setattr("sys.stdin", type("T", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda: "n")

    assert cli.main(["ct", "rollback", "100"]) == 1

    assert api.snapshot_writes == []
    err = capsys.readouterr().err
    assert "Roll CT 100 - alma back to snapshot old (" in err
    assert "ago)? Everything since then is lost. [y/N]" in err  # the age is the snapshot's, not this test's


def test_ct_rollback_asks_and_can_be_accepted(pve, monkeypatch):
    responses = alma_responses()
    responses[SNAP] = listed("old")
    api = pve(responses)
    monkeypatch.setattr("sys.stdin", type("T", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda: "y")

    assert cli.main(["ct", "rollback", "100"]) == 0
    assert len(api.snapshot_writes) == 1


def test_ct_rollback_cannot_ask_without_a_terminal(pve, capsys):
    responses = alma_responses()
    responses[SNAP] = listed("old")
    pve(responses)

    assert cli.main(["ct", "rollback", "100"]) == 1
    assert "Cannot ask here; pass --yes to roll back" in capsys.readouterr().err


def test_an_unknown_snapshot_mode_is_refused(pve, capsys):
    pve(alma_responses())
    with pytest.raises(SystemExit):
        cli.main(["ct", "stop", "100", "--snapshots", "sometimes"])
    assert "invalid choice: 'sometimes'" in capsys.readouterr().err


def test_the_default_mode_is_atomic_and_nested_is_never_implied():
    from proxmox.cli.parser import parse_arguments

    assert commands.snapshot_options(parse_arguments(["ct", "stop", "100"])) == SnapshotOptions(True, False)
    assert commands.snapshot_options(parse_arguments(["ct", "stop", "100", "--snapshots", "off"])) == SnapshotOptions(
        False, False
    )
    nested = parse_arguments(["ct", "stop", "100", "--snapshots", "nested"])
    assert commands.snapshot_options(nested) == SnapshotOptions(True, True)


def power_node(status):
    responses = alma_responses()
    responses["cluster/resources"][0]["status"] = status
    responses[f"{CT}/status/current"] = {"status": status}
    responses[f"POST {CT}/status/start"] = None
    responses[f"POST {CT}/status/stop"] = None
    return responses


def test_a_power_command_takes_a_snapshot_first_and_removes_it(pve):
    api = pve(power_node("stopped"))
    api.on_write = lambda method, path, params: (
        api.responses["cluster/resources"][0].update(status="running") if path.endswith("start") else None
    )
    api.responses[f"{CT}/status/current"] = lambda **_: {"status": api.responses["cluster/resources"][0]["status"]}

    assert cli.main(["ct", "start", "100"]) == 0

    paths = [(method, path) for method, path, _ in api.requests if method != "GET"]
    assert paths[0] == ("POST", SNAP) and paths[1] == ("POST", f"{CT}/status/start") and paths[2][0] == "DELETE"


def test_a_power_command_that_changes_nothing_takes_no_snapshot(pve):
    api = pve(power_node("running"))
    assert cli.main(["ct", "start", "100"]) == 0
    stopped = pve(power_node("stopped"))
    assert cli.main(["ct", "stop", "100"]) == 0
    assert api.snapshot_writes == [] and stopped.snapshot_writes == []


def test_no_snapshot_skips_them(pve):
    api = pve(power_node("running"))
    api.responses[f"POST {CT}/status/shutdown"] = None
    api.on_write = lambda *_: (
        api.responses["cluster/resources"][0].update(status="stopped")
        or api.responses[f"{CT}/status/current"].update(status="stopped")
    )
    assert cli.main(["ct", "shutdown", "100", "--snapshots", "off"]) == 0
    assert api.snapshot_writes == []


# --- storage that cannot snapshot --------------------------------------------------------------


def storages(**types):
    return [{"storage": name, "type": kind, "content": "images,rootdir"} for name, kind in types.items()]


def ct_on(storage_type, volume="ct:subvol-100-disk-0", **others):
    responses = alma_responses()
    responses[f"{CT}/config"] = {"rootfs": f"{volume},size=8G", "hostname": "alma"}
    responses["nodes/pve/storage"] = storages(ct=storage_type, **others)
    return responses


@pytest.mark.parametrize("storage_type", ["zfspool", "lvmthin", "rbd", "btrfs", "somethingnew"])
def test_a_storage_that_can_snapshot_or_is_unknown_changes_nothing(storage_type, caplog):
    snapshots, api, _ = make(responses=ct_on(storage_type))

    with snapshots.around("a thing"):
        pass

    assert [method for method, _, _ in api.snapshot_writes] == ["POST", "DELETE"]
    assert caplog.records == []


@pytest.mark.parametrize("storage_type", ["lvm", "dir", "nfs"])
def test_a_ct_on_a_storage_without_snapshots_goes_on_without_them(storage_type, caplog):
    snapshots, api, _ = make(responses=ct_on(storage_type))

    with snapshots.around("a thing"):
        pass
    with snapshots.around("another"):
        pass

    assert api.snapshot_writes == []
    assert snapshots.options.enabled is False and snapshots.active() is False
    (record,) = caplog.records  # said once
    assert "continues without snapshots, as if --snapshots off was given" in record.getMessage()
    assert f"rootfs: ct:subvol-100-disk-0 (a {storage_type} storage" in record.getMessage()
    assert [path for _, path, _ in api.requests].count(f"{CT}/config") == 1


def test_only_qcow2_disks_of_a_vm_on_a_file_storage_can_be_snapshotted(caplog):
    responses = {
        "nodes/pve/qemu/200/config": {
            "scsi0": "files:200/vm-200-disk-0.qcow2,size=1G",
            "ide2": "files:iso/a.iso,media=cdrom",
        },
        "nodes/pve/storage": storages(files="dir"),
    }
    api = FakeApi(responses)
    assert snapshot.unsnapshottable(api, "pve", "qemu", 200) == []

    responses["nodes/pve/qemu/200/config"]["scsi1"] = "files:200/vm-200-disk-1.raw,size=1G"
    found = snapshot.unsnapshottable(api, "pve", "qemu", 200)

    assert found == ["scsi1: files:200/vm-200-disk-1.raw (a dir storage can snapshot only qcow2 disks)"]


def test_what_cannot_be_read_is_not_a_reason_to_skip_snapshots():
    assert snapshot.unsnapshottable(FakeApi({}), "pve", "lxc", 100) == []


def test_nothing_is_asked_before_the_guest_is_known_or_when_snapshots_are_off():
    api = FakeApi(ct_on("lvm"))
    unbound = Snapshots(api, progress=lambda text: None)
    off = Snapshots(api, options=SnapshotOptions(enabled=False), progress=lambda text: None)
    off.bind("pve", 100)

    assert unbound.active() is True
    assert off.active() is False
    assert api.requests == []


def test_a_ct_power_command_on_such_a_storage_warns_and_goes_on(monkeypatch, pve_env, capsys):
    responses = ct_on("lvm")
    api = FakeApi(responses)
    monkeypatch.setattr(commands, "create_client", lambda config: api)

    assert cli.main(["ct", "start", "100"]) == 0  # it already runs: nothing to snapshot, nothing to warn about
    assert "without snapshots" not in capsys.readouterr().err
    responses["cluster/resources"][0]["status"] = "stopped"
    responses[f"{CT}/status/current"] = {"status": "stopped"}
    responses[f"POST {CT}/status/start"] = None

    assert cli.main(["ct", "start", "100"]) == 0

    err = capsys.readouterr().err
    assert "continues without snapshots, as if --snapshots off was given" in err
    assert api.snapshot_writes == []
    assert ("POST", f"{CT}/status/start", {}) in api.writes


# --- rollback: the question shows the snapshot, and a locked guest is refused ------------


@pytest.mark.parametrize(
    ("seconds", "shown"),
    [
        (60, "1 minute ago"),
        (150, "2 minutes ago"),
        (3600, "1 hour ago"),
        (7200, "2 hours ago"),
        (86400, "1 day ago"),
        (2 * 86400, "2 days ago"),
    ],
)
def test_a_snapshot_detail_says_how_long_ago_it_was_made(seconds, shown):
    entry = {"name": "old", "snaptime": NOON - seconds, "description": "proxmox-cli: before upgrade"}

    assert snapshot_detail(entry, NOON) == f'"proxmox-cli: before upgrade", {shown}'


def test_a_snapshot_detail_without_a_description_or_a_time():
    assert snapshot_detail({"name": "old", "snaptime": NOON - 3600}, NOON) == "1 hour ago"
    assert snapshot_detail({"name": "old", "description": "why"}, NOON) == '"why", made at an unknown time'


def test_a_snapshot_detail_warns_about_one_made_less_than_a_minute_ago():
    entry = {"name": "old", "snaptime": NOON - 30}

    assert snapshot_detail(entry, NOON) == "made less than a minute ago: another run may still be using it"


def test_ct_rollback_question_shows_the_description_and_the_age(pve, monkeypatch, capsys):
    responses = alma_responses()
    responses[SNAP] = [{"name": "old", "snaptime": time.time() - 7200, "description": "proxmox-cli: before upgrade"}]
    api = pve(responses)
    monkeypatch.setattr("sys.stdin", type("T", (), {"isatty": lambda self: True})())
    monkeypatch.setattr("builtins.input", lambda: "n")

    assert cli.main(["ct", "rollback", "100"]) == 1

    assert api.snapshot_writes == []
    assert (
        'back to snapshot old ("proxmox-cli: before upgrade", 2 hours ago)? Everything since then is lost.'
        in capsys.readouterr().err
    )


def test_ct_rollback_refuses_a_locked_guest(pve, capsys):
    responses = alma_responses()
    responses[SNAP] = listed("old")
    responses[CT_CONFIG] = {**responses[CT_CONFIG], "lock": "backup"}
    api = pve(responses)

    assert cli.main(["ct", "rollback", "100", "--yes"]) == 1

    assert api.snapshot_writes == []
    assert "alma is locked (backup); nothing was rolled back" in capsys.readouterr().err
