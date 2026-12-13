"""The fake node itself (locks, tasks, snapshots, values), and an apply against it (C6 / T2 of FINDINGS.md)."""

import copy
from pathlib import Path
from typing import Any

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeShell, alma_responses, alma_shell, debian_responses
from hcl_helpers import parse
from plan_samples import NOW
from proxmox.apply import apply_plan
from proxmox.ct import load_ct_config
from proxmox.ct_state import Guest, PveReader
from proxmox.destroy import destroy_ct
from proxmox.plan import build_plan
from proxmox.power import power_ct, start_ct, stop_ct
from proxmox.snapshot import SnapshotOptions, Snapshots
from proxmox.tasks import ApplyError, Timing
from samples import ALMALINUX_SAMPLE, FULL_CT
from stateful_pve import StatefulApi, full_node_responses

SAMPLE = Path(ALMALINUX_SAMPLE).read_text(encoding="utf-8")
CT = "nodes/pve/lxc/100"
VM = "nodes/pve/qemu/200"


def both() -> StatefulApi:
    return StatefulApi({**alma_responses(), **debian_responses()})


# --- values ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "params",
    [
        {"cores": True},  # a boolean is not a number
        {"memory": "lots"},
        {"memory": 1},  # below the minimum
        {"onboot": 2},
        {"cpulimit": "fast"},
        {"arch": "x86"},
        {"ostype": "windows"},
        {"tags": ""},
        {"net0": "bridge=vmbr0"},  # a CT's network device needs a name
        {"net0": "name=eth0,bridge=vmbr0,bogus=1"},
        {"net0": "name=eth0,bridge"},
        {"mp0": "ct:1,backup=1"},  # needs mp=
        {"mp0": "ct:1,mp=/srv,bogus=1"},
        {"rootfs": "ct:8,mp=/srv"},  # the root disk has no mount point
        {"features": "nesting"},
        {"features": "nesting=1,bogus=1"},
        {"startup": "order=1,soon=2"},
        {"dev0": "/dev/net/tun,bogus=1"},
    ],
)
def test_the_node_refuses_a_value_of_a_ct_that_the_api_would_refuse(params):
    api = both()

    with pytest.raises(ResourceException, match="Parameter verification failed"):
        api(f"{CT}/config").put(**params)

    assert api.responses[f"{CT}/config"]["memory"] == 512


@pytest.mark.parametrize(
    "params",
    [
        {"bios": "efi"},
        {"numa": True},
        {"cores": 0},
        {"scsi1": "vmdata:8,bogus=1"},
        {"net1": "virtio,bridge=vmbr0,bogus=1"},
        {"agent": "maybe"},
        {"agent": "enabled=1,bogus=1"},
        {"hotplug": "disk,printer"},
        {"efidisk0": "vmdata:1,efitype=4m,bogus=1"},
        {"cpu": ""},
        {"boot": "device=scsi0"},
        {"name": ""},
    ],
)
def test_the_node_refuses_a_value_of_a_vm_that_the_api_would_refuse(params):
    api = both()

    with pytest.raises(ResourceException, match="Parameter verification failed"):
        api(f"{VM}/config").put(**params)


def test_the_node_accepts_what_the_api_accepts():
    api = both()

    api(f"{CT}/config").put(memory="1024", cores=2, onboot=1, cpulimit=1.5, features="nesting=1,keyctl=1")
    api(f"{CT}/config").put(net2="name=eth2,bridge=vmbr0,ip=dhcp", mp1="ct:2,mp=/data,backup=1,size=2G")
    api(f"{VM}/config").put(agent="1", cpu="x86-64-v2-AES,flags=+aes", hotplug="disk,network", numa=1, scsi1="vmdata:8")
    api(f"{VM}/config").put(net1="e1000=BC:24:11:00:00:01,bridge=vmbr0,tag=5", boot="order=scsi0;net0", vga="serial0")

    assert api.responses[f"{CT}/config"]["memory"] == "1024"


def test_a_resize_needs_a_size_in_the_form_the_api_takes():
    api = both()

    with pytest.raises(ResourceException, match="does not match the format"):
        api(f"{CT}/resize").put(disk="rootfs", size="big")
    api(f"{CT}/resize").put(disk="rootfs", size="+2G")


# --- locks -----------------------------------------------------------------------------


def test_a_locked_guest_refuses_every_change_and_keeps_its_state():
    api = both()
    api.responses[f"{CT}/config"]["lock"] = "backup"
    api.responses[f"{VM}/config"]["lock"] = "migrate"
    before = copy.deepcopy(api.responses[f"{CT}/config"])

    with pytest.raises(ResourceException, match=r"CT is locked \(backup\)"):
        api(f"{CT}/config").put(memory=1024)
    with pytest.raises(ResourceException, match=r"CT is locked \(backup\)"):
        api(f"{CT}/resize").put(disk="rootfs", size="+1G")
    with pytest.raises(ResourceException, match=r"CT is locked \(backup\)"):
        api(f"{CT}/snapshot").post(snapname="xy")
    with pytest.raises(ResourceException, match=r"VM is locked \(migrate\)"):
        api(f"{VM}/config").put(memory=4096)

    assert api.responses[f"{CT}/config"] == before
    assert len(api.requests) == 4  # a refused call was made all the same
    assert api.writes[0][:2] == ("PUT", f"{CT}/config")


class ManualClock:
    """Time that moves only when something sleeps, so a wait of an apply takes no real time."""

    def __init__(self, on_sleep=None) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []
        self.on_sleep = on_sleep

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        if self.on_sleep is not None:
            self.on_sleep(self)

    def timing(self) -> Timing:
        return Timing(sleep=self.sleep, monotonic=self.monotonic)


def test_an_apply_to_a_locked_guest_waits_for_the_lock_then_fails_before_it_changes_anything():
    api = StatefulApi(alma_responses())
    plan = plan_for(api, SAMPLE.replace("dedicated = 512", "dedicated = 1024", 1))
    api.responses[f"{CT}/config"]["lock"] = "backup"
    before = copy.deepcopy(api.responses[f"{CT}/config"])
    clock = ManualClock()

    with pytest.raises(ApplyError, match=r"still locked \(backup\) after 600 s; the call to .* was not made"):
        apply_to(api, plan, timing=clock.timing())

    assert api.responses[f"{CT}/config"] == before
    assert clock.now >= 600 and len(clock.sleeps) > 1  # it looked, and waited, until the lock's timeout


def test_an_apply_waits_for_a_lock_that_goes_and_then_makes_its_change():
    api = StatefulApi(alma_responses())
    text = SAMPLE.replace("dedicated = 512", "dedicated = 1024", 1)
    plan = plan_for(api, text)
    api.responses[f"{CT}/config"]["lock"] = "backup"

    def unlock_after_two_looks(clock: ManualClock) -> None:
        if len(clock.sleeps) == 2:
            del api.responses[f"{CT}/config"]["lock"]

    result = apply_to(api, plan, timing=ManualClock(unlock_after_two_looks).timing())

    assert result[0].remaining == [] and api.responses[f"{CT}/config"]["memory"] == 1024
    assert plan_for(api, text).changes == []


# --- tasks -----------------------------------------------------------------------------


def test_a_task_answers_running_until_it_has_stopped():
    api = StatefulApi(alma_responses())
    api.task_polls = 2

    upid = api(f"{CT}/resize").put(disk="rootfs", size="+1G")
    status = api(f"nodes/pve/tasks/{upid}/status")

    assert [status.get()["status"] for _ in range(3)] == ["running", "running", "stopped"]
    assert status.get()["exitstatus"] == "OK"
    assert "size=9G" in api.responses[f"{CT}/config"]["rootfs"]


def test_a_failing_task_stops_with_its_exit_status_and_changes_nothing():
    api = StatefulApi(alma_responses())
    api.fail_task("PUT", f"{CT}/resize", "storage is full")

    upid = api(f"{CT}/resize").put(disk="rootfs", size="+1G")

    assert api(f"nodes/pve/tasks/{upid}/status").get() == {"status": "stopped", "exitstatus": "storage is full"}
    assert api(f"nodes/pve/tasks/{upid}/log").get()[0]["t"] == "storage is full"
    assert "size=8G" in api.responses[f"{CT}/config"]["rootfs"]
    assert api.failing == []  # only the next one


def test_an_apply_waits_for_slow_tasks_and_still_converges():
    api = StatefulApi(alma_responses())
    api.task_polls = 3
    text = SAMPLE.replace('size          = "8G"', 'size          = "16G"', 1)
    plan = plan_for(api, text)

    result, sleeps = apply_to(api, plan)

    assert result.remaining == [] and len(sleeps) >= 3  # it looked, and waited, until the task had stopped
    assert plan_for(api, text).changes == []


# --- snapshots -------------------------------------------------------------------------


def finished(api: StatefulApi, upid: str) -> str:
    """Wait for a task like the tool does: its lock is only taken off once a look at its status saw it stopped."""
    node = upid.split(":")[1]
    while api(f"nodes/{node}/tasks/{upid}/status").get()["status"] != "stopped":
        pass
    return upid


def test_snapshots_are_listed_taken_and_removed():
    api = StatefulApi(alma_responses())
    snapshots = api(f"{CT}/snapshot")

    assert [entry["name"] for entry in snapshots.get()] == ["current"]
    finished(api, api(f"{CT}/snapshot").post(snapname="one", description="first"))
    finished(api, api(f"{CT}/snapshot").post(snapname="two"))
    listed = snapshots.get()

    assert [entry["name"] for entry in listed] == ["one", "two", "current"]
    assert listed[1]["parent"] == "one" and listed[2]["parent"] == "two"
    finished(api, api(f"{CT}/snapshot/one").delete())
    assert [(entry["name"], entry.get("parent")) for entry in snapshots.get()] == [
        ("two", None),
        ("current", "two"),
    ]


@pytest.mark.parametrize("name", ["", "1abc", "has space", "current", "x" * 41])
def test_a_snapshot_name_has_to_be_a_name(name):
    with pytest.raises(ResourceException, match=r"not a pve-configid|too long|reserved"):
        StatefulApi(alma_responses())(f"{CT}/snapshot").post(snapname=name)


def test_a_snapshot_name_is_used_once_and_must_exist_to_be_removed_or_rolled_back():
    api = StatefulApi(alma_responses())
    finished(api, api(f"{CT}/snapshot").post(snapname="one"))

    with pytest.raises(ResourceException, match="already used"):
        finished(api, api(f"{CT}/snapshot").post(snapname="one"))
    with pytest.raises(ResourceException, match="does not exist"):
        api(f"{CT}/snapshot/other").delete()
    with pytest.raises(ResourceException, match="does not exist"):
        finished(api, api(f"{CT}/snapshot/other/rollback").post())
    with pytest.raises(ResourceException, match="not defined in schema"):
        api(f"{CT}/snapshot/one").delete(bogus=1)


def test_a_snapshot_moves_the_config_digest_and_a_rollback_restores_the_config_and_the_file():
    shell = alma_shell()
    api = StatefulApi(alma_responses(), shell=shell)
    config = api.responses[f"{CT}/config"]
    original = copy.deepcopy(config)
    file = shell.files[("pve", 100)]

    finished(api, api(f"{CT}/snapshot").post(snapname="before"))
    assert config["digest"] != original["digest"]  # why the apply reads the digest again after a snapshot
    api(f"{CT}/config").put(memory=2048, digest=config["digest"])
    shell.files[("pve", 100)] = file + "lxc.cgroup2.devices.allow: c 1:1 rw\n"
    finished(api, api(f"{CT}/snapshot/before/rollback").post())

    assert {key: value for key, value in config.items() if key not in ("digest", "parent")} == {
        key: value for key, value in original.items() if key != "digest"
    }
    assert shell.files[("pve", 100)] == file


def test_a_snapshot_of_a_failed_task_is_not_made_and_a_rollback_to_a_failed_one_does_nothing():
    api = StatefulApi(alma_responses())
    api.fail_task("POST", f"{CT}/snapshot")
    finished(api, api(f"{CT}/snapshot").post(snapname="never"))
    assert [entry["name"] for entry in api(f"{CT}/snapshot").get()] == ["current"]

    finished(api, api(f"{CT}/snapshot").post(snapname="real"))
    api(f"{CT}/config").put(memory=2048)
    api.fail_task("POST", f"{CT}/snapshot/real/rollback")
    finished(api, api(f"{CT}/snapshot/real/rollback").post())

    assert api.responses[f"{CT}/config"]["memory"] == 2048


# --- an apply with snapshots -----------------------------------------------------------


def plan_for(api: StatefulApi, text: str):
    path = Path("ct.hcl")
    path.write_text(text, encoding="utf-8")
    return build_plan(
        parse(text),
        PveReader(api, alma_shell()),
        config_path=str(path),
        config_sha256="sha256-of-the-file",
        confirm=lambda guest: True,
        now=NOW,
    )


def apply_to(api: StatefulApi, plan, snapshots: Snapshots | None = None, timing: Timing | None = None):
    sleeps: list[float] = []
    result = apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda guest: True,
        progress=lambda text: None,
        timing=timing or Timing(sleep=sleeps.append),
        shell=alma_shell(),
        snapshots=snapshots,
    )
    return (result, sleeps) if snapshots is None else result


def snapshotter(api: StatefulApi, *, nested: bool = False) -> tuple[Snapshots, list[str]]:
    messages: list[str] = []
    return (
        Snapshots(
            api,
            options=SnapshotOptions(nested=nested),
            progress=messages.append,
            timing=Timing(sleep=lambda seconds: None),
            clock=lambda: 1_800_000_000.0,
        ),
        messages,
    )


TWO_STEPS = [
    ("dedicated = 512", "dedicated = 1024"),
    ('size          = "8G"', 'size          = "16G"'),
]


def two_steps(text: str = SAMPLE) -> str:
    for old, new in TWO_STEPS:
        text = text.replace(old, new, 1)
    return text


def test_every_step_is_guarded_by_a_snapshot_that_is_removed_again():
    api = StatefulApi(alma_responses())
    text = two_steps()
    plan = plan_for(api, text)
    snapshots, messages = snapshotter(api)

    result = apply_to(api, plan, snapshots)

    assert result.remaining == [] and len(plan.steps) >= 2
    assert [entry["name"] for entry in api(f"{CT}/snapshot").get()] == ["current"]
    assert sum(message.startswith("--> snapshot:") for message in messages) == len(plan.steps)
    assert plan_for(api, text).changes == []


def test_nested_snapshots_are_all_there_until_the_run_is_over():
    api = StatefulApi(alma_responses())
    text = two_steps()
    plan = plan_for(api, text)
    snapshots, _ = snapshotter(api, nested=True)
    seen: list[int] = []

    def action() -> int:
        result = apply_to(api, plan, snapshots)
        seen.append(len(snapshots.kept))
        return 0 if not result.remaining else 1

    assert snapshots.run(action) == 0

    assert seen == [len(plan.steps)]
    assert [entry["name"] for entry in api(f"{CT}/snapshot").get()] == ["current"]


def test_a_failed_step_keeps_its_snapshot_and_a_rollback_goes_back_to_before_it():
    api = StatefulApi(alma_responses())
    original = copy.deepcopy(api.responses[f"{CT}/config"])
    text = two_steps()
    plan = plan_for(api, text)
    api.fail_task("PUT", f"{CT}/resize", "storage is full")
    snapshots, _ = snapshotter(api)

    with pytest.raises(ApplyError, match="storage is full"):
        apply_to(api, plan, snapshots)

    kept = [entry["name"] for entry in api(f"{CT}/snapshot").get() if entry["name"] != "current"]
    assert kept == snapshots.kept and len(kept) == 1
    snapshots.rollback(kept[0])
    config = api.responses[f"{CT}/config"]
    assert [step.path.rpartition("/")[2] for step in plan.steps] == ["config", "resize"]
    assert config["memory"] == 1024 and "size=8G" in config["rootfs"]  # the first step was done, the second was not
    assert original["memory"] == 512


def test_what_a_failed_apply_left_can_be_applied_again():
    api = StatefulApi(alma_responses())
    text = two_steps()
    first = plan_for(api, text)
    api.fail_task("PUT", f"{CT}/resize", "storage is full")

    with pytest.raises(ApplyError, match="storage is full"):
        apply_to(api, first)

    left = plan_for(api, text)
    assert 0 < len(left.steps) < len(first.steps)  # what was done is not done again
    apply_to(api, left)
    assert plan_for(api, text).changes == []


def test_the_digest_that_a_snapshot_moves_does_not_trip_the_lock_of_the_run():
    api = StatefulApi(alma_responses())
    text = SAMPLE.replace("dedicated = 512", "dedicated = 1024", 1)
    plan = plan_for(api, text)
    snapshots, _ = snapshotter(api)
    digest = api.responses[f"{CT}/config"]["digest"]

    apply_to(api, plan, snapshots)

    assert api.responses[f"{CT}/config"]["digest"] != digest  # snapshot, change, removal: three moves
    assert plan_for(api, text).changes == []


def test_someone_elses_change_after_the_plan_is_noticed_before_the_snapshot():
    api = StatefulApi(alma_responses())
    plan = plan_for(api, SAMPLE.replace("dedicated = 512", "dedicated = 1024", 1))
    snapshots, _ = snapshotter(api)

    def meddle(text: str) -> None:
        if text.startswith("[1/"):  # the apply has verified the plan: now somebody else writes
            config = api.responses[f"{CT}/config"]
            config["swap"] = 1
            api._next_digest(config)

    with pytest.raises(ApplyError, match="changed by somebody else"):
        apply_plan(
            plan,
            api,
            force=False,
            confirm=lambda guest: True,
            progress=meddle,
            timing=Timing(sleep=lambda seconds: None),
            shell=alma_shell(),
            snapshots=snapshots,
        )

    assert api.responses[f"{CT}/config"]["memory"] == 512  # not written over their change
    assert api(f"{CT}/snapshot").get()[0]["name"] == "current"  # and no snapshot was made for it


# --- locks held by a task, power and destroying -----------------------------------------


def quiet(*_: object) -> None:
    """A progress callback that says nothing."""


TIMING = Timing(sleep=lambda seconds: None)


@pytest.mark.parametrize(
    ("call", "lock"),
    [
        (lambda api: api(f"{CT}/snapshot").post(snapname="xy"), "snapshot"),
        (lambda api: api(f"{CT}/snapshot/xy/rollback").post(), "rollback"),
        (lambda api: api(f"{CT}/snapshot/xy").delete(), "snapshot-delete"),
    ],
)
def test_a_snapshot_task_locks_the_guest_until_it_has_stopped(call, lock):
    api = StatefulApi(alma_responses())
    finished(api, api(f"{CT}/snapshot").post(snapname="xy"))
    api.task_polls = 2

    upid = call(api) if lock != "snapshot" else api(f"{CT}/snapshot").post(snapname="zz")
    config = api.responses[f"{CT}/config"]
    assert config["lock"] == lock
    with pytest.raises(ResourceException, match=rf"CT is locked \({lock}\)"):
        api(f"{CT}/config").put(memory=1024)
    digest = config["digest"]

    finished(api, upid)

    assert "lock" not in config and config["digest"] != digest  # the lock was part of the digest
    api(f"{CT}/config").put(memory=1024)


def test_a_failed_snapshot_task_lets_go_of_its_lock():
    api = StatefulApi(alma_responses())
    api.fail_task("POST", f"{CT}/snapshot")

    finished(api, api(f"{CT}/snapshot").post(snapname="xy"))

    assert "lock" not in api.responses[f"{CT}/config"]


def test_creating_a_guest_keeps_its_lock_until_the_task_has_stopped():
    api = StatefulApi(alma_responses())
    api.task_polls = 1
    upid = api("nodes/pve/lxc").post(
        vmid=101, ostemplate="local:vztmpl/alma.tar.zst", hostname="new", rootfs="local-lvm:4", password="pw-pw-pw"
    )

    assert api.responses["nodes/pve/lxc/101/config"]["lock"] == "create"
    with pytest.raises(ResourceException, match=r"locked \(create\)"):
        api("nodes/pve/lxc/101/config").put(memory=1024)
    finished(api, upid)
    assert "lock" not in api.responses["nodes/pve/lxc/101/config"]


def guest_of(api: StatefulApi, vmid: int) -> Guest:
    """The guest the cluster lists under ``vmid``."""
    guest = PveReader(api).find_guest(vmid)
    assert guest is not None
    return guest


def status_of(api: StatefulApi, vmid: int = 100) -> str:
    """What the cluster resources say about the guest."""
    return next(item["status"] for item in api.responses["cluster/resources"] if item["vmid"] == vmid)


def test_the_power_calls_change_the_status_and_refuse_a_wrong_state():
    api = StatefulApi(alma_responses())
    guest = guest_of(api, 100)

    with pytest.raises(ResourceException, match="already running"):
        finished(api, api(f"{CT}/status/start").post())
    stop_ct(api, guest, force=False, progress=quiet, timing=TIMING)
    assert status_of(api) == "stopped"
    with pytest.raises(ResourceException, match="not running"):
        api(f"{CT}/status/shutdown").post()
    with pytest.raises(ResourceException, match="not running"):
        api(f"{CT}/status/stop").post()
    with pytest.raises(ResourceException, match="not running"):
        api(f"{CT}/status/reboot").post()

    assert start_ct(api, "pve", 100, progress=quiet, timing=TIMING) is True
    assert status_of(api) == "running"
    assert start_ct(api, "pve", 100, progress=quiet, timing=TIMING) is False
    power_ct(api, guest, "restart", progress=quiet, timing=TIMING)
    assert status_of(api) == "running"
    stop_ct(api, guest, force=True, progress=quiet, timing=TIMING)
    assert status_of(api) == "stopped"


def test_a_vm_is_powered_by_the_same_calls():
    api = StatefulApi(debian_responses())
    vm = "nodes/pve/qemu/200"
    api.responses["cluster/resources"][0]["status"] = "stopped"

    finished(api, api(f"{vm}/status/start").post())
    assert status_of(api, 200) == "running"
    with pytest.raises(ResourceException, match=r"VM 200 already running"):
        api(f"{vm}/status/start").post()
    finished(api, api(f"{vm}/status/shutdown").post(timeout=30, forceStop=1))
    assert status_of(api, 200) == "stopped"


def test_a_locked_guest_cannot_be_powered_or_destroyed():
    api = StatefulApi(alma_responses())
    api.responses[f"{CT}/config"]["lock"] = "backup"

    with pytest.raises(ResourceException, match=r"locked \(backup\)"):
        api(f"{CT}/status/stop").post()
    with pytest.raises(ResourceException, match=r"locked \(backup\)"):
        api(CT).delete()


def test_a_failed_power_task_changes_nothing():
    api = StatefulApi(alma_responses())
    api.fail_task("POST", f"{CT}/status/stop")

    with pytest.raises(
        ApplyError,
        match=r"task failed \(command failed\); last log",
    ):
        stop_ct(api, guest_of(api, 100), force=True, progress=quiet, timing=TIMING)

    assert status_of(api) == "running"


def test_a_guest_has_to_exist_to_be_powered():
    with pytest.raises(ResourceException, match="does not exist"):
        StatefulApi(alma_responses())("nodes/pve/lxc/999/status/start").post()


def test_destroying_a_guest_removes_everything_that_belongs_to_it():
    shell = alma_shell()
    api = StatefulApi(alma_responses(), shell=shell)
    finished(api, api(f"{CT}/snapshot").post(snapname="xy"))
    guest = guest_of(api, 100)

    with pytest.raises(ResourceException, match="is running - destroy failed"):
        api(CT).delete()
    guest = stop_ct(api, guest, force=True, progress=quiet, timing=TIMING)
    destroy_ct(api, guest, prune=True, progress=quiet, timing=TIMING)

    assert api.responses["cluster/resources"] == []
    assert not [key for key in api.responses if key.startswith(f"{CT}/")]
    assert api.snapshot_entries.get(CT) is None and ("pve", 100) not in shell.files
    assert not [key for key in api.snapshot_state if key[0] == CT]
    with pytest.raises(ResourceException, match="does not exist"):
        api(CT).delete()


def test_destroying_a_vm_removes_it_too():
    api = StatefulApi(debian_responses())
    api.responses["cluster/resources"][0]["status"] = "stopped"

    destroy_ct(api, guest_of(api, 200), prune=False, progress=quiet, timing=TIMING, kind="qemu")

    assert api.responses["cluster/resources"] == [] and "nodes/pve/qemu/200/config" not in api.responses


# --- the digests of the firewall's objects -----------------------------------------------

FULL = "nodes/pve/lxc/205"  # the CT of tests/ct/snippet.hcl, which has aliases, IP sets and rules
ALIAS = "lan"  # its alias, with the comment "LAN"


def full_ct_applied() -> tuple[StatefulApi, FakeShell]:
    shell = FakeShell()
    api = StatefulApi(full_node_responses(), shell=shell)
    created = build_plan(load_ct_config(_write_text("created.hcl", FULL_CT)), PveReader(api, shell), **PLAN_OPTIONS)
    apply_plan(
        created,
        api,
        force=False,
        confirm=lambda g: True,
        progress=lambda t: None,
        timing=Timing(sleep=lambda s: None),
        shell=shell,
    )
    return api, shell


PLAN_OPTIONS: dict[str, Any] = {
    "config_path": "ct.hcl",
    "config_sha256": "sha256-of-the-file",
    "confirm": lambda guest: True,
    "now": NOW,
}


def _write_text(name: str, text: str) -> Path:
    path = Path(name)
    path.write_text(text, encoding="utf-8")
    return path


def plan_full(api: StatefulApi, shell: FakeShell, text: str):
    return build_plan(load_ct_config(_write_text("ct.hcl", text)), PveReader(api, shell), **PLAN_OPTIONS)


def firewall_text() -> str:
    """The snippet with the comment of its alias changed."""
    return FULL_CT.replace('comment = "LAN"', 'comment = "office"', 1)


def alias_named(api: StatefulApi, name: str) -> dict[str, Any]:
    return next(alias for alias in api(f"{FULL}/firewall/aliases").get() if alias["name"].lower() == name)


class ChangedBeforeTheFirewallWrite(StatefulApi):
    """Somebody else changes the alias after the drift check and before the apply writes it (no digest is used)."""

    changed = False

    def _before(self, method: str, path: str, params: dict[str, Any]) -> None:
        if method != "GET" and "/firewall/aliases/" in path and not self.changed:
            self.changed = True
            stored = self.responses[f"{FULL}/firewall/aliases"]  # the stored object, not a digest-carrying copy
            next(alias for alias in stored if alias["name"] == ALIAS)["comment"] = "by somebody else"
        super()._before(method, path, params)


def test_the_firewall_reads_carry_the_digests_proxmox_answers():
    api, _ = full_ct_applied()

    assert api(f"{FULL}/firewall/options").get()["digest"]
    assert all(rule["digest"] for rule in api(f"{FULL}/firewall/rules").get())
    assert all(alias["digest"] for alias in api(f"{FULL}/firewall/aliases").get())


def test_a_firewall_digest_changes_with_the_object_and_not_with_its_position():
    api, _ = full_ct_applied()
    before = alias_named(api, ALIAS)["digest"]

    api(f"{FULL}/firewall/aliases/{ALIAS}").put(comment="changed", digest=before)
    after = alias_named(api, ALIAS)["digest"]

    assert after != before


def test_a_plan_of_a_firewall_change_carries_the_digest_of_the_object_it_writes():
    api, shell = full_ct_applied()
    plan = plan_full(api, shell, firewall_text())

    alias_step = next(step for step in plan.steps if step.method == "PUT" and "/aliases/" in step.path)

    assert alias_step.params["digest"] == alias_named(api, ALIAS)["digest"]


def test_a_write_with_a_digest_that_is_no_longer_the_objects_is_refused_and_changes_nothing():
    api, _ = full_ct_applied()
    stale = alias_named(api, ALIAS)["digest"]
    api(f"{FULL}/firewall/aliases/{ALIAS}").put(comment="changed by somebody", digest=stale)

    with pytest.raises(ResourceException, match="detected modified configuration"):
        api(f"{FULL}/firewall/aliases/{ALIAS}").put(comment="stale", digest=stale)
    with pytest.raises(ResourceException, match="detected modified configuration"):
        api(f"{FULL}/firewall/options").put(enable=0, digest="0" * 40)

    assert alias_named(api, ALIAS)["comment"] == "changed by somebody"


def test_an_apply_is_refused_at_a_firewall_object_changed_after_the_drift_check_and_changes_nothing_else():
    shell = FakeShell()
    api = ChangedBeforeTheFirewallWrite(full_node_responses(), shell=shell)
    apply_plan(
        plan_full(api, shell, FULL_CT),
        api,
        force=False,
        confirm=lambda g: True,
        progress=lambda t: None,
        timing=Timing(sleep=lambda s: None),
        shell=shell,
    )  # create the CT first
    plan = plan_full(api, shell, firewall_text())
    config_before = copy.deepcopy(api.responses[f"{FULL}/config"])

    with pytest.raises(ApplyError, match="detected modified configuration"):
        apply_plan(
            plan,
            api,
            force=False,
            confirm=lambda g: True,
            progress=lambda t: None,
            timing=Timing(sleep=lambda s: None),
            shell=shell,
        )

    assert alias_named(api, ALIAS)["comment"] == "by somebody else"
    assert api.responses[f"{FULL}/config"] == config_before


def test_firewall_writes_keep_their_planned_digest_under_snapshots_while_the_config_gets_a_fresh_one():
    api, shell = full_ct_applied()
    text = firewall_text().replace("dedicated = 1024", "dedicated = 2048", 1)
    plan = plan_full(api, shell, text)
    planned = {step.path: step.params["digest"] for step in plan.steps if "digest" in step.params}
    assert f"{FULL}/config" in planned and f"{FULL}/firewall/aliases/{ALIAS}" in planned
    snapshots, _ = snapshotter(api)

    apply_plan(
        plan,
        api,
        force=False,
        confirm=lambda g: True,
        progress=lambda t: None,
        timing=Timing(sleep=lambda s: None),
        shell=shell,
        snapshots=snapshots,
    )

    sent = {path: params["digest"] for method, path, params in api.writes if "digest" in params}
    assert sent[f"{FULL}/firewall/aliases/{ALIAS}"] == planned[f"{FULL}/firewall/aliases/{ALIAS}"]
    assert sent[f"{FULL}/config"] != planned[f"{FULL}/config"]  # the snapshot moved the config's digest: fresh
    assert plan_full(api, shell, text).changes == []
