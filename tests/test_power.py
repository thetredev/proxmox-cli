from typing import Any

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeApi, alma_responses, forbidden
from proxmox import cli
from proxmox.apply import ApplyError
from proxmox.cli import commands
from proxmox.ct_state import KIND_VM, Guest
from proxmox.power import power_ct, start_ct
from proxmox.tasks import Timing

NO_SLEEP = Timing(sleep=lambda seconds: None)

CT = "nodes/pve/lxc/100"
UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzstart:100:root@pam:"


def guest(status="running", kind="lxc"):
    return Guest(vmid=100, name="alma", node="pve", kind=kind, status=status)


def node(status="running", *, lag=0):
    """CT 100; every power task ends at once; the CT needs ``lag`` more reads to settle."""
    responses = alma_responses()
    responses["cluster/resources"][0]["status"] = status
    for action in ("start", "shutdown", "stop", "reboot"):
        responses[f"POST {CT}/status/{action}"] = UPID
    responses[f"nodes/pve/tasks/{UPID}/status"] = {"status": "stopped", "exitstatus": "OK"}
    state: dict[str, Any] = {"now": status, "reads": 0, "pending": None}

    def current(**_):
        if state["pending"] is not None:
            state["reads"] += 1
            if state["reads"] > lag:
                state["now"], state["pending"] = state["pending"], None
                responses["cluster/resources"][0]["status"] = state["now"]
        return {"status": state["now"]}

    responses[f"{CT}/status/current"] = current

    def written(method, path, params):
        if "/snapshot" in path:
            return
        target = {"start": "running", "shutdown": "stopped", "stop": "stopped", "reboot": "running"}
        state["pending"] = target[path.rsplit("/", 1)[1]]
        state["reads"] = 0
        if path.endswith("/start"):
            responses["cluster/resources"][0]["status"] = "running"

    return responses, FakeApi(responses, on_write=written)


def run(api, action, current, **options):
    messages: list[str] = []
    power_ct(api, current, action, progress=messages.append, timing=NO_SLEEP, **options)
    return messages


@pytest.mark.parametrize(
    ("action", "status", "path"),
    [("shutdown", "running", "shutdown"), ("stop", "running", "stop"), ("start", "stopped", "start")],
)
def test_the_action_is_requested(action, status, path):
    _, api = node(status)
    run(api, action, guest(status))
    assert [(m, p) for m, p, _ in api.writes] == [("POST", f"{CT}/status/{path}")]


def test_restart_reboots_and_waits_until_the_ct_runs_again():
    _, api = node("running", lag=2)
    messages = run(api, "restart", guest())

    assert [(m, p) for m, p, _ in api.writes] == [("POST", f"{CT}/status/reboot")]
    assert messages == ["Restarting CT 100 - alma ...", "CT 100 - alma is running again."]


def test_restart_without_a_task_is_fine():
    responses, api = node("running")
    responses[f"POST {CT}/status/reboot"] = None
    assert run(api, "restart", guest())[-1] == "CT 100 - alma is running again."


def test_restart_needs_a_running_ct():
    _, api = node("stopped")
    with pytest.raises(ApplyError, match="is stopped, not running; start it with: proxmox ct start 100"):
        run(api, "restart", guest("stopped"))
    assert api.writes == []


def test_restart_gives_up_if_the_ct_does_not_run_again():
    responses, api = node("running")
    responses[f"{CT}/status/current"] = {"status": "stopped"}
    clock = iter(range(0, 10000, 50))
    with pytest.raises(ApplyError, match="is stopped 120 seconds after the restart task finished"):
        power_ct(
            api, guest(), "restart", progress=print, timing=Timing(sleep=lambda s: None, monotonic=lambda: next(clock))
        )


def test_restart_reports_an_empty_state():
    responses, api = node("running")
    responses[f"{CT}/status/current"] = None
    clock = iter(range(0, 10000, 50))
    with pytest.raises(ApplyError, match="is unknown 120 seconds"):
        power_ct(
            api, guest(), "restart", progress=print, timing=Timing(sleep=lambda s: None, monotonic=lambda: next(clock))
        )


def test_restart_reports_api_errors():
    responses, api = node("running")
    responses[f"POST {CT}/status/reboot"] = ResourceException(500, "Internal Server Error", "busy")
    with pytest.raises(ApplyError, match="restart of CT 100 failed"):
        run(api, "restart", guest())

    responses, api = node("running")
    responses[f"{CT}/status/current"] = forbidden()
    with pytest.raises(ApplyError, match="cannot read the state of CT 100"):
        run(api, "restart", guest())


@pytest.mark.parametrize("action", ["shutdown", "stop"])
def test_a_stopped_ct_is_already_stopped(action):
    _, api = node("stopped")
    assert run(api, action, guest("stopped")) == ["CT 100 - alma is already stopped."]
    assert api.writes == []


def test_a_running_ct_is_already_started():
    _, api = node("running")
    assert run(api, "start", guest()) == ["CT 100 - alma is already running."]
    assert api.writes == []


def test_a_vm_is_never_touched():
    _, api = node()
    with pytest.raises(ApplyError, match="virtual machine"):
        run(api, "stop", guest(kind="qemu"))
    assert api.writes == []


def test_a_command_for_vms_never_touches_a_ct():
    _, api = node()
    with pytest.raises(ApplyError, match=r"^ID 100 is a container \(alma\), not a VM$"):
        run(api, "stop", guest(), kind=KIND_VM)
    with pytest.raises(ApplyError, match=r"^cannot boot VM 100: it does not exist$"):
        start_ct(api, "pve", 100, progress=print, timing=NO_SLEEP, kind=KIND_VM)
    assert api.writes == []


def vm_node(status: str) -> FakeApi:
    """VM 200 on node pve: every power task ends at once and the VM reports the new state at once."""
    resources = [{"type": "qemu", "vmid": 200, "name": "db", "node": "pve", "status": status}]
    state = {"now": status}
    responses: dict[str, Any] = {
        "cluster/resources": resources,
        "nodes/pve/qemu/200/status/current": lambda **_: {"status": state["now"]},
        f"nodes/pve/tasks/{UPID}/status": {"status": "stopped", "exitstatus": "OK"},
    }
    for action in ("start", "shutdown", "stop", "reboot"):
        responses[f"POST nodes/pve/qemu/200/status/{action}"] = UPID

    def written(method, path, params):
        state["now"] = "stopped" if path.endswith(("/shutdown", "/stop")) else "running"
        resources[0]["status"] = state["now"]

    return FakeApi(responses, on_write=written)


@pytest.mark.parametrize(
    ("status", "action", "done"),
    [
        ("stopped", "start", "is running."),
        ("running", "stop", "is stopped."),
        ("running", "restart", "is running again."),
    ],
)
def test_the_power_commands_use_the_path_of_the_guest_s_kind(status, action, done):
    api = vm_node(status)
    vm = Guest(vmid=200, name="db", node="pve", kind="qemu", status=status)

    messages = run(api, action, vm, kind=KIND_VM)

    verb = {"start": "start", "stop": "stop", "restart": "reboot"}[action]
    assert [(method, path) for method, path, _ in api.writes] == [("POST", f"nodes/pve/qemu/200/status/{verb}")]
    assert messages[-1] == f"VM 200 - db {done}"


def test_an_unknown_action():
    with pytest.raises(ValueError, match=r"unknown power action 'pause'"):
        run(FakeApi({}), "pause", guest())


# --- start_ct (also used by apply and bootstrap) ---------------------------------------------


START = "nodes/pve/lxc/100/status/start"
START_UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzstart:100:root@pam:"


def stopped_ct_node():
    responses = alma_responses()
    responses["cluster/resources"][0]["status"] = "stopped"
    responses[f"POST {START}"] = START_UPID
    responses[f"nodes/pve/tasks/{START_UPID}/status"] = {"status": "stopped", "exitstatus": "OK"}
    return responses, FakeApi(responses)


def boot(api, vmid=100):
    messages: list[str] = []
    return start_ct(api, "pve", vmid, progress=messages.append, timing=NO_SLEEP), messages


def test_a_stopped_ct_is_booted_and_the_task_awaited():
    responses, api = stopped_ct_node()
    states = iter([{"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    responses[f"nodes/pve/tasks/{START_UPID}/status"] = lambda **_: next(states)

    started, messages = boot(api)

    assert started is True
    assert api.writes == [("POST", START, {})]
    assert messages == ["Booting CT 100 - alma ...", "CT 100 - alma is running."]


def test_a_ct_that_runs_is_left_alone():
    api = FakeApi(alma_responses())

    started, messages = boot(api)

    assert started is False and api.writes == []
    assert messages == ["CT 100 - alma is already running."]


def test_booting_without_a_task_is_fine():
    responses, api = stopped_ct_node()
    responses[f"POST {START}"] = None

    assert boot(api)[0] is True


@pytest.mark.parametrize("vmid", [999, 100])
def test_a_ct_that_does_not_exist_cannot_be_booted(vmid):
    responses, api = stopped_ct_node()
    if vmid == 100:
        responses["cluster/resources"][0]["type"] = "qemu"

    with pytest.raises(ApplyError, match=f"cannot boot CT {vmid}: it does not exist"):
        boot(api, vmid)

    assert api.writes == []


def test_a_refused_boot_is_an_error():
    responses, api = stopped_ct_node()
    responses[f"POST {START}"] = ResourceException(500, "Internal Server Error", "startup for container '100' failed")

    with pytest.raises(ApplyError, match="booting CT 100 failed: 500 Internal Server Error"):
        boot(api)


def test_a_failed_boot_task_is_an_error():
    responses, api = stopped_ct_node()
    responses[f"nodes/pve/tasks/{START_UPID}/status"] = {
        "status": "stopped",
        "exitstatus": "command 'lxc-start' failed",
    }
    responses[f"nodes/pve/tasks/{START_UPID}/log"] = []

    with pytest.raises(ApplyError, match="task failed"):
        boot(api)


# --- the commands -------------------------------------------------------------------------


@pytest.fixture
def pve(monkeypatch, pve_env):
    def use(responses_and_api):
        _responses, api = responses_and_api
        monkeypatch.setattr(commands, "create_client", lambda config: api)
        return api

    return use


@pytest.mark.parametrize(
    ("command", "status", "path", "expected"),
    [
        ("shutdown", "running", "shutdown", "CT 100 - alma is stopped."),
        ("stop", "running", "stop", "CT 100 - alma is stopped."),
        ("start", "stopped", "start", "CT 100 - alma is running."),
        ("restart", "running", "reboot", "CT 100 - alma is running again."),
    ],
)
def test_the_commands(pve, capsys, command, status, path, expected):
    api = pve(node(status))

    assert cli.main(["ct", command, "100"]) == 0

    assert [p for _, p, _ in api.writes] == [f"{CT}/status/{path}"]
    assert expected in capsys.readouterr().err


def test_an_unknown_ct_is_an_error(pve, capsys):
    pve(node())
    assert cli.main(["ct", "stop", "999"]) == 1
    assert "error: CT 999 does not exist" in capsys.readouterr().err


@pytest.mark.parametrize("argument", ["abc", "99", ""])
def test_the_id_must_be_valid(capsys, argument):
    with pytest.raises(SystemExit):
        cli.main(["ct", "start", argument])
    assert "error" in capsys.readouterr().err


def test_the_id_is_required(capsys):
    with pytest.raises(SystemExit):
        cli.main(["ct", "restart"])
    assert "required: ID" in capsys.readouterr().err


def test_start_sees_that_the_ct_runs_although_the_cluster_list_still_says_stopped():
    responses, api = stopped_ct_node()
    responses["nodes/pve/lxc/100/status/current"] = {"status": "running"}  # started a moment ago

    started, messages = boot(api)

    assert started is False and api.writes == []
    assert "is already running" in messages[0]


# --- the shutdown timeout -------------------------------------------------------------------------


@pytest.mark.parametrize(("action", "path"), [("shutdown", "shutdown"), ("restart", "reboot")])
def test_a_clean_shutdown_gets_the_timeout_proxmox_gives_it(action, path):
    _, api = node("running")
    run(api, action, guest("running"), shutdown_timeout=300)
    assert api.writes == [("POST", f"{CT}/status/{path}", {"timeout": 300})]


@pytest.mark.parametrize(("action", "path"), [("shutdown", "shutdown"), ("restart", "reboot")])
def test_without_a_timeout_proxmox_keeps_its_default(action, path):
    _, api = node("running")
    run(api, action, guest("running"))
    assert api.writes == [("POST", f"{CT}/status/{path}", {})]


def test_stopping_at_once_takes_no_timeout():
    _, api = node("running")
    run(api, "stop", guest("running"), shutdown_timeout=300)
    assert api.writes == [("POST", f"{CT}/status/stop", {})]


@pytest.mark.parametrize(("command", "path"), [("shutdown", "shutdown"), ("restart", "reboot")])
def test_the_commands_pass_the_timeout_on(pve, command, path):
    api = pve(node("running"))

    assert cli.main(["ct", command, "100", "--timeout", "300"]) == 0

    assert api.writes == [("POST", f"{CT}/status/{path}", {"timeout": 300})]


@pytest.mark.parametrize("command", ["start", "stop"])
def test_only_a_clean_shutdown_takes_a_timeout(capsys, command):
    with pytest.raises(SystemExit):
        cli.main(["ct", command, "100", "--timeout", "300"])
    assert "unrecognized arguments: --timeout" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["0", "-5", "soon"])
def test_the_timeout_is_a_positive_number_of_seconds(capsys, value):
    with pytest.raises(SystemExit):
        cli.main(["ct", "shutdown", "100", "--timeout", value])
    assert "--timeout" in capsys.readouterr().err
