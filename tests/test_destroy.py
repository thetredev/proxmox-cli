import sys
from types import SimpleNamespace

import pytest
import requests
from proxmoxer import ResourceException

from fake_pve import FakeApi, alma_responses, forbidden
from proxmox import cli
from proxmox.apply import ApplyError
from proxmox.cli import commands
from proxmox.ct_state import KIND_VM, Guest
from proxmox.destroy import destroy_ct, destroy_params, referenced_disks
from proxmox.power import stop_ct
from proxmox.tasks import Timing

NO_SLEEP = Timing(sleep=lambda seconds: None)
# What the node answers for a CT that does not exist (any more).
GONE = ResourceException(500, "Internal Server Error", "Configuration file 'nodes/pve/lxc/100.conf' does not exist")

UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzdestroy:100:root@pam:"
STATUS = f"nodes/pve/tasks/{UPID}/status"
CT = "nodes/pve/lxc/100"
STOPPED = Guest(vmid=100, name="alma", node="pve", kind="lxc", status="stopped")


def stopped_node(*, gone: bool = True, lag: int = 0):
    """A node with the stopped CT 100; destroying it removes it, ``lag`` reads of its state later."""
    responses = alma_responses()
    responses["cluster/resources"][0]["status"] = "stopped"
    responses[f"DELETE {CT}"] = UPID
    responses[STATUS] = {"status": "stopped", "exitstatus": "OK"}
    responses[f"{CT}/status/current"] = {"status": "stopped"}
    reads = {"left": lag}

    def lagging(**_):
        if reads["left"] > 0:
            reads["left"] -= 1
            return {"status": "stopped"}
        return GONE

    def after_write(method, path, params):
        if method == "DELETE" and gone:
            responses["cluster/resources"] = []
            responses[f"{CT}/status/current"] = lagging

    return responses, FakeApi(responses, on_write=after_write)


def run(api, guest=STOPPED, *, prune=False, timing=NO_SLEEP):
    messages: list[str] = []
    destroy_ct(api, guest, prune=prune, progress=messages.append, timing=timing)
    return messages


# --- the pieces ------------------------------------------------------------------------


def test_the_disks_a_config_references():
    config = {
        "rootfs": "ct:subvol-100-disk-0,size=8G",
        "mp0": "ct:subvol-100-disk-1,mp=/srv,size=1G",
        "mp1": "/srv/media,mp=/mnt/media",  # a bind mount: nothing to destroy
        "unused0": "ct:subvol-100-disk-5",
        "hostname": "alma",
        "net0": "name=eth0",
    }

    assert referenced_disks(config) == [
        ("rootfs", "ct:subvol-100-disk-0"),
        ("mp0", "ct:subvol-100-disk-1"),
        ("unused0", "ct:subvol-100-disk-5"),
    ]


def test_prune_purges_the_job_configurations_and_the_unreferenced_disks():
    assert destroy_params(False) == {"purge": 0, "destroy-unreferenced-disks": 0}
    assert destroy_params(True) == {"purge": 1, "destroy-unreferenced-disks": 1}


# --- destroying ------------------------------------------------------------------------


@pytest.mark.parametrize("prune", [False, True])
def test_a_stopped_ct_is_destroyed_and_the_task_awaited(prune):
    responses, api = stopped_node()
    states = iter([{"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    responses[STATUS] = lambda **_: next(states)

    messages = run(api, prune=prune)

    assert api.writes == [("DELETE", CT, destroy_params(prune))]
    assert messages == ["Destroying CT 100 - alma on node pve ...", "CT 100 - alma is destroyed."]


def test_a_destroy_without_a_task_is_fine():
    responses, api = stopped_node()
    responses[f"DELETE {CT}"] = None

    run(api)

    assert len(api.writes) == 1


def test_a_running_ct_is_not_destroyed():
    _, api = stopped_node()
    running = Guest(100, "alma", "pve", "lxc", "running")

    with pytest.raises(ApplyError, match="is running; stop it first"):
        run(api, running)

    assert api.writes == []


def test_a_virtual_machine_is_never_destroyed():
    _, api = stopped_node()

    with pytest.raises(ApplyError, match="is a virtual machine"):
        run(api, Guest(100, "vm", "pve", "qemu", "stopped"))

    assert api.writes == []


def test_a_command_for_vms_never_destroys_a_ct():
    _, api = stopped_node()

    with pytest.raises(ApplyError, match=r"^ID 100 is a container \(alma\), not a VM$"):
        destroy_ct(api, STOPPED, prune=False, progress=print, timing=NO_SLEEP, kind=KIND_VM)

    assert api.writes == []


def test_a_guest_is_destroyed_through_the_path_of_its_kind():
    vm = Guest(vmid=200, name="db", node="pve", kind="qemu", status="stopped")
    responses = {
        "DELETE nodes/pve/qemu/200": UPID,
        STATUS: {"status": "stopped", "exitstatus": "OK"},
        "nodes/pve/qemu/200/status/current": ResourceException(404, "Not Found", "no such VM"),
    }
    api = FakeApi(responses)
    messages: list[str] = []

    destroy_ct(api, vm, prune=True, progress=messages.append, timing=NO_SLEEP, kind=KIND_VM)

    assert [(method, path) for method, path, _ in api.writes] == [("DELETE", "nodes/pve/qemu/200")]
    assert messages == ["Destroying VM 200 - db on node pve ...", "VM 200 - db is destroyed."]


def test_a_refused_destroy_is_an_error():
    responses, api = stopped_node()
    responses[f"DELETE {CT}"] = ResourceException(403, "Forbidden", "Permission check failed (/vms/100, VM.Allocate)")

    with pytest.raises(ApplyError, match="destroying CT 100 failed: 403 Forbidden"):
        run(api)


def test_a_failed_task_is_an_error():
    responses, api = stopped_node()
    responses[STATUS] = {"status": "stopped", "exitstatus": "CT is protected"}
    responses[f"nodes/pve/tasks/{UPID}/log"] = [{"t": "protected"}]

    with pytest.raises(ApplyError, match="task failed"):
        run(api)


def test_a_ct_that_is_still_there_afterwards_is_an_error():
    _, api = stopped_node(gone=False)
    clock = iter(range(0, 1000, 10))

    with pytest.raises(ApplyError, match="CT 100 still exists 60 seconds after the destroy task finished"):
        run(api, timing=Timing(sleep=lambda s: None, monotonic=lambda: next(clock)))


def test_a_ct_that_takes_a_moment_to_disappear_is_waited_for():
    _, api = stopped_node(lag=2)
    sleeps: list[float] = []

    assert run(api, timing=Timing(sleep=sleeps.append))[-1] == "CT 100 - alma is destroyed."
    assert sleeps == [0.25, 0.25]  # the short pauses of the first seconds


def test_a_404_also_means_the_ct_is_gone():
    responses, api = stopped_node(gone=False)
    api.on_write = lambda *_: responses.update({f"{CT}/status/current": ResourceException(404, "Not Found", "")})

    assert run(api)[-1] == "CT 100 - alma is destroyed."


@pytest.mark.parametrize("error", [forbidden(), requests.ConnectionError("reset")])
def test_a_state_that_cannot_be_read_after_the_destroy_is_an_error(error):
    responses, api = stopped_node(gone=False)
    api.on_write = lambda *_: responses.update({f"{CT}/status/current": error})

    with pytest.raises(ApplyError, match="cannot read the state of CT 100"):
        run(api)


# --- the command -----------------------------------------------------------------------


@pytest.fixture
def pve(monkeypatch, pve_env):
    def use(responses):
        api = FakeApi(responses, on_write=use.after_write)
        monkeypatch.setattr(commands, "create_client", lambda config: api)
        return api

    use.after_write = None
    return use


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "ct.hcl"
    path.write_text('hostname = "alma"\n', encoding="utf-8")
    return str(path)


def destroy_node(pve):
    responses, _ = stopped_node()
    responses["nodes/pve/lxc/100/config"]["unused0"] = "ct:subvol-100-disk-5"
    pve.after_write = lambda method, path, params: responses.update(
        {"cluster/resources": [], f"{CT}/status/current": GONE} if method == "DELETE" else {}
    )
    return responses, pve(responses)


def test_destroy_names_the_disks_and_destroys_the_ct(pve, config, capsys):
    _, api = destroy_node(pve)

    assert cli.main(["ct", "destroy", config, "--force"]) == 0

    out = capsys.readouterr().err
    assert "CT 100 - alma on node pve (stopped) will be DESTROYED." in out
    for line in ("  rootfs: ct:subvol-100-disk-0", "  mp0: ct:subvol-100-disk-1", "  unused0: ct:subvol-100-disk-5"):
        assert line in out.splitlines()
    assert "left alone (--prune includes them)" in out
    assert api.writes == [("DELETE", CT, {"purge": 0, "destroy-unreferenced-disks": 0})]
    assert "CT 100 - alma is destroyed." in out


def test_prune_is_passed_on(pve, config, capsys):
    _, api = destroy_node(pve)

    assert cli.main(["ct", "destroy", config, "--force", "--prune"]) == 0

    assert api.writes[0][2] == {"purge": 1, "destroy-unreferenced-disks": 1}
    assert "purged from job configurations" in capsys.readouterr().err


def test_the_id_has_to_be_typed_to_confirm(pve, config, monkeypatch, capsys):
    _, api = destroy_node(pve)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    answers = iter(["y", "100"])  # the first is for "is this the CT you mean?"
    prompts = []
    monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt) or next(answers))

    assert cli.main(["ct", "destroy", config]) == 0

    assert len(prompts) == 2  # questions go to standard error, answers come from input()
    assert "Type the ID of the CT to confirm (100): " in capsys.readouterr().err
    assert len(api.writes) == 1


@pytest.mark.parametrize("answer", ["", "106", "alma", "yes"])
def test_a_wrong_id_destroys_nothing(pve, config, monkeypatch, capsys, answer):
    _, api = destroy_node(pve)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    answers = iter(["y", answer])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))

    assert cli.main(["ct", "destroy", config]) == 1

    assert "error: not confirmed; nothing was destroyed" in capsys.readouterr().err
    assert api.writes == []


def test_yes_does_not_confirm_the_destruction_only_force_does(pve, config, monkeypatch, capsys):
    _, api = destroy_node(pve)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False))

    assert cli.main(["ct", "destroy", config, "--yes"]) == 1  # the CT is confirmed, its destruction is not

    assert "cannot ask for the ID here; pass --force" in capsys.readouterr().err
    assert api.writes == []


def test_without_a_terminal_destroying_needs_yes(pve, config, tmp_path, monkeypatch, capsys):
    _, api = destroy_node(pve)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False))

    assert cli.main(["ct", "destroy", config]) == 1  # not even the CT is confirmed
    assert "Cannot ask here; pass --yes" in capsys.readouterr().err

    by_id = tmp_path / "id.hcl"
    by_id.write_text("vmid = 100\n", encoding="utf-8")
    assert cli.main(["ct", "destroy", str(by_id)]) == 1  # the ID is known, but destroying is not confirmed
    assert "cannot ask for the ID here; pass --force" in capsys.readouterr().err
    assert api.writes == []


def test_a_ct_that_does_not_exist_is_nothing_to_destroy(pve, config, capsys):
    responses = alma_responses()
    responses["cluster/resources"] = []
    api = pve(responses)

    assert cli.main(["ct", "destroy", config, "--force"]) == 0

    assert "nothing to destroy" in capsys.readouterr().err
    assert api.writes == []


def test_the_vmid_of_the_config_picks_the_ct(pve, tmp_path, capsys):
    _, api = destroy_node(pve)
    path = tmp_path / "id.hcl"
    path.write_text("vmid = 100\n", encoding="utf-8")

    assert cli.main(["ct", "destroy", str(path), "--force"]) == 0

    assert api.writes[0][1] == CT


def test_a_config_that_names_no_ct_is_an_error(pve, tmp_path, capsys):
    destroy_node(pve)
    path = tmp_path / "empty.hcl"
    path.write_text("", encoding="utf-8")

    assert cli.main(["ct", "destroy", str(path), "--force"]) == 1

    assert "nothing says which CT is meant" in capsys.readouterr().err


def test_a_ct_on_another_node_than_the_config_says_is_not_destroyed(pve, tmp_path, capsys):
    _, api = destroy_node(pve)
    path = tmp_path / "node.hcl"
    path.write_text('hostname = "alma"\nnode = "elsewhere"\n', encoding="utf-8")

    assert cli.main(["ct", "destroy", str(path), "--force"]) == 1

    assert "but the configuration says 'elsewhere'" in capsys.readouterr().err
    assert api.writes == []


def test_a_missing_config_file_is_an_error(pve, tmp_path, capsys):
    destroy_node(pve)

    assert cli.main(["ct", "destroy", str(tmp_path / "missing.hcl")]) == 1

    assert "cannot read config file" in capsys.readouterr().err


# --- a running CT is stopped first -------------------------------------------------------

RUNNING = Guest(100, "alma", "pve", "lxc", "running")
SHUTDOWN = f"{CT}/status/shutdown"
STOP = f"{CT}/status/stop"
STOP_UPID = "UPID:pve:0001A2B4:00C0FFEF:6753A1B3:vzshutdown:100:root@pam:"


def running_node(*, stops: bool = True, lag: int = 0):
    """A running CT 100: a shutdown/stop task ends at once, but the CT takes ``lag`` more reads of
    its state (``status/current``) to report "stopped"; a destroy removes it. ``stops=False``: never."""
    responses, _ = stopped_node()
    responses["cluster/resources"][0]["status"] = "running"
    responses[f"POST {CT}/status/shutdown"] = STOP_UPID
    responses[f"POST {CT}/status/stop"] = STOP_UPID
    responses[f"nodes/pve/tasks/{STOP_UPID}/status"] = {"status": "stopped", "exitstatus": "OK"}
    state = {"stopping": False, "reads": 0}

    def current(**_):
        if state["stopping"]:
            state["reads"] += 1
            if state["reads"] > lag:
                if isinstance(responses["cluster/resources"], list):  # tests may replace it
                    responses["cluster/resources"][0]["status"] = "stopped"
                return {"status": "stopped"}
        return {"status": "running"}

    responses[f"{CT}/status/current"] = current

    def after_write(method, path, params):
        if method == "POST" and stops:
            state["stopping"] = True
        if method == "DELETE":
            responses["cluster/resources"] = []
            responses[f"{CT}/status/current"] = GONE

    api = FakeApi(responses, on_write=after_write)
    api.state = state
    return responses, api


@pytest.mark.parametrize(("force", "path"), [(False, SHUTDOWN), (True, STOP)])
def test_stop_ct_shuts_down_or_stops(force, path):
    _, api = running_node()
    messages: list[str] = []

    guest = stop_ct(api, RUNNING, force=force, progress=messages.append, timing=NO_SLEEP)

    assert guest.status == "stopped"
    assert api.writes == [("POST", path, {})]
    assert messages[0] == ("Stopping" if force else "Shutting down") + " CT 100 - alma ..."
    assert messages[-1] == "CT 100 - alma is stopped."


def test_stop_ct_without_a_task_is_fine():
    responses, api = running_node()
    responses[f"POST {SHUTDOWN}"] = None
    assert stop_ct(api, RUNNING, force=False, progress=print).status == "stopped"


def test_stop_ct_waits_until_the_ct_reports_stopped():
    _, api = running_node(lag=3)
    sleeps: list[float] = []
    clock = iter(range(1000))

    guest = stop_ct(
        api, RUNNING, force=False, progress=print, timing=Timing(sleep=sleeps.append, monotonic=lambda: next(clock))
    )

    assert guest.status == "stopped"
    assert len(sleeps) == 3  # three reads still said "running"
    assert api.state["reads"] == 4


def test_stop_ct_waits_for_the_cluster_resources_too():
    responses, api = running_node()
    listed = iter(["running", "running", "stopped"])
    resources_now = responses["cluster/resources"]

    def lagging(**_):
        resources_now[0]["status"] = next(listed)
        return resources_now

    responses["cluster/resources"] = lagging
    sleeps: list[float] = []

    assert stop_ct(api, RUNNING, force=False, progress=print, timing=Timing(sleep=sleeps.append)).status == "stopped"
    assert len(sleeps) == 2


def test_stop_ct_gives_up_if_the_ct_never_reports_stopped():
    _, api = running_node(stops=False)
    clock = iter(range(0, 1000, 50))
    sleeps: list[float] = []

    with pytest.raises(ApplyError, match=r"still running 120 seconds after the shutdown task finished"):
        stop_ct(
            api, RUNNING, force=False, progress=print, timing=Timing(sleep=sleeps.append, monotonic=lambda: next(clock))
        )

    assert sleeps  # it did wait


def test_stop_ct_gives_up_if_the_cluster_never_agrees():
    responses, api = running_node()
    responses["cluster/resources"] = lambda **_: [
        {"type": "lxc", "vmid": 100, "name": "alma", "node": "pve", "status": "running"}
    ]
    clock = iter(range(0, 1000, 50))
    with pytest.raises(ApplyError, match="the cluster still lists CT 100 as running"):
        stop_ct(
            api,
            RUNNING,
            force=False,
            progress=print,
            timing=Timing(sleep=lambda s: None, monotonic=lambda: next(clock)),
        )


def test_stop_ct_reports_an_error_reading_the_state():
    responses, api = running_node()
    responses[f"{CT}/status/current"] = forbidden()
    with pytest.raises(ApplyError, match="cannot read the state of CT 100"):
        stop_ct(api, RUNNING, force=False, progress=print)


def test_stop_ct_survives_a_ct_that_vanished_from_the_cluster():
    responses, api = running_node()
    responses["cluster/resources"] = lambda **_: []
    assert stop_ct(api, RUNNING, force=False, progress=print).status == "stopped"


def test_stop_ct_reports_an_empty_state_as_unknown():
    responses, api = running_node(stops=False)
    responses[f"{CT}/status/current"] = None
    clock = iter(range(0, 1000, 50))
    with pytest.raises(ApplyError, match="still unknown"):
        stop_ct(
            api,
            RUNNING,
            force=False,
            progress=print,
            timing=Timing(sleep=lambda s: None, monotonic=lambda: next(clock)),
        )


def test_stop_ct_fails_if_the_task_fails():
    responses, api = running_node()
    responses[f"nodes/pve/tasks/{STOP_UPID}/status"] = {"status": "stopped", "exitstatus": "timeout"}
    responses[f"nodes/pve/tasks/{STOP_UPID}/log"] = []
    with pytest.raises(ApplyError, match="task failed"):
        stop_ct(api, RUNNING, force=False, progress=print, timing=NO_SLEEP)


def test_stop_ct_reports_an_api_error():
    responses, api = running_node()
    responses[f"POST {STOP}"] = ResourceException(500, "Internal Server Error", "busy")
    with pytest.raises(ApplyError, match="stop of CT 100 failed"):
        stop_ct(api, RUNNING, force=True, progress=print)


def test_stop_ct_never_touches_a_vm():
    _, api = running_node()
    with pytest.raises(ApplyError, match="virtual machine"):
        stop_ct(api, Guest(100, "vm", "pve", "qemu", "running"), force=False, progress=print)
    assert api.writes == []


def ask(monkeypatch, *answers, tty=True):
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: tty))
    given = iter(answers)
    prompts: list[str] = []
    monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt) or next(given))
    return prompts


@pytest.mark.parametrize(
    ("answer", "stop_path"),
    [("", SHUTDOWN), ("y", SHUTDOWN), ("Y", SHUTDOWN), ("yes", SHUTDOWN), ("stop", STOP), (" STOP ", STOP)],
)
def test_a_running_ct_is_stopped_as_answered_and_then_destroyed(pve, config, monkeypatch, capsys, answer, stop_path):
    _, api = running_node()
    monkeypatch.setattr(commands, "create_client", lambda config: api)
    prompts = ask(monkeypatch, "y", "100", answer)  # CT meant, ID to confirm, how to stop

    assert cli.main(["ct", "destroy", config]) == 0

    assert [(m, path) for m, path, _ in api.writes] == [("POST", stop_path), ("DELETE", CT)]
    err = capsys.readouterr().err
    assert len(prompts) == 3
    assert "CT 100 is running and has to be stopped first. Shut it down? [Y/stop/n]" in err
    assert "CT 100 - alma is destroyed." in err


@pytest.mark.parametrize("answer", ["n", "no", "s", "shutdown", "kill"])
def test_any_other_answer_cancels(pve, config, monkeypatch, capsys, answer):
    _, api = running_node()
    monkeypatch.setattr(commands, "create_client", lambda config: api)
    ask(monkeypatch, "y", "100", answer)

    assert cli.main(["ct", "destroy", config]) == 1

    assert "nothing was stopped or destroyed" in capsys.readouterr().err
    assert api.writes == []


def test_nothing_is_stopped_before_the_id_is_confirmed(pve, monkeypatch, config, capsys):
    _, api = running_node()
    monkeypatch.setattr(commands, "create_client", lambda config: api)
    prompts = ask(monkeypatch, "y", "wrong")

    assert cli.main(["ct", "destroy", config]) == 1

    assert len(prompts) == 2 and api.writes == []


def test_yes_shuts_a_running_ct_down(pve, monkeypatch, config, capsys):
    _, api = running_node()
    monkeypatch.setattr(commands, "create_client", lambda config: api)

    assert cli.main(["ct", "destroy", config, "--force"]) == 0

    assert [(m, path) for m, path, _ in api.writes] == [("POST", SHUTDOWN), ("DELETE", CT)]


def test_a_running_ct_without_a_terminal_needs_yes(pve, monkeypatch, tmp_path, config, capsys):
    _, api = running_node()
    monkeypatch.setattr(commands, "create_client", lambda config: api)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False))
    by_id = tmp_path / "id.hcl"
    by_id.write_text("vmid = 100\n", encoding="utf-8")
    monkeypatch.setattr(commands, "confirm_destroy", lambda guest, assume_yes: True)

    assert cli.main(["ct", "destroy", str(by_id)]) == 1

    assert "cannot ask whether to stop the running CT here; pass --yes" in capsys.readouterr().err
    assert api.writes == []


@pytest.mark.parametrize("which", [["--id", "100"], ["-i", "100"], ["--hostname", "alma"], ["-h", "alma"]])
def test_the_ct_can_be_named_without_a_config_file(pve, which, capsys):
    _, api = destroy_node(pve)

    assert cli.main(["ct", "destroy", *which, "--force"]) == 0

    assert [method for method, _, _ in api.writes] == ["DELETE"]
    assert "CT 100 - alma on node pve (stopped) will be DESTROYED." in capsys.readouterr().err


def test_id_and_hostname_win_over_a_config_file_that_is_not_even_read(pve, capsys):
    _, api = destroy_node(pve)

    assert cli.main(["ct", "destroy", "does-not-exist.hcl", "-i", "100", "--force"]) == 0

    assert [method for method, _, _ in api.writes] == ["DELETE"]


def test_id_and_hostname_exclude_each_other(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["ct", "destroy", "--id", "100", "--hostname", "alma"])

    assert exited.value.code == 2
    assert "not allowed with argument" in capsys.readouterr().err


def test_destroy_needs_a_ct_to_destroy(capsys):
    assert cli.main(["ct", "destroy"]) == 1

    assert "give a CONFIG_FILE, or --id, or --hostname" in capsys.readouterr().err


def test_an_unknown_hostname_is_nothing_to_destroy(pve, capsys):
    _, api = destroy_node(pve)

    assert cli.main(["ct", "destroy", "--hostname", "nope", "--force"]) == 0

    assert "No CT matches hostname 'nope'; nothing to destroy." in capsys.readouterr().err
    assert api.writes == []


def test_the_help_of_destroy_lists_the_hostname_option(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["ct", "destroy", "--help"])

    assert exited.value.code == 0
    assert "-h, --help" in capsys.readouterr().out


@pytest.mark.parametrize("arguments", [["-h"], ["-h", "--prune"], ["--help"]])
def test_a_bare_h_shows_the_help_of_destroy(arguments, capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["ct", "destroy", *arguments])

    assert exited.value.code == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: proxmox ct destroy")
    assert "-h, --help" in out and "--hostname NAME" in out


def test_the_long_hostname_option_needs_a_name(capsys):
    with pytest.raises(SystemExit) as exited:
        cli.main(["ct", "destroy", "--hostname"])

    assert exited.value.code == 2
    assert "argument --hostname: expected one argument" in capsys.readouterr().err


def test_destroy_by_id_does_not_ask_for_the_id_again(pve, monkeypatch, capsys):
    _, api = destroy_node(pve)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))
    monkeypatch.setattr("builtins.input", lambda prompt="": pytest.fail("asked for the ID again"))

    assert cli.main(["ct", "destroy", "--id", "100"]) == 0

    assert [method for method, _, _ in api.writes] == ["DELETE"]
    assert "Type the ID" not in capsys.readouterr().err


def test_destroy_by_hostname_and_by_file_still_ask_for_the_id(pve, config, monkeypatch, capsys):
    _, api = destroy_node(pve)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False))

    assert cli.main(["ct", "destroy", "--hostname", "alma", "--yes"]) == 1
    assert cli.main(["ct", "destroy", config, "--yes"]) == 1

    assert capsys.readouterr().err.count("cannot ask for the ID here") == 2
    assert api.writes == []
