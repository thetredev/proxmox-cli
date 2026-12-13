"""Every variant of the snapshots, against the Proxmox lab VM (``pytest --end-to-end``; developers only).

Each test uses its own container ID (90001, 90002, ...), so none depends on what another left behind, with one
exception: the four power tests share container 90011 (``power_ct``). A shared CT is only ever reset by a command
the test starts with (``stop`` or ``start``, both without snapshots), and each test asserts that no snapshot is left
before it begins. The lab's API token needs VM.Snapshot, and the storage has to be able to snapshot.
"""

import re
from collections.abc import Iterator

import pytest

from e2e_cts import SNAPSHOT_LINE, Cts, LabApi, run, snapshot_lines, use_lab_env
from proxmox import cli
from proxmox.config import Settings
from proxmox.lab import ENV_STORAGE, ENV_TEMPLATE
from proxmox.pve import create_client

# TLS is never verified in these tests (like curl -k), so urllib3 warns on every request
pytestmark = pytest.mark.filterwarnings("ignore::urllib3.exceptions.InsecureRequestWarning")

MEMORY = "\nmemory {\n  dedicated = 256\n}\n"
BOOTSTRAP_TRUE = '\nbootstrap {\n  boot = ["true", "true"]\n}\n'
BOOTSTRAP_FAILS = '\nbootstrap {\n  boot = ["exit 1"]\n}\n'


def steps_of(err: str) -> int:
    """How many steps the apply says it runs (``Applying N step(s) to CT ...``)."""
    found = re.search(r"Applying (\d+) step", err)
    assert found, err
    return int(found[1])


def change(cts, capsys, vmid, *options):
    """Create CT ``vmid``, then apply a change of two kinds (memory, a bigger root disk): the second apply's output."""
    status, _ = cts.create(vmid, MEMORY)
    assert status == 0
    changed = cts.file(vmid, "\nmemory {\n  dedicated = 384\n}\n", size="2G")
    diff = cts.directory / f"change{vmid}.bin"
    assert cli.main(["ct", "plan", str(changed), "--yes", "--output", str(diff)]) == 0
    return run(capsys, "ct", "apply", str(diff), "--yes", *options)


# --- ct apply: the three modes ------------------------------------------------------------------


def test_atomic_snapshots_each_step_and_removes_each_one_again(cts, lab_api, capsys):
    status, err = change(cts, capsys, 90001)

    assert status == 0, err
    steps = steps_of(err)
    assert steps >= 2
    assert len(snapshot_lines(err)) == steps
    assert err.count("Removed snapshot proxmox-") == steps  # one at a time, never nested
    assert lab_api.snapshots(90001) == []
    assert str(lab_api.config(90001)["memory"]) == "384"


def test_nested_keeps_the_snapshots_until_the_end_and_removes_them_all(cts, lab_api, capsys):
    status, err = change(cts, capsys, 90002, "--snapshots", "nested")

    assert status == 0, err
    assert len(snapshot_lines(err)) == steps_of(err)
    assert "Removed snapshot proxmox-" not in err  # not one by one
    assert "Removed the snapshots of this run." in err
    assert lab_api.snapshots(90002) == []


def test_off_takes_no_snapshot(cts, lab_api, capsys, software):
    status, err = change(cts, capsys, 90003, "--snapshots", "off")

    assert status == 0, err
    assert SNAPSHOT_LINE not in err and "Removed snapshot" not in err
    assert lab_api.snapshots(90003) == []
    assert str(lab_api.config(90003)["memory"]) == "384"
    if software:  # test_lab_failures.test_a_disk_cannot_shrink, without a CT of its own
        capsys.readouterr()
        assert cli.main(["ct", "plan", str(cts.file(90003, size="1G")), "--yes"]) == 1  # planned, refused
        text = capsys.readouterr()
        assert "cannot shrink 2G to 1G" in text.out + text.err


def test_a_new_ct_is_only_snapshotted_after_it_was_created(cts, lab_api, capsys):
    capsys.readouterr()
    status, _ = cts.create(90004, MEMORY, "--snapshots", "nested")  # create only: nothing to snapshot
    err = capsys.readouterr().err

    assert status == 0
    assert SNAPSHOT_LINE not in err
    assert lab_api.snapshots(90004) == []


# --- bootstrap ------------------------------------------------------------------------------------


def test_every_bootstrap_script_has_its_own_snapshot(lab_ssh_env, cts, lab_api, capsys):
    capsys.readouterr()
    status, _ = cts.create(90005, BOOTSTRAP_TRUE)
    err = capsys.readouterr().err

    assert status == 0, err
    lines = snapshot_lines(err)
    assert len(lines) == 2
    assert lines[0].endswith("proxmox-cli: before bootstrap boot script 1/2")
    assert lines[1].endswith("proxmox-cli: before bootstrap boot script 2/2")
    assert err.count("Removed snapshot proxmox-") == 2
    assert lab_api.snapshots(90005) == []


def test_nested_bootstrap_snapshots_are_removed_at_the_end(lab_ssh_env, cts, lab_api, capsys):
    capsys.readouterr()
    status, _ = cts.create(90006, BOOTSTRAP_TRUE, "--snapshots", "nested")
    err = capsys.readouterr().err

    assert status == 0, err
    assert len(snapshot_lines(err)) == 2 and "Removed the snapshots of this run." in err
    assert lab_api.snapshots(90006) == []


def test_a_chroot_script_is_snapshotted_while_the_ct_is_not_mounted(lab_ssh_env, cts, lab_api, capsys):
    capsys.readouterr()
    status, _ = cts.create(90007, '\nbootstrap {\n  chroot = ["true", "true"]\n}\n')
    err = capsys.readouterr().err

    if "systemd-nspawn: command not found" in err:
        pytest.skip("the lab image lacks systemd-nspawn (package systemd-container); install it to run this test")
    assert status == 0, err  # a mounted CT is locked: the snapshots are taken between the mounts
    lines = snapshot_lines(err)
    assert [line.rsplit(", ", 1)[1] for line in lines] == [
        "proxmox-cli: before bootstrap script 1/2",
        "proxmox-cli: before bootstrap script 2/2",
    ]
    assert lab_api.snapshots(90007) == []


def test_a_failed_bootstrap_script_keeps_its_snapshot_and_rollback_goes_back(lab_ssh_env, cts, lab_api, capsys):
    capsys.readouterr()
    status, _ = cts.create(90008, BOOTSTRAP_FAILS)
    err = capsys.readouterr().err

    assert status == 1
    assert "Kept snapshot(s) of CT 90008:" in err and "proxmox ct rollback 90008 --snapshot" in err
    (name,) = lab_api.snapshots(90008)
    assert name.startswith("proxmox-")

    status, err = run(capsys, "ct", "stop", "90008", "--snapshots", "off")  # a running CT cannot be rolled back
    assert status == 0, err
    status, err = run(capsys, "ct", "rollback", "90008", "--snapshot", name, "--yes")
    assert status == 0, err
    assert f"back at snapshot {name}" in err
    assert lab_api.snapshots(90008) == [name]  # a rollback does not remove it


# --- ct snapshot, ct rollback -----------------------------------------------------------------------


def test_snapshot_and_rollback_commands(cts, lab_api, capsys):
    status, _ = cts.create(90009, MEMORY)
    assert status == 0

    status, err = run(capsys, "ct", "snapshot", "90009", "--name", "e2e-first", "-m", "the first")
    assert status == 0, err
    assert f"{SNAPSHOT_LINE}e2e-first, the first" in err
    lab_api.set_config(90009, memory=512)
    lab_api.wait_until_listed_as("e2e-ct-90009")  # the cluster list shows the default name for a while
    assert run(capsys, "ct", "snapshot", "e2e-ct-90009", "-n", "e2e-second")[0] == 0  # by host name
    lab_api.set_config(90009, memory=768)
    assert lab_api.snapshots(90009) == ["e2e-first", "e2e-second"]

    status, err = run(capsys, "ct", "rollback", "90009", "--yes")  # the newest
    assert status == 0, err
    assert "back at snapshot e2e-second" in err
    assert str(lab_api.config(90009)["memory"]) == "512"

    status, err = run(capsys, "ct", "rollback", "90009", "-s", "e2e-first", "--yes")
    assert status == 0, err
    assert str(lab_api.config(90009)["memory"]) == "256"


def test_rollback_refuses_what_cannot_be_done(cts, lab_api, capsys):
    assert cts.create(90010, MEMORY)[0] == 0
    status, err = run(capsys, "ct", "rollback", "90010", "--yes")
    assert status == 1 and "has no snapshots" in err

    assert run(capsys, "ct", "snapshot", "90010", "--name", "e2e-only")[0] == 0
    status, err = run(capsys, "ct", "rollback", "90010", "-s", "nope", "--yes")
    assert status == 1 and "has no snapshot 'nope'; it has: e2e-only" in err
    status, err = run(capsys, "ct", "rollback", "90010")  # no terminal, no --yes
    assert status == 1 and "pass --yes to roll back" in err
    assert lab_api.snapshots(90010) == ["e2e-only"]


# --- the power commands -----------------------------------------------------------------------------

POWER_VMID = 90011  # shared by the four power tests below (power_ct)


@pytest.fixture(scope="module")
def power_ct(lab, e2e_env, tmp_path_factory) -> Iterator[tuple[Cts, LabApi]]:
    """One container for the power tests, created once for the module and destroyed when they are over.

    The lab login is set for the whole module (``use_lab_env`` with a context of its own, since the per-test
    ``lab_env`` is function-scoped). Each test begins with a command that puts the CT in the state it needs.
    """
    directory = tmp_path_factory.mktemp("power")
    with pytest.MonkeyPatch.context() as monkeypatch:
        # what the per-test fixture of tests/conftest.py does: an empty directory (no .env of the repository, which
        # holds the developer's own API token) and a plan key of the test's own
        monkeypatch.chdir(directory)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(directory / "xdg-config"))
        use_lab_env(lab, e2e_env, monkeypatch)
        template, storage = e2e_env.get(ENV_TEMPLATE), e2e_env.get(ENV_STORAGE)
        if not template or not storage:
            pytest.skip(f"set {ENV_TEMPLATE} and {ENV_STORAGE} to run tests that create containers")
        made = Cts(template, storage, directory)
        try:
            assert made.create(POWER_VMID, MEMORY)[0] == 0
            client = create_client(Settings.from_env().pve)
            yield made, LabApi(client, client("nodes").get()[0]["node"])
        finally:
            made.destroy_all()


@pytest.fixture
def power(power_ct, lab_env) -> LabApi:
    """The shared CT, checked to have no snapshot left by an earlier test; the API for the asserts."""
    _, lab_api = power_ct
    assert lab_api.snapshots(POWER_VMID) == []
    return lab_api


def stopped(capsys) -> None:
    """Make the shared CT stopped, without a snapshot (a test that needs it so starts with this)."""
    assert run(capsys, "ct", "stop", str(POWER_VMID), "--snapshots", "off")[0] == 0


def running(capsys) -> None:
    """Make the shared CT running, without a snapshot (a test that needs it so starts with this)."""
    assert run(capsys, "ct", "start", str(POWER_VMID), "--snapshots", "off")[0] == 0


def test_power_commands_snapshot_atomically_and_skip_what_changes_nothing(power, capsys):
    stopped(capsys)

    status, err = run(capsys, "ct", "start", str(POWER_VMID))
    assert status == 0, err
    assert len(snapshot_lines(err)) == 1 and "Removed snapshot proxmox-" in err

    status, err = run(capsys, "ct", "start", str(POWER_VMID))  # it runs already
    assert status == 0, err
    assert snapshot_lines(err) == [] and "already running" in err

    status, err = run(capsys, "ct", "shutdown", str(POWER_VMID))
    assert status == 0, err
    assert len(snapshot_lines(err)) == 1

    status, err = run(capsys, "ct", "stop", str(POWER_VMID))  # it is stopped already
    assert status == 0 and snapshot_lines(err) == [] and "already stopped" in err
    assert power.snapshots(POWER_VMID) == []


def test_a_nested_power_command_removes_its_snapshot_at_the_end(power, capsys):
    stopped(capsys)

    status, err = run(capsys, "ct", "start", str(POWER_VMID), "--snapshots", "nested")

    assert status == 0, err
    assert len(snapshot_lines(err)) == 1 and "Removed the snapshots of this run." in err
    assert power.snapshots(POWER_VMID) == []


def test_a_power_command_without_snapshots(power, capsys):
    stopped(capsys)

    status, err = run(capsys, "ct", "start", str(POWER_VMID), "--snapshots", "off")

    assert status == 0, err
    assert SNAPSHOT_LINE not in err
    assert power.snapshots(POWER_VMID) == []


def test_a_restart_is_snapshotted_too(power, capsys):
    running(capsys)

    status, err = run(capsys, "ct", "restart", str(POWER_VMID))

    assert status == 0, err
    assert len(snapshot_lines(err)) == 1
    assert power.snapshots(POWER_VMID) == []


# --- ct configure -----------------------------------------------------------------------------------

NETWORK = '\nnetwork "net0" {\n  name   = "eth0"\n  bridge = "vmbr0"\n  ip     = "10.3.3.50/24"\n}\n'
DEPLOY = 'from pyinfra.operations import server\n\nserver.shell(name="e2e: nothing to do", commands=["true"])\n'


def test_configure_snapshots_the_boot_and_the_pyinfra_run(lab_ssh_env, cts, lab_api, tmp_path, capsys):
    status, config = cts.create(90015, MEMORY + NETWORK)
    assert status == 0
    infra = tmp_path / "infra"
    infra.mkdir()
    (infra / "deploy.py").write_text(DEPLOY, encoding="utf-8")

    # the lab has no internet: --ping its bridge; pyinfra asks before it executes: its own -y
    options = ["--boot", "--via", "pct", "--ping", "10.3.3.15", "--", "-y"]
    status, err = run(capsys, "ct", "configure", str(config), "--infra", str(infra), *options)

    assert status == 0, err
    lines = snapshot_lines(err)
    assert [line.rsplit(", ", 1)[1] for line in lines] == [
        "proxmox-cli: before booting the CT",
        "proxmox-cli: before configuring the inside with pyinfra",
    ]
    assert lab_api.snapshots(90015) == []
