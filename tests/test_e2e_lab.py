"""The helpers of the end-to-end tests (``proxmox.lab``, ``e2e_plugin``), tested without any VM."""

import contextlib
import http.client
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import e2e_plugin
from e2e_lab import ENV_FILE, vm_vcpus
from proxmox import lab
from proxmox.config import ConfigError
from proxmox.lab import LabConfig, LabError, LabVm, qemu_command, unclean_shutdown_message


def test_the_qemu_command_never_writes_the_image_and_forwards_the_ports():
    config = LabConfig(image=Path("/lab/pve.qcow2"), cpus=3, memory=2048, api_port=18006, ssh_port=12206)

    command = qemu_command(config, Path("/tmp/x/monitor.sock"))

    assert command[0] == "qemu-system-x86_64" and "-enable-kvm" in command
    assert "file=/lab/pve.qcow2,format=qcow2,snapshot=on,cache=none,if=virtio" in command
    nic = command[command.index("-nic") + 1]
    assert "hostfwd=tcp:127.0.0.1:18006-10.3.3.15:8006" in nic and "hostfwd=tcp:127.0.0.1:12206-10.3.3.15:22" in nic
    assert command[command.index("-smp") + 1] == "3" and command[command.index("-m") + 1] == "2048"
    assert command[command.index("-monitor") + 1] == "unix:/tmp/x/monitor.sock,server=on,wait=off"
    assert command[command.index("-display") + 1] == "none"


def test_the_settings_come_from_the_environment_and_the_dot_env_file_wins(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("PROXMOX_E2E_IMAGE=/from-file.qcow2\nPROXMOX_E2E_TOKEN_VALUE=\n", encoding="utf-8")
    environ = {"PROXMOX_E2E_IMAGE": "/from-env.qcow2", "PROXMOX_E2E_USER": "me@pam", "PROXMOX_E2E_TOKEN_VALUE": "t"}

    settings = lab.e2e_environment(env_file, environ)

    assert settings.get("PROXMOX_E2E_IMAGE") == "/from-file.qcow2"  # the file wins
    assert settings.get("PROXMOX_E2E_USER") == "me@pam" and settings.get("PROXMOX_E2E_TOKEN_VALUE") == "t"
    assert LabConfig.from_env(settings).image == Path("/from-file.qcow2")
    assert lab.e2e_environment(tmp_path / "none", {}).get("PROXMOX_E2E_IMAGE") is None
    assert Path(__file__).resolve().parent.parent / ".env" == ENV_FILE  # the repository's


def test_software_emulation_replaces_kvm_and_the_host_cpu():
    command = qemu_command(LabConfig(image=Path("/lab/pve.qcow2"), software=True), Path("/tmp/m.sock"))

    assert "-enable-kvm" not in command and "host" not in command
    assert command[command.index("-accel") : command.index("-accel") + 2] == ["-accel", "tcg"]
    assert command[command.index("-cpu") + 1] == "max"
    assert "file=/lab/pve.qcow2,format=qcow2,snapshot=on,cache=none,if=virtio" in command  # still never written


def test_software_gets_longer_timeouts_and_is_marked():
    config = LabConfig.from_env({}, software=True)

    assert config.software and config.image == Path("/var/lib/pve-lab/pve.qcow2")
    assert (config.boot_timeout, config.shutdown_timeout) == (
        lab.SOFTWARE_BOOT_TIMEOUT,
        lab.SOFTWARE_SHUTDOWN_TIMEOUT,
    )
    assert LabConfig.from_env({}).software is False


@pytest.mark.parametrize(("host", "cpus"), [(None, 2), (1, 2), (2, 2), (6, 6), (8, 8), (64, 8)])
def test_software_gets_a_vcpu_per_host_cpu_within_bounds(host, cpus):
    assert LabConfig.from_env({}, software=True, cpu_count=lambda: host).cpus == cpus
    assert LabConfig.from_env({}, cpu_count=lambda: 64).cpus == 2  # with KVM: unchanged


def test_software_quits_qemu_and_kvm_presses_the_power_button():
    assert LabConfig(software=True).stop_command == "quit"
    assert LabConfig().stop_command == "system_powerdown"


def test_software_does_not_need_kvm(tmp_path):
    image = tmp_path / "pve.qcow2"
    image.write_text("x")
    everything = {"qemu-system-x86_64": "/usr/bin/q", "ssh-keyscan": "/usr/bin/k"}

    no_kvm = tmp_path / "nokvm"
    assert lab.prerequisites(LabConfig(image=image, software=True), which=everything.get, kvm=no_kvm) == []
    problems = lab.prerequisites(LabConfig(image=image), which=everything.get, kvm=no_kvm)
    assert len(problems) == 1 and "--software runs without it" in problems[0]


def test_the_image_comes_from_the_environment():
    assert LabConfig.from_env({}).image == Path("/var/lib/pve-lab/pve.qcow2")
    assert LabConfig.from_env({"PROXMOX_E2E_IMAGE": "/x.qcow2"}).image == Path("/x.qcow2")


def test_prerequisites(tmp_path):
    image = tmp_path / "pve.qcow2"
    image.write_text("x")
    kvm = tmp_path / "kvm"
    kvm.write_text("")
    everything = {"qemu-system-x86_64": "/usr/bin/q", "ssh-keyscan": "/usr/bin/k"}

    assert lab.prerequisites(LabConfig(image=image), which=everything.get, kvm=kvm) == []

    problems = lab.prerequisites(LabConfig(image=tmp_path / "none"), which=lambda name: None, kvm=tmp_path / "nokvm")
    assert len(problems) == 4
    assert "qemu-system-x86_64 is not installed" in problems[0]
    assert "is not usable" in problems[1] and "does not exist (set PROXMOX_E2E_IMAGE)" in problems[2]
    assert "ssh-keyscan is not installed" in problems[3]


class FakeConnection:
    answer: Any = 200

    def __init__(self, host, port, timeout, context):
        self.address = (host, port)

    def request(self, method, path):
        assert (method, path) == ("GET", "/api2/json/version")
        if isinstance(self.answer, Exception):
            raise self.answer

    def getresponse(self):
        return SimpleNamespace(status=self.answer)

    def close(self):
        pass


@pytest.mark.parametrize(
    ("answer", "expected"),
    [(200, 200), (401, 401), (ConnectionRefusedError(), 0), (http.client.BadStatusLine("x"), 0)],
)
def test_the_api_status(monkeypatch, answer, expected):
    FakeConnection.answer = answer
    monkeypatch.setattr(http.client, "HTTPSConnection", FakeConnection)
    assert lab.api_status(8006) == expected


def test_host_keys_are_known_hosts_lines(monkeypatch):
    output = "# 127.0.0.1:2206 SSH-2.0-OpenSSH\n[127.0.0.1]:2206 ssh-ed25519 AAAA\n\n[127.0.0.1]:2206 ssh-rsa BBBB\n"
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: SimpleNamespace(stdout=output, argv=argv))

    assert lab.scan_host_keys(2206) == "[127.0.0.1]:2206 ssh-ed25519 AAAA\n[127.0.0.1]:2206 ssh-rsa BBBB\n"


@pytest.mark.parametrize("error", [OSError("no ssh-keyscan"), subprocess.TimeoutExpired("ssh-keyscan", 10)])
def test_no_host_keys_without_an_answer(monkeypatch, error):
    def fail(argv, **kwargs):
        raise error

    monkeypatch.setattr(subprocess, "run", fail)
    assert lab.scan_host_keys(2206) == ""


def test_a_command_reaches_the_monitor_socket():
    directory = Path(tempfile.mkdtemp(prefix="e2e-test-"))  # a short path: socket paths are limited
    try:
        path = directory / "m.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(path))
            server.listen(1)
            lab.send_to_monitor(path, "system_powerdown")
            connection, _ = server.accept()
            assert connection.recv(100) == b"system_powerdown\n"
            connection.close()
    finally:
        shutil.rmtree(directory)


class FakeProcess:
    def __init__(self, *, exits_after: int | None = None):
        self.pid = 4242
        self.polls = 0
        self.exits_after = exits_after  # polls until it is gone (None: never)
        self.exited = False

    def poll(self):
        self.polls += 1
        if self.exits_after is not None and self.polls > self.exits_after:
            self.exited = True
        return 0 if self.exited else None


class Clock:
    def __init__(self):
        self.now = 0.0
        self.slept: list[float] = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


def make_vm(process=None, *, api=lambda port: 200, ssh=lambda port: "keys\n", monitor=None, **config):
    clock = Clock()
    popped: list[Any] = []

    def popen(argv, **kwargs):
        popped.append((argv, kwargs))
        return process or FakeProcess()

    sent: list[str] = []
    vm = LabVm(
        LabConfig(**config),
        popen=popen,
        api_probe=api,
        ssh_probe=ssh,
        monitor=monitor or (lambda path, command: sent.append(command)),
        clock=clock.monotonic,
        sleep=clock.sleep,
    )
    return vm, clock, popped, sent


def test_start_runs_qemu_detached_with_a_monitor_socket():
    vm, _, popped, _ = make_vm()

    vm.start()

    argv, kwargs = popped[0]
    assert argv[0] == "qemu-system-x86_64" and f"unix:{vm.socket_path}," in argv[argv.index("-monitor") + 1]
    assert kwargs["start_new_session"] is True and kwargs["stdin"] == subprocess.DEVNULL
    assert vm.pid == 4242 and vm.alive()
    shutil.rmtree(vm.workdir)


def test_a_vm_that_was_not_started_has_no_socket_and_no_pid():
    vm, _, _, _ = make_vm()
    assert vm.pid is None and not vm.alive()
    with pytest.raises(LabError, match="was not started"):
        vm.socket_path  # noqa: B018
    assert vm.shutdown() is True  # nothing to shut down


def test_waiting_until_the_api_and_ssh_answer():
    answers = iter([0, 0, 401])
    keys = iter(["", "[127.0.0.1]:2206 ssh-ed25519 AAAA\n"])
    vm, clock, _, _ = make_vm(api=lambda port: next(answers), ssh=lambda port: next(keys))
    vm.start()

    assert vm.wait_until_ready() == "[127.0.0.1]:2206 ssh-ed25519 AAAA\n"

    assert clock.slept == [2, 2, 2]  # twice for the API, once for SSH
    shutil.rmtree(vm.workdir)


def test_waiting_times_out():
    vm, _, _, _ = make_vm(api=lambda port: 0, boot_timeout=5)
    vm.start()
    with pytest.raises(LabError, match=r"timeout after 5 s waiting for the Proxmox API"):
        vm.wait_until_ready()
    shutil.rmtree(vm.workdir)


def test_waiting_notices_a_qemu_that_exited():
    vm, _, _, _ = make_vm(FakeProcess(exits_after=0), ssh=lambda port: "")
    vm.start()
    with pytest.raises(LabError, match="QEMU exited unexpectedly while waiting for SSH"):
        vm.wait_until_ready()
    shutil.rmtree(vm.workdir, ignore_errors=True)


def test_a_clean_shutdown_presses_the_power_button_and_waits_for_qemu():
    vm, _, _, sent = make_vm(FakeProcess(exits_after=3))
    vm.start()
    workdir = vm.workdir

    assert vm.shutdown() is True

    assert sent == ["system_powerdown"]
    assert workdir is not None and not workdir.exists()  # the socket directory is removed


def test_an_emulated_lab_is_quit_not_powered_down():
    vm, _, _, sent = make_vm(FakeProcess(exits_after=1), software=True)
    vm.start()

    assert vm.shutdown() is True
    assert sent == ["quit"]  # snapshot=on: nothing to lose, and an emulated shutdown takes minutes


def test_a_guest_that_does_not_power_off_is_not_killed():
    process = FakeProcess()
    vm, clock, _, sent = make_vm(process, shutdown_timeout=10)
    vm.start()

    assert vm.shutdown() is False

    assert sent == ["system_powerdown"] and clock.now >= 10 and not process.exited
    assert vm.workdir is not None and vm.workdir.exists()
    shutil.rmtree(vm.workdir)


def test_an_unreachable_monitor_is_an_unclean_shutdown():
    def broken(path, command):
        raise ConnectionRefusedError

    vm, _, _, _ = make_vm(monitor=broken)
    vm.start()
    assert vm.shutdown() is False
    shutil.rmtree(vm.workdir)


def test_the_message_for_a_vm_that_would_not_go():
    assert unclean_shutdown_message(4242) == (
        "Couldn't cleanly shutdown the Proxmox end-to-end testing VM.\nKill it yourself with: kill -9 4242"
    )
    assert unclean_shutdown_message(None).endswith("kill -9 <pid>")


# --- the plugin -------------------------------------------------------------------------------


class Pluginmanager:
    def __init__(self) -> None:
        self.deselected: list[Any] = []

    def pytest_deselected(self, items):
        self.deselected.extend(items)


def config(*, end_to_end: bool = False, only: bool = False, software: bool = False) -> Any:
    markers: list[str] = []
    options = {"end_to_end": end_to_end, "end_to_end_only": only, "software": software}
    manager = Pluginmanager()
    return SimpleNamespace(
        getoption=lambda name: options[name],
        addinivalue_line=lambda name, text: markers.append(text),
        markers=markers,
        option=SimpleNamespace(),
        known_args_namespace=SimpleNamespace(cov_fail_under=98),  # a separate object, as in pytest
        hook=SimpleNamespace(pytest_deselected=manager.pytest_deselected),
        manager=manager,
    )


@pytest.fixture
def lab_present(monkeypatch):
    """The lab check passes (this machine may not have QEMU or the image)."""
    monkeypatch.setattr(e2e_plugin, "prerequisites", lambda lab: [])


def item(path: Path) -> Any:
    marks: list[Any] = []
    return SimpleNamespace(path=path, marks=marks, add_marker=marks.append)


def here() -> Path:
    return Path(e2e_plugin.__file__).parent


def test_end_to_end_items_are_marked_skipped_without_the_option_and_moved_last():
    first, e2e_one, second, e2e_two = (
        item(here() / "test_a.py"),
        item(here() / "e2e" / "test_x.py"),
        item(here() / "test_b.py"),
        item(here() / "e2e" / "test_y.py"),
    )
    items = [e2e_one, first, e2e_two, second]

    e2e_plugin.pytest_collection_modifyitems(config(), items)

    assert items == [first, second, e2e_one, e2e_two]
    assert [len(i.marks) for i in (first, second, e2e_one, e2e_two)] == [0, 0, 2, 2]  # the marker and a skip
    assert e2e_one.marks[0] == "end_to_end" and e2e_one.marks[1].name == "skip"


def test_with_the_option_they_are_marked_and_not_skipped():
    e2e_one = item(here() / "e2e" / "test_x.py")

    e2e_plugin.pytest_collection_modifyitems(config(end_to_end=True), [e2e_one])

    assert e2e_one.marks == ["end_to_end"]


def test_only_the_end_to_end_tests_run_with_the_only_option():
    first = item(here() / "test_a.py")
    e2e_one = item(here() / "e2e" / "test_x.py")
    second = item(here() / "test_b.py")
    items = [first, e2e_one, second]
    settings = config(only=True)

    e2e_plugin.pytest_collection_modifyitems(settings, items)

    assert items == [e2e_one]
    assert e2e_one.marks == ["end_to_end"]  # not skipped: the option is the one that enables them
    assert settings.manager.deselected == [first, second]


def test_the_only_option_without_others_deselects_nothing():
    e2e_one = item(here() / "e2e" / "test_x.py")
    settings = config(only=True)

    e2e_plugin.pytest_collection_modifyitems(settings, [e2e_one])

    assert settings.manager.deselected == []


def test_the_only_option_lowers_the_coverage_gate_and_checks_the_lab(lab_present):
    settings = config(only=True)
    e2e_plugin.pytest_configure(settings)
    assert settings.known_args_namespace.cov_fail_under == e2e_plugin.END_TO_END_COVERAGE == 80
    assert "end_to_end:" in settings.markers[0]


def test_the_plain_end_to_end_option_keeps_the_gate(lab_present):
    settings = config(end_to_end=True)
    e2e_plugin.pytest_configure(settings)
    assert settings.known_args_namespace.cov_fail_under == 98


def test_the_option_checks_what_the_lab_needs(monkeypatch, lab_present):
    plain = config()
    e2e_plugin.pytest_configure(plain)
    assert "end_to_end:" in plain.markers[0]

    monkeypatch.setattr(e2e_plugin, "prerequisites", lambda lab: ["qemu is missing", "no image"])
    with pytest.raises(pytest.UsageError, match=r"--end-to-end: qemu is missing; no image"):
        e2e_plugin.pytest_configure(config(end_to_end=True))
    with pytest.raises(pytest.UsageError, match=r"--end-to-end-only: qemu is missing"):
        e2e_plugin.pytest_configure(config(only=True))

    monkeypatch.setattr(e2e_plugin, "prerequisites", lambda lab: [])
    e2e_plugin.pytest_configure(config(end_to_end=True))  # passes


def test_software_on_its_own_is_accepted_and_checks_nothing(monkeypatch):
    monkeypatch.setattr(e2e_plugin, "prerequisites", lambda lab: pytest.fail("no lab is needed"))

    e2e_plugin.pytest_configure(config(software=True))  # the unit tests run as usual
    settings = config(software=True)
    e2e_plugin.pytest_collection_modifyitems(settings, [item(here() / "test_a.py")])
    assert settings.manager.deselected == []


def test_software_is_passed_to_the_lab_check(monkeypatch, lab_present):
    seen = []
    monkeypatch.setattr(e2e_plugin, "prerequisites", lambda lab: seen.append(lab.software) or [])

    e2e_plugin.pytest_configure(config(end_to_end=True, software=True))
    e2e_plugin.pytest_configure(config(end_to_end=True))

    assert seen == [True, False]


def test_the_lab_check_names_the_option_that_was_given(monkeypatch):
    monkeypatch.setattr(e2e_plugin, "prerequisites", lambda lab: ["no image"])
    with pytest.raises(pytest.UsageError, match=r"--end-to-end: no image"):
        e2e_plugin.pytest_configure(config(end_to_end=True, software=True))


def test_the_options_are_registered():
    added: list[Any] = []
    group = SimpleNamespace(addoption=lambda *args, **kwargs: added.append((args, kwargs)))
    parser: Any = SimpleNamespace(getgroup=lambda name: group)
    e2e_plugin.pytest_addoption(parser)

    by_dest = {kwargs["dest"]: args for args, kwargs in added}
    assert by_dest == {
        "end_to_end": ("--end-to-end",),
        "end_to_end_only": ("--end-to-end-only",),
        "software": ("--software",),
        "write_api_schema": ("--write-api-schema",),
    }
    assert all(kwargs["action"] == "store_true" and kwargs["default"] is False for _, kwargs in added)


# --- the lab as `proxmox check --prepare-e2e` uses it ------------------------------------------


def test_the_tool_environment_points_at_the_lab_with_the_e2e_settings(monkeypatch):
    monkeypatch.setenv("HOME", "/home/someone")
    e2e = lab.e2e_environment(
        None,
        {
            "PROXMOX_E2E_TOKEN_VALUE": "t",
            "PROXMOX_E2E_SSH_PUBKEY": "~/key.pub",
            "PROXMOX_E2E_CA_BUNDLE": "~/pve-root-ca.pem",
            "PROXMOX_E2E_SSL_FINGERPRINT": "AB:CD",
        },
    )
    # the developer's own PROXMOX_* settings never reach the tool
    e2e.values["PROXMOX_HOST"] = "the-real-node"

    environ = lab.tool_environment(e2e, LabConfig(api_port=18006, ssh_port=12206), agent="/run/agent.sock")

    assert environ == {
        "PROXMOX_HOST": "127.0.0.1:18006",
        "PROXMOX_USER": "root@pam",
        "PROXMOX_TOKEN_NAME": "proxmox-cli",
        "PROXMOX_TOKEN_VALUE": "t",
        "PROXMOX_SSH_PORT": "12206",
        "PROXMOX_SSH_PUBKEY": "/home/someone/key.pub",
        "PROXMOX_CA_BUNDLE": "/home/someone/pve-root-ca.pem",
        "PROXMOX_SSL_FINGERPRINT": "AB:CD",
        "SSH_AUTH_SOCK": "/run/agent.sock",
    }


def test_the_tool_environment_takes_the_user_and_token_name_and_skips_what_is_not_set():
    e2e = lab.e2e_environment(
        None,
        {
            "PROXMOX_E2E_TOKEN_VALUE": "t",
            "PROXMOX_E2E_USER": "me@pam",
            "PROXMOX_E2E_CA_BUNDLE": "/ca.pem",
            "PROXMOX_E2E_SSL_FINGERPRINT": "00" * 32,
        },
    )
    e2e.values["PROXMOX_E2E_TOKEN_NAME"] = "ci"

    environ = lab.tool_environment(e2e, LabConfig(), agent=None)

    assert environ["PROXMOX_USER"] == "me@pam" and environ["PROXMOX_TOKEN_NAME"] == "ci"
    assert "PROXMOX_SSH_PUBKEY" not in environ and "SSH_AUTH_SOCK" not in environ


def test_the_tool_environment_needs_the_lab_token():
    with pytest.raises(ConfigError, match="PROXMOX_E2E_TOKEN_VALUE"):
        lab.tool_environment(lab.e2e_environment(None, {}), LabConfig(), agent=None)


@pytest.mark.parametrize(
    ("settings", "missing"),
    [
        ({}, "PROXMOX_E2E_CA_BUNDLE and PROXMOX_E2E_SSL_FINGERPRINT"),
        ({"PROXMOX_E2E_CA_BUNDLE": "/ca.pem"}, "PROXMOX_E2E_SSL_FINGERPRINT"),
        ({"PROXMOX_E2E_SSL_FINGERPRINT": "00" * 32}, "PROXMOX_E2E_CA_BUNDLE"),
    ],
)
def test_the_lab_certificate_needs_its_ca_bundle_and_its_fingerprint(settings, missing):
    with pytest.raises(ConfigError, match=missing):
        lab.tls_environment(lab.e2e_environment(None, settings))


def test_the_lab_certificate_is_checked_with_both(monkeypatch):
    monkeypatch.setenv("HOME", "/home/someone")
    e2e = lab.e2e_environment(
        None, {"PROXMOX_E2E_CA_BUNDLE": "~/pve-root-ca.pem", "PROXMOX_E2E_SSL_FINGERPRINT": "00" * 32}
    )

    assert lab.tls_environment(e2e) == {
        "PROXMOX_CA_BUNDLE": "/home/someone/pve-root-ca.pem",
        "PROXMOX_SSL_FINGERPRINT": "00" * 32,
    }


def test_the_lab_is_listening_once_the_api_and_the_ssh_port_answer():
    answers = iter([0, 401])
    listening = iter([False, True])
    vm, clock, _, _ = make_vm(api=lambda port: next(answers))
    vm.ssh_listening = lambda port: next(listening)
    vm.start()

    vm.wait_until_listening()

    assert clock.slept == [2, 2]  # once for the API, twice for SSH
    shutil.rmtree(vm.workdir)


def test_a_port_is_open_when_something_accepts_connections(monkeypatch):
    calls = []

    def connect(address, timeout):
        calls.append(address)
        if len(calls) == 2:
            raise ConnectionRefusedError
        return contextlib.nullcontext()

    monkeypatch.setattr(lab.socket, "create_connection", connect)

    assert lab.ssh_port_open(2206) is True
    assert lab.ssh_port_open(2206) is False
    assert calls == [("127.0.0.1", 2206), ("127.0.0.1", 2206)]


def test_prerequisites_without_ssh_keyscan_for_the_check(tmp_path):
    image = tmp_path / "pve.qcow2"
    image.write_text("x")
    kvm = tmp_path / "kvm"
    kvm.write_text("")
    only_qemu = {"qemu-system-x86_64": "/usr/bin/q"}

    assert lab.prerequisites(LabConfig(image=image), which=only_qemu.get, kvm=kvm, keyscan=False) == []
    assert lab.prerequisites(LabConfig(image=image), which=only_qemu.get, kvm=kvm) == ["ssh-keyscan is not installed"]


# --- the vCPUs of the E2E test VMs ------------------------------------------------------------


@pytest.mark.parametrize(
    ("host_cpus", "vcpus"),
    [
        (2, 2),  # 2 / 2 - 2 = -1: two vCPUs
        (4, 2),  # 0: two vCPUs
        (5, 4),  # 0.5: at least four
        (6, 4),  # 1: at least four
        (8, 4),  # 2: at least four
        (10, 4),  # 3: at least four
        (12, 4),  # 4
        (16, 6),  # 6
        (32, 14),  # 14
    ],
)
def test_the_vms_get_half_the_cpus_less_two_with_a_floor_of_four(host_cpus, vcpus):
    assert vm_vcpus(host_cpus) == vcpus


def test_a_system_with_one_cpu_cannot_run_the_e2e_vms():
    with pytest.raises(RuntimeError, match=r"at least 2 vCPUs.*1 CPU"):
        vm_vcpus(1)
