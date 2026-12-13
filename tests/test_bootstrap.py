import time
from typing import cast

import pytest
import requests
from proxmoxer import ResourceException

from fake_pve import FakeApi, FakeShell, alma_responses, forbidden
from proxmox import snapshot as snapshot_module
from proxmox import workflow
from proxmox.apply import ApplyError
from proxmox.bootstrap import (
    BOOT,
    CHROOT,
    ENTER_POLL_INTERVAL,
    ENTER_TIMEOUT,
    LOCAL_TIMEOUT_MARGIN,
    SCRIPT_TIMEOUT,
    InternetCheck,
    ResumePoint,
    bootstrap_ct,
    find_resume_point,
    internet_check,
    mounted_root,
    nspawn_command,
    pct_exec_command,
    script_timeout,
)
from proxmox.config import ConfigError, Settings
from proxmox.ct_state import Guest
from proxmox.report import Reporter
from proxmox.snapshot import Snapshots
from proxmox.ssh import STDIN_SCRIPT, ShellError
from proxmox.tasks import Timing

NO_SLEEP = Timing(sleep=lambda seconds: None)

CT = "nodes/pve/lxc/100"
MOUNT_OUTPUT = "mounted CT 100 in '/var/lib/lxc/100/rootfs'\n"


def guest(status="stopped"):
    return Guest(vmid=100, name="alma", node="pve", kind="lxc", status=status)


class Events:
    """One log of everything the API and the node's shell are asked to do, in order."""

    def __init__(self) -> None:
        self.log: list[str] = []


class Shell(FakeShell):
    """Stands in for NodeShell: answers by command prefix, records the commands.

    A script arrives on stdin; ``commands`` shows it in place of the command's last argument
    (which is always ``STDIN_SCRIPT`` then, see ``argv``), so tests can tell the scripts apart.
    Answers for scripts are keyed by the script. Output goes to ``on_output`` line by line.
    """

    def __init__(
        self, events: Events, answers=None, enter_after: int = 0, conf: str | Exception = "arch: amd64\n"
    ) -> None:
        super().__init__()
        self.events = events
        self.answers = answers or {}
        self.enter_failures = enter_after  # `pct exec ... true` fails this many times first
        self.conf = conf  # the CT's config file (read for its lxc.idmap lines)
        self.commands: list[list[str]] = []
        self.argv: list[list[str]] = []
        self.timeouts: list[float | None] = []
        self.limits: list[list[str]] = []  # the node's ``timeout`` in front of a script

    def read_ct_config(self, node, vmid):
        self.events.log.append("shell: read config")
        if isinstance(self.conf, Exception):
            raise self.conf
        return self.conf

    def run(self, command, *, stdin=None, timeout=None, on_output=None):
        script = None if stdin is None else stdin.decode()
        if script is not None:
            assert command[-1] == STDIN_SCRIPT, command
        self.argv.append(command)
        if command[:3] == [
            "timeout",
            "-k",
            "10",
        ]:  # the node's limit on a script: recorded apart, the rest is what runs
            self.limits.append(command[:4])
            command = command[4:]
        self.timeouts.append(timeout)
        self.commands.append(command if script is None else [*command[:-1], script])
        self.events.log.append(f"shell: {' '.join(command[:2])}")
        result = self._answer(command, script)
        if isinstance(result, Exception):
            raise result
        if on_output is not None:
            for line in (result[0] + result[1]).split("\n")[:-1]:  # like NodeShell: at newlines only
                on_output(line)
        return result

    def _answer(self, command, script):
        if command[:2] == ["pct", "mount"]:
            return self.answers.get("mount", (MOUNT_OUTPUT, "", 0))
        if command[:2] == ["pct", "unmount"]:
            return self.answers.get("unmount", ("", "", 0))
        if command[0] == "systemd-nspawn":
            return self.answers.get(script, self.answers.get("nspawn", ("out\n", "", 0)))
        if command == ["pct", "exec", "100", "--", "true"]:
            if self.enter_failures > 0:
                self.enter_failures -= 1
                return "", "container 100 not running\n", 255
            return "", "", 0
        if command[:2] == ["pct", "exec"]:
            return self.answers.get(script, self.answers.get("exec", ("done\n", "", 0)))
        raise AssertionError(f"unexpected command {' '.join(command[:3])}")


def node(events, *, status="stopped", unprivileged=1):
    responses = alma_responses()
    responses["cluster/resources"][0]["status"] = status
    responses[f"{CT}/config"] = {"unprivileged": unprivileged, "hostname": "alma"}
    responses[f"POST {CT}/status/start"] = None
    responses[f"POST {CT}/status/shutdown"] = None
    responses[f"{CT}/status/current"] = lambda **_: {"status": responses["cluster/resources"][0]["status"]}

    def written(method, path, params):
        events.log.append(f"api: {method} {path.removeprefix(CT + '/')}")
        if path.endswith("/status/shutdown"):
            responses["cluster/resources"][0]["status"] = "stopped"
        if path.endswith("/status/start"):
            responses["cluster/resources"][0]["status"] = "running"

    return responses, FakeApi(responses, on_write=written)


class Clock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def run(
    block, *, shell=None, status="stopped", unprivileged=1, enter_after=0, answers=None, clock=None, snapshot=False
):
    events = Events()
    _responses, api = node(events, status=status, unprivileged=unprivileged)
    shell = shell or Shell(events, answers, enter_after)
    clock = clock or Clock()
    messages: list[str] = []
    timing = Timing(sleep=clock.sleep, monotonic=clock.monotonic)
    snapshots = None
    if snapshot:
        snapshots = Snapshots(api, progress=messages.append, timing=timing, clock=lambda: 1_800_000_000.0)
        snapshots.bind("pve", 100)
    bootstrap_ct(api, shell, guest(status), block, progress=messages.append, timing=timing, snapshots=snapshots)
    return events, shell, messages, api


# --- the pieces ---------------------------------------------------------------------------


def test_nspawn_runs_the_script_from_stdin_not_boot():
    command = nspawn_command("/mnt/ct", private_users=None)
    assert command == [
        "systemd-nspawn",
        "--quiet",
        "--register=no",
        "--pipe",
        "-D",
        "/mnt/ct",
        "/bin/sh",
        "-e",
        "-c",
        STDIN_SCRIPT,
    ]
    assert "-b" not in command and "--boot" not in command


def test_nspawn_for_an_unprivileged_ct_uses_its_id_range_and_changes_no_owner():
    command = nspawn_command("/mnt/ct", private_users=(200000, 65536))
    assert "--private-users=200000:65536" in command
    assert "--private-users-ownership=off" in command
    assert command[-4:] == ["/bin/sh", "-e", "-c", STDIN_SCRIPT]


def test_pct_exec_command():
    assert pct_exec_command(100) == ["pct", "exec", "100", "--", "/bin/sh", "-e", "-c", STDIN_SCRIPT]


def test_the_mount_point_is_read_from_the_output_or_guessed(caplog):
    assert mounted_root("mounted CT 7 in '/mnt/x y/rootfs'", 7) == "/mnt/x y/rootfs"
    assert caplog.text == ""
    assert mounted_root("oops", 7) == "/var/lib/lxc/7/rootfs"
    assert "pct mount 7 did not say where it mounted the CT ('oops'); assuming /var/lib/lxc/7/rootfs" in caplog.text


def test_the_script_timeout_defaults_and_is_checked_again():
    assert script_timeout({}) == SCRIPT_TIMEOUT == 1800
    assert script_timeout({"timeout": 60}) == 60
    for bad in (0, -1, True, "60", 86401):
        with pytest.raises(ConfigError, match="bootstrap: timeout must be 1 - 86400 seconds"):
            script_timeout({"timeout": bad})


# --- the flow -----------------------------------------------------------------------------


def test_initial_scripts_run_in_the_mounted_rootfs_then_the_ct_starts_then_boot_scripts_run():
    events, shell, messages, _api = run({"chroot": ["echo one", "echo two"], "boot": ["systemctl enable x"]})

    assert events.log == [
        "shell: read config",  # its lxc.idmap lines, for the user namespace
        "shell: pct mount",
        "shell: systemd-nspawn --quiet",
        "shell: systemd-nspawn --quiet",
        "shell: pct unmount",
        "api: POST status/start",
        "shell: pct exec",  # getting in
        "shell: pct exec",  # the script
    ]
    nspawns = [c for c in shell.commands if c[0] == "systemd-nspawn"]
    assert [c[-1] for c in nspawns] == ["echo one", "echo two"]
    assert all("/var/lib/lxc/100/rootfs" in c and "--private-users=100000:65536" in c for c in nspawns)
    assert shell.argv[-1] == ["timeout", "-k", "10", "1800", *pct_exec_command(100)]
    assert shell.commands[-1][-1] == "systemctl enable x"
    assert "Bootstrapping CT 100 - alma ..." in messages
    scripts = [timeout for command, timeout in zip(shell.commands, shell.timeouts, strict=True) if command[0] != "pct"]
    assert scripts == [SCRIPT_TIMEOUT + LOCAL_TIMEOUT_MARGIN, SCRIPT_TIMEOUT + LOCAL_TIMEOUT_MARGIN]


def test_scripts_never_travel_as_arguments():
    _, shell, _, _ = run({"chroot": ["secret-step"], "boot": ["another-step"]})
    assert not any("step" in argument for command in shell.argv for argument in command)


def test_the_block_sets_how_long_a_script_may_run():
    _, shell, _, _ = run({"chroot": ["a"], "boot": ["b"], "timeout": 60})
    assert [
        timeout for command, timeout in zip(shell.argv, shell.timeouts, strict=True) if command[-1] == STDIN_SCRIPT
    ] == [60 + LOCAL_TIMEOUT_MARGIN, 60 + LOCAL_TIMEOUT_MARGIN]  # the node's limit is 60 seconds, the tool's 90


def test_a_script_that_runs_too_long_is_an_error():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {"slow": ShellError("`pct exec ...` did not finish within 60 seconds; it was abandoned")})
    with pytest.raises(ApplyError, match=r"bootstrap boot script 1: .*did not finish within 60 seconds"):
        bootstrap_ct(api, shell, guest(), {"boot": ["slow"]}, progress=print)


def test_a_custom_id_map_of_the_ct_is_used_for_nspawn():
    events = Events()
    _, api = node(events)
    shell = Shell(events, conf="arch: amd64\nlxc.idmap: u 0 200000 65536\nlxc.idmap: g 0 200000 65536\n")
    bootstrap_ct(api, shell, guest(), {"chroot": ["a"]}, progress=print)
    (nspawn,) = [c for c in shell.commands if c[0] == "systemd-nspawn"]
    assert "--private-users=200000:65536" in nspawn


def test_an_id_map_nspawn_cannot_express_is_an_error_before_anything_is_mounted():
    events = Events()
    _, api = node(events)
    shell = Shell(events, conf="lxc.idmap: u 0 100000 1000\nlxc.idmap: u 1000 1000 1\nlxc.idmap: g 0 100000 65536\n")
    with pytest.raises(ApplyError, match="CT 100 has its own ID map"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["a"]}, progress=print)
    assert "shell: pct mount" not in events.log


def test_a_config_file_that_cannot_be_read_over_ssh_is_an_error():
    events = Events()
    _, api = node(events)
    shell = Shell(events, conf=ShellError("cannot read /etc/pve/nodes/pve/lxc/100.conf"))
    with pytest.raises(ApplyError, match=r"cannot read /etc/pve/nodes/pve/lxc/100\.conf"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["a"]}, progress=print)


def test_a_privileged_ct_gets_no_user_namespace():
    events, shell, _, _ = run({"chroot": ["true"]}, unprivileged=0)
    (nspawn,) = [c for c in shell.commands if c[0] == "systemd-nspawn"]
    assert not any(arg.startswith("--private-users") for arg in nspawn)
    assert "shell: read config" not in events.log  # a privileged CT has no ID map to read


def test_a_running_ct_is_shut_down_before_its_initial_scripts():
    events, _, messages, _ = run({"chroot": ["true"]}, status="running")

    assert events.log[:4] == [
        "api: POST status/shutdown",
        "shell: read config",
        "shell: pct mount",
        "shell: systemd-nspawn --quiet",
    ]
    assert any("stopping it for the bootstrap (chroot) scripts" in m for m in messages)


def test_without_initial_scripts_nothing_is_mounted_or_stopped():
    events, shell, _, _ = run({"boot": ["true"]}, status="running")
    assert not any(c[0] == "systemd-nspawn" or c[:2] == ["pct", "mount"] for c in shell.commands)
    assert not any("shutdown" in e for e in events.log)


def test_the_ct_is_started_even_without_scripts():
    events, shell, messages, _ = run({"chroot": [], "boot": []})
    assert events.log == ["api: POST status/start"]
    assert shell.commands == []
    assert not any("Bootstrapping" in m for m in messages)


def test_a_running_ct_without_initial_scripts_is_left_running():
    events, _, messages, _ = run({}, status="running")
    assert events.log == []
    assert "CT 100 - alma is already running." in messages


def test_pct_exec_is_retried_until_it_gets_in_without_looking_at_the_network():
    _events, shell, messages, api = run({"boot": ["true"]}, enter_after=3)

    assert shell.argv.count(["pct", "exec", "100", "--", "true"]) == 4  # 3 failures, then in
    assert shell.commands[-1][-1] == "true"  # the boot script
    assert messages.index("Bootstrapping CT 100 - alma ...") > messages.index("CT 100 - alma is running.")
    requested = [path for _, path, _ in api.requests]
    assert not any("interfaces" in path for path in requested)  # no address or internet check


def test_pct_exec_that_never_gets_in_is_an_error():
    clock = Clock()
    with pytest.raises(
        ApplyError, match=r"pct exec cannot get into CT 100 after 120 seconds: container 100 not running"
    ):
        run({"boot": ["true"]}, enter_after=10**6, clock=clock)
    assert clock.now >= ENTER_TIMEOUT
    assert set(clock.sleeps) == {ENTER_POLL_INTERVAL}


def test_a_failing_enter_without_a_message():
    class Silent(Shell):
        def run(self, command, **options):
            if command[:2] == ["pct", "exec"]:
                return "", "", 1
            return super().run(command, **options)

    events = Events()
    _, api = node(events)
    with pytest.raises(ApplyError, match="exit status 1"):
        bootstrap_ct(
            api,
            Silent(events),
            guest(),
            {"boot": ["x"]},
            progress=print,
            enter_timeout=0,
            timing=Timing(sleep=lambda s: None),
        )


def test_a_failing_initial_script_stops_everything_but_still_unmounts():
    with pytest.raises(ApplyError, match="bootstrap chroot script 2 failed with exit status 3"):
        events = Events()
        _, api = node(events)
        shell = Shell(events, {"bad": ("", "boom\n", 3)})
        bootstrap_ct(api, shell, guest(), {"chroot": ["good", "bad", "never"], "boot": ["x"]}, progress=print)
    assert events.log[-1] == "shell: pct unmount"
    assert not any(c[-1] == "never" for c in shell.commands)
    assert "api: POST status/start" not in events.log


def test_a_failing_boot_script_is_an_error():
    with pytest.raises(ApplyError, match="bootstrap boot script 2 failed with exit status 1"):
        events = Events()
        _, api = node(events)
        shell = Shell(events, {"bad": ("", "", 1)})
        bootstrap_ct(api, shell, guest(), {"boot": ["good", "bad", "never"]}, progress=print)
    assert not any(c[-1] == "never" for c in shell.commands)


def test_the_output_of_the_scripts_is_shown_as_it_comes(capsys):
    _, _, messages, _ = run(
        {"chroot": ["a"], "boot": ["b"]},
        answers={"nspawn": ("from nspawn\n", "err line\n", 0), "exec": ("from exec\n", "", 0)},
    )
    assert capsys.readouterr().out == ""  # nothing is printed behind the caller's back
    assert "  | from nspawn" in messages and "  | err line" in messages and "  | from exec" in messages


def test_script_output_can_go_elsewhere_and_cannot_drive_the_terminal():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {"b": ("10%\r50%\r100%\n\x1b]0;owned\x07title\n", "", 0)})
    lines: list[str] = []
    messages: list[str] = []
    bootstrap_ct(api, shell, guest(), {"boot": ["b"]}, progress=messages.append, output=lines.append)
    assert lines == ["  | 100%", "  | \\x1b]0;owned\\x07title"]
    assert not any(m.startswith("  |") for m in messages)


def test_a_failed_mount_is_an_error_and_nothing_is_unmounted():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {"mount": ("", "CT is locked\n", 1)})
    with pytest.raises(ApplyError, match="pct mount 100 failed: CT is locked"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["a"]}, progress=print)
    assert "shell: pct unmount" not in events.log


def test_a_failed_unmount_after_good_scripts_is_an_error_and_the_CT_is_not_started():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {"unmount": ("", "busy\n", 1)})
    with pytest.raises(ApplyError, match="pct unmount 100 failed: busy; the CT stays mounted and locked"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["a"]}, progress=print)
    assert "api: POST status/start" not in events.log


def test_an_unmount_that_cannot_reach_the_node_does_not_hide_the_failed_script(caplog):
    events = Events()
    _, api = node(events)
    shell = Shell(events, {"bad": ("", "", 3), "unmount": ShellError("SSH to root@pve:22 failed: gone")})
    with pytest.raises(ApplyError, match="chroot script 1 failed with exit status 3"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["bad"]}, progress=print)
    assert "pct unmount 100 failed: SSH to root@pve:22 failed: gone" in caplog.text


@pytest.mark.parametrize("error", [forbidden(), requests.ConnectionError("reset"), {"unprivileged": "x"}])
def test_an_unreadable_config_is_an_error(error):
    events = Events()
    responses, api = node(events)
    responses[f"{CT}/config"] = error
    with pytest.raises(ApplyError, match="cannot read the config of CT 100"):
        bootstrap_ct(api, Shell(events), guest(), {"chroot": ["a"]}, progress=print)


def test_a_ct_that_vanished_is_an_error():
    events = Events()
    responses, api = node(events, status="running")
    responses["cluster/resources"] = []
    with pytest.raises(ApplyError, match="CT 100 no longer exists"):
        bootstrap_ct(api, Shell(events), guest("running"), {"chroot": ["a"]}, progress=print)


def test_bootstrap_needs_the_ssh_login_to_the_node():
    events = Events()
    _, api = node(events)
    with pytest.raises(ConfigError, match="set PROXMOX_SSH_PUBKEY"):
        bootstrap_ct(api, None, guest(), {"boot": ["a"]}, progress=print)
    assert api.requests == []


# --- the internet check -------------------------------------------------------------------


class PingShell(Shell):
    """A Shell whose `ping` (run as `timeout 30 pct exec ... ping ...`) fails `failures` times first."""

    def __init__(self, events, failures=0):
        super().__init__(events)
        self.ping_failures = failures
        self.pings = 0

    def run(self, command, **options):
        if command[0] != "timeout" or command[1] == "-k":  # not the ping: a script's limit (see `Shell`)
            return super().run(command, **options)
        self.commands.append(command)
        self.events.log.append("shell: ping")
        self.pings += 1
        if self.ping_failures > 0:
            self.ping_failures -= 1
            return "", "ping: connect: Network is unreachable\n", 2
        return "", "", 0


def run_with_internet(internet, *, failures=0, confirm=None, block=None):
    events = Events()
    _, api = node(events)
    shell = PingShell(events, failures)
    clock = Clock()
    messages: list[str] = []
    asked: list[str] = []

    def confirm_offline(problem):
        asked.append(problem)
        return confirm

    try:
        bootstrap_ct(
            api,
            shell,
            guest(),
            block or {"boot": ["echo hi"]},
            progress=messages.append,
            internet=internet,
            confirm_offline=confirm_offline if confirm is not None else None,
            timing=Timing(sleep=clock.sleep, monotonic=clock.monotonic),
        )
    finally:
        run_with_internet.last = (events, shell, clock, messages, asked)
    return run_with_internet.last


def test_the_settings_default_to_no_check():
    assert internet_check({}) == InternetCheck(check=False, host="google.com", timeout=300)
    assert internet_check({"internet": {}}) == InternetCheck(False, "google.com", 300)


def test_the_settings_come_from_the_block_and_the_command_line_wins():
    block = {"internet": {"check": True, "host": "a.example", "timeout": 9}}
    assert internet_check(block) == InternetCheck(True, "a.example", 9)
    assert internet_check(block, check=False, host="b.example") == InternetCheck(False, "b.example", 9)
    assert internet_check({}, check=True) == InternetCheck(True, "google.com", 300)


@pytest.mark.parametrize(
    ("internet", "message"),
    [
        ({"check": "yes"}, "check must be true or false"),
        ({"host": "-f"}, "host must be a host name or address"),
        ({"host": 3}, "host must be a host name or address"),
        ({"timeout": -1}, "timeout must be a number of seconds"),
        ({"timeout": True}, "timeout must be a number of seconds"),
        ({"timeout": "5"}, "timeout must be a number of seconds"),
    ],
)
def test_settings_from_an_edited_plan_are_checked_again(internet, message):
    with pytest.raises(ConfigError, match=message):
        internet_check({"internet": internet})


def test_without_a_check_nothing_is_pinged():
    _, shell, _, _, _ = run_with_internet(None)
    assert not any(c[0] == "timeout" for c in shell.commands)
    _, shell, _, _, _ = run_with_internet(InternetCheck(check=False))
    assert not any(c[0] == "timeout" for c in shell.commands)


def test_the_ct_has_to_ping_before_the_boot_scripts_run():
    events, shell, _, messages, _ = run_with_internet(InternetCheck(True, "example.org", 60))

    assert events.log[-3:] == ["shell: pct exec", "shell: ping", "shell: pct exec"]
    ping = next(c for c in shell.commands if c[0] == "timeout")
    assert ping[-4:] == ["ping", "-c", "3", "example.org"]
    assert shell.commands[-1][-1] == "echo hi"
    assert "CT 100 - alma can reach example.org" in messages


def test_the_ping_is_repeated_until_it_works():
    _, shell, clock, messages, asked = run_with_internet(InternetCheck(True, "example.org", 60), failures=3)

    assert shell.pings == 4
    assert clock.sleeps == [2.0, 2.0, 2.0]
    assert asked == []
    reasons = [m for m in messages if m.startswith("Waiting for internet access")]
    assert len(reasons) == 1  # the same reason is only said once
    assert "ping example.org failed (ping: connect: Network is unreachable)" in reasons[0]
    assert shell.commands[-1][-1] == "echo hi"


def test_a_timeout_without_a_way_to_ask_is_an_error_and_no_script_runs():
    with pytest.raises(ApplyError, match=r"CT 100 - alma has no internet access after 5 seconds: .*did not run"):
        run_with_internet(InternetCheck(True, "example.org", 5), failures=10**6)
    _, shell, clock, _, _ = run_with_internet.last
    assert clock.now == 5  # the last wait is cut short by the deadline
    assert not any(c[-1] == "echo hi" for c in shell.commands)


def test_a_timeout_of_zero_looks_once():
    with pytest.raises(ApplyError, match="after 0 seconds"):
        run_with_internet(InternetCheck(True, "example.org", 0), failures=10**6)
    _, shell, clock, _, _ = run_with_internet.last
    assert shell.pings == 1 and clock.sleeps == []


def test_the_user_can_run_the_scripts_without_internet(caplog):
    _, shell, _, _, asked = run_with_internet(InternetCheck(True, "example.org", 0), failures=10**6, confirm=True)

    assert len(asked) == 1 and "no internet access yet: ping example.org failed" in asked[0]
    assert "running the boot scripts without internet access" in caplog.text
    assert shell.commands[-1][-1] == "echo hi"


def test_the_user_can_say_no():
    with pytest.raises(ApplyError, match="the boot scripts did not run"):
        run_with_internet(InternetCheck(True, "example.org", 0), failures=10**6, confirm=False)
    _, shell, _, _, asked = run_with_internet.last
    assert len(asked) == 1
    assert not any(c[-1] == "echo hi" for c in shell.commands)


def test_no_boot_scripts_means_no_check():
    _, shell, _, _, _ = run_with_internet(
        InternetCheck(True, "example.org", 0), failures=10**6, block={"chroot": ["a"]}
    )
    assert shell.pings == 0


# --- variables ---------------------------------------------------------------------------------


def test_variables_are_filled_in_by_python_before_the_shell_sees_the_script():
    block = {
        "variables": {"PORT": "22", "NAME": "a b"},
        "chroot": ["echo {{PORT}}"],
        "boot": ["echo '{{ NAME }}' \\{{ PORT }}"],
    }
    _, shell, _, _ = run(block)
    scripts = [command[-1] for command in shell.commands if command[0] != "pct"] + [shell.commands[-1][-1]]
    assert "echo 22" in scripts
    assert "echo 'a b' {{ PORT }}" in scripts
    assert not any("export" in script for script in scripts)


def test_an_undefined_variable_stops_before_anything_runs():
    with pytest.raises(ConfigError, match=r"boot #1 uses \{\{ MISSING \}\}"):
        run({"variables": {"A": "1"}, "chroot": ["true"], "boot": ["{{ MISSING }}"]})


def test_invalid_variables_in_a_block_are_rejected():
    with pytest.raises(ConfigError, match="variables must be a map"):
        run({"variables": ["A=1"], "boot": ["true"]})


def test_every_script_gets_a_snapshot_that_says_which_script_it_is_before():
    _events, _shell, messages, api = run({"chroot": ["a", "b"], "boot": ["c"]}, snapshot=True)

    taken = [
        params["description"]
        for method, path, params in api.requests
        if method == "POST" and path.endswith("/snapshot")
    ]
    assert taken == [
        "proxmox-cli: before bootstrap script 1/2",
        "proxmox-cli: before bootstrap script 2/2",
        "proxmox-cli: before bootstrap boot script 1/1",
    ]
    running = messages.index("Running chroot script 1/2 in /var/lib/lxc/100/rootfs (systemd-nspawn, not booted) ...")
    assert messages[running + 1].startswith("--> snapshot: proxmox-") and messages[running + 1].endswith(
        ", proxmox-cli: before bootstrap script 1/2"
    )


def test_a_snapshot_is_never_taken_or_removed_while_the_ct_is_mounted(
    fixed_run_suffix,
):
    events, _shell, messages, _api = run({"chroot": ["a", "b"]}, snapshot=True)

    mounted = False
    for entry in events.log:
        if entry == "shell: pct mount":
            mounted = True
        elif entry == "shell: pct unmount":
            mounted = False
        elif "snapshot" in entry:
            assert not mounted, f"{entry} while the CT was mounted: Proxmox says `CT is locked (mounted)`"
    assert [e for e in events.log if e.startswith("api:")][:4] == [
        "api: POST snapshot",
        f"api: DELETE snapshot/{_snapshot_name(events.log)}",
        "api: POST snapshot",
        "api: DELETE snapshot/" + _snapshot_name(events.log, 1),
    ]
    assert events.log.count("shell: pct mount") == 3  # one to learn where the CT is mounted, one per script
    assert any("Running chroot script 2/2 in /var/lib/lxc/100/rootfs" in m for m in messages)


def _snapshot_name(log, index=0):
    return f"proxmox-{time.strftime('%Y%m%d-%H%M%S', time.gmtime(1_800_000_000.0))}-abcdef-{index + 1}"


@pytest.fixture
def fixed_run_suffix(monkeypatch):
    monkeypatch.setattr(snapshot_module.secrets, "token_hex", lambda nbytes: "abcdef")


def test_a_failing_script_with_snapshots_unmounts_and_keeps_the_snapshot():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {"bad": ("", "boom\n", 3)})
    snapshots = Snapshots(api, progress=print, timing=NO_SLEEP, clock=lambda: 1_800_000_000.0)
    snapshots.bind("pve", 100)

    with pytest.raises(ApplyError, match="bootstrap chroot script 1 failed"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["bad"]}, progress=print, snapshots=snapshots)

    assert events.log[-1] == "shell: pct unmount"
    assert len(snapshots.kept) == 1


# --- resuming a failed bootstrap --------------------------------------------------------------

SNAP = f"{CT}/snapshot"


def listed(*descriptions, node_responses=None):
    """The snapshot list of a CT that has these snapshots (oldest first), and ``current``."""
    entries = [
        {"name": f"proxmox-{index}", "description": description, "snaptime": 100 + index}
        for index, description in enumerate(descriptions, start=1)
    ]
    return [*entries, {"name": "current", "description": "You are here!"}]


def snapshots_of(*descriptions):
    api = FakeApi({SNAP: listed(*descriptions)})
    snapshots = Snapshots(api, progress=print, timing=NO_SLEEP)
    snapshots.bind("pve", 100)
    return snapshots


def test_a_failed_bootstrap_is_found_by_the_snapshot_that_was_kept_before_its_script():
    point = find_resume_point(snapshots_of("proxmox-cli: before bootstrap script 2/3"))

    assert point == ResumePoint(CHROOT, 2, 3, ("proxmox-1",))
    assert str(point) == "chroot script 2/3"


def test_the_newest_script_snapshot_is_where_it_stopped_and_all_of_them_are_remembered():
    point = find_resume_point(
        snapshots_of(
            "proxmox-cli: before bootstrap script 1/2",
            "something the user wrote",
            "proxmox-cli: before bootstrap script 2/2",
            "proxmox-cli: before bootstrap boot script 1/3",
        )
    )

    assert point == ResumePoint(BOOT, 1, 3, ("proxmox-1", "proxmox-3", "proxmox-4"))


@pytest.mark.parametrize("descriptions", [[], ["a snapshot of the user"], ["proxmox-cli: before booting the CT"]])
def test_without_a_script_snapshot_there_is_nothing_to_resume(descriptions):
    assert find_resume_point(snapshots_of(*descriptions)) is None


def run_resumed(block, point, **kwargs):
    events = Events()
    _responses, api = node(events, status=kwargs.get("status", "stopped"))
    shell = Shell(events)
    bootstrap_ct(
        api, shell, guest(kwargs.get("status", "stopped")), block, progress=print, timing=NO_SLEEP, resume=point
    )
    return events, shell


def scripts_run(shell, *names):
    return [command[-1] for command in shell.commands if command[-1] in names]


def test_a_chroot_bootstrap_resumes_with_the_script_that_failed_and_goes_on_with_the_boot_scripts():
    block = {"chroot": ["a", "b", "c"], "boot": ["x", "y"]}

    _events, shell = run_resumed(block, ResumePoint(CHROOT, 2, 3, ()))

    assert scripts_run(shell, "a", "b", "c", "x", "y") == ["b", "c", "x", "y"]


def test_a_chroot_resume_with_snapshots_skips_the_scripts_before_it_too():
    events = Events()
    _responses, api = node(events)
    shell = Shell(events)
    snapshots = Snapshots(api, progress=print, timing=NO_SLEEP, clock=lambda: 1_800_000_000.0)
    snapshots.bind("pve", 100)

    bootstrap_ct(
        api,
        shell,
        guest(),
        {"chroot": ["a", "b"]},
        progress=print,
        snapshots=snapshots,
        resume=ResumePoint(CHROOT, 2, 2, ()),
    )

    assert scripts_run(shell, "a", "b") == ["b"]
    assert [params["description"] for _, _, params in api.snapshot_writes if "description" in params] == [
        "proxmox-cli: before bootstrap script 2/2"
    ]


def test_a_boot_bootstrap_resumes_without_the_chroot_scripts_at_all():
    block = {"chroot": ["a", "b"], "boot": ["x", "y", "z"]}

    events, shell = run_resumed(block, ResumePoint(BOOT, 2, 3, ()))

    assert scripts_run(shell, "a", "b", "x", "y", "z") == ["y", "z"]
    assert "shell: pct mount" not in events.log  # the CT is not mounted, and not stopped, for nothing


def test_a_bootstrap_that_changed_since_it_failed_is_not_resumed():
    block = {"boot": ["x", "y"]}

    with pytest.raises(
        ApplyError, match=r"cannot resume: the bootstrap stopped at boot script 1/3, but the block has 2 boot"
    ):
        run_resumed(block, ResumePoint(BOOT, 1, 3, ()))


class Say(Reporter):
    """A reporter that keeps what it is told (``Reporter`` writes to the terminal)."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def info(self, text):
        self.messages.append(text)


def connection(responses):
    api = FakeApi(responses)
    return workflow.Connection(cast(Settings, None), api, None), api


def resume_node(*descriptions):
    responses = alma_responses()
    responses[SNAP] = listed(*descriptions)
    return responses


def plan_for(action="update", block=None):
    from types import SimpleNamespace

    return SimpleNamespace(
        desired={"bootstrap": block or {"boot": ["x", "y"]}}, action=action, node="pve", kind="lxc", config_file="c.hcl"
    )


@pytest.fixture
def bootstrap_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(workflow, "bootstrap_ct", lambda *args, **kwargs: calls.append(kwargs))
    return calls


def test_replan_resumes_a_failed_bootstrap_and_removes_the_snapshots_of_the_failed_run(bootstrap_calls):
    responses = resume_node("proxmox-cli: before bootstrap boot script 2/2")
    node_, api = connection(responses)
    asked: list[str] = []
    options = workflow.ApplyOptions(replan=True, confirm_replan=lambda question: asked.append(question) or True)
    say = Say()

    ran = workflow.run_bootstrap(plan_for(), node_, 100, options, say)

    assert ran is True
    assert asked == ["Resume the bootstrap at boot script 2/2?"]
    assert bootstrap_calls[0]["resume"] == ResumePoint(BOOT, 2, 2, ("proxmox-1",))
    assert [(m, p.removeprefix(CT)) for m, p, _ in api.snapshot_writes] == [("DELETE", "/snapshot/proxmox-1")]
    assert "Removed snapshot proxmox-1 of the earlier run." in say.messages


def test_replan_with_force_resumes_without_asking(bootstrap_calls):
    node_, _api = connection(resume_node("proxmox-cli: before bootstrap script 1/1"))
    plan = plan_for(block={"chroot": ["a"]})

    assert workflow.run_bootstrap(plan, node_, 100, workflow.ApplyOptions(replan=True), Say()) is True

    assert bootstrap_calls[0]["resume"].phase == CHROOT


def test_a_resume_that_is_not_confirmed_runs_nothing(bootstrap_calls):
    node_, api = connection(resume_node("proxmox-cli: before bootstrap boot script 1/2"))
    options = workflow.ApplyOptions(replan=True, confirm_replan=lambda question: False)

    with pytest.raises(ApplyError, match="not confirmed; the bootstrap was not resumed"):
        workflow.run_bootstrap(plan_for(), node_, 100, options, Say())

    assert bootstrap_calls == [] and api.snapshot_writes == []


def test_replan_without_a_failed_bootstrap_says_so_and_runs_nothing(bootstrap_calls):
    node_, _api = connection(resume_node())
    say = Say()

    ran = workflow.run_bootstrap(plan_for(), node_, 100, workflow.ApplyOptions(replan=True), say)

    assert ran is False and bootstrap_calls == []
    assert any("no failed bootstrap to resume" in message for message in say.messages)


def test_an_existing_ct_is_not_bootstrapped_without_bootstrap_or_replan(bootstrap_calls):
    node_, _api = connection(resume_node("proxmox-cli: before bootstrap boot script 1/2"))
    say = Say()

    assert workflow.run_bootstrap(plan_for(), node_, 100, workflow.ApplyOptions(), say) is False

    assert bootstrap_calls == []
    assert "--replan resumes one that failed" in say.messages[0]


def test_bootstrap_runs_everything_even_with_replan(bootstrap_calls):
    node_, _api = connection(resume_node("proxmox-cli: before bootstrap boot script 2/2"))

    options = workflow.ApplyOptions(replan=True, bootstrap=True)
    workflow.run_bootstrap(plan_for(), node_, 100, options, Say())

    assert bootstrap_calls[0]["resume"] is None


def test_a_new_ct_is_bootstrapped_from_the_start_whatever_snapshots_it_has(bootstrap_calls):
    node_, _api = connection(resume_node("proxmox-cli: before bootstrap boot script 2/2"))

    workflow.run_bootstrap(plan_for("create"), node_, 100, workflow.ApplyOptions(replan=True), Say())

    assert bootstrap_calls[0]["resume"] is None


def test_the_earlier_snapshots_that_cannot_be_removed_are_a_warning(caplog):
    api = FakeApi({f"DELETE {SNAP}/proxmox-1": ResourceException(500, "E", "busy")})
    snapshots = Snapshots(api, progress=print, timing=NO_SLEEP)
    snapshots.bind("pve", 100)

    snapshots.remove_earlier(("proxmox-1",))

    assert "the snapshot proxmox-1 of CT 100 stays (remove it yourself)" in caplog.text


def test_each_script_runs_under_the_node_s_timeout_and_the_tool_waits_a_little_longer():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {})
    bootstrap_ct(api, shell, guest(), {"chroot": ["a"], "boot": ["b"]}, progress=print)

    assert shell.limits == [["timeout", "-k", "10", "1800"], ["timeout", "-k", "10", "1800"]]
    nspawn = [t for c, t in zip(shell.commands, shell.timeouts, strict=True) if c[0] == "systemd-nspawn"]
    assert nspawn == [1830]  # the tool gives up 30 seconds after the node stopped the script


def test_a_script_the_node_stopped_is_reported_as_such_and_the_CT_is_still_unmounted():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {"bad": ("", "", 124)})
    with pytest.raises(ApplyError, match="chroot script 1 ran longer than 1800 seconds and was stopped on the node"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["bad"]}, progress=print)
    assert events.log[-1] == "shell: pct unmount"


def test_a_script_timeout_is_rounded_up_for_the_node():
    events = Events()
    _, api = node(events)
    shell = Shell(events, {})
    bootstrap_ct(api, shell, guest(), {"boot": ["b"], "timeout": 1.5}, progress=print)
    assert shell.limits == [["timeout", "-k", "10", "2"]]


def test_the_scripts_are_refused_before_anything_is_mounted_when_the_login_reaches_another_node():
    class OtherNode(Shell):
        def ensure_node(self, node):
            raise ShellError(f"the guest is on node {node}, but the SSH login reaches node other")

    events = Events()
    _, api = node(events)
    shell = OtherNode(events)
    with pytest.raises(ShellError, match="the guest is on node pve, but the SSH login reaches node other"):
        bootstrap_ct(api, shell, guest(), {"chroot": ["a"], "boot": ["b"]}, progress=print)
    assert not any(entry.startswith("shell:") for entry in events.log)  # nothing ran on the node
