import os
import socket
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from proxmoxer import ResourceException

from fake_pve import FakeApi, forbidden
from proxmox.config import ConfigError
from proxmox.configure import (
    DATA_FLAG,
    DEFAULT_WAIT_TIMEOUT,
    DEPLOY_FILE,
    INTERNET_HOST,
    INVENTORY_FILE,
    INVENTORY_PROBE,
    INVENTORY_TIMEOUT,
    PING_TIMEOUT,
    STRIPPED_ENV,
    VIA_PCT,
    VIA_SSH,
    WAIT_INTERVAL,
    NodeLogin,
    Online,
    Target,
    _no_ssh_address,
    build_argv,
    candidate_addresses,
    check_infra_dir,
    check_internet,
    choose_connection,
    clean_env,
    configure,
    configured_addresses,
    describe_connection,
    find_ct,
    find_ssh_address,
    has_global_address,
    identity_from_hcl,
    interface_addresses,
    inventory_has_hosts,
    inventory_name,
    is_internal,
    network_interfaces,
    pct_inventory_name,
    pick_address,
    ping_command,
    run_pyinfra,
    ssh_responds,
    wait_until_online,
)
from proxmox.ct_state import Guest, PveReader
from proxmox.plan import PlanError
from proxmox.ssh import ShellError
from proxmox.tasks import Timing

CT = "nodes/pve/lxc/100"
CONFIG = f"{CT}/config"
INTERFACES = f"{CT}/interfaces"
STATE = f"{CT}/status/current"
ALMA = Guest(vmid=100, name="alma", node="pve", kind="lxc", status="running")
LO = {"name": "lo", "inet": "127.0.0.1/8", "inet6": "::1/128"}
ETH0 = {"name": "eth0", "hwaddr": "bc:24:11:00:00:01", "inet": "192.168.0.10/24"}
ETH1 = {"name": "eth1", "hwaddr": "bc:24:11:00:00:02", "inet6": "fd00::10/64"}


def resources(status: str = "running", *, vmid: int = 100, name: str = "alma") -> list[dict]:
    return [{"type": "lxc", "vmid": vmid, "name": name, "node": "pve", "status": status}]


def online_responses() -> dict:
    """CT 100 running with eth0 (IPv4) and eth1 (IPv6), both with a global address.

    There is deliberately no answer for the CT's config: the wait must not read it.
    """
    return {"cluster/resources": resources(), INTERFACES: [LO, ETH0, ETH1]}


class Clock:
    """A fake clock: ``sleep`` advances it; it records how often it was read and slept."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.reads = 0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        self.reads += 1
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def scripted(*values):
    """A FakeApi response that answers one value per call, then keeps the last one."""
    calls = iter(values)
    last = [None]

    def answer(**params):
        last[0] = next(calls, last[0])
        return last[0]

    return answer


def wait(api, *, timeout: float = 10, guest: Guest = ALMA, clock: Clock | None = None, internet=None, **options):
    clock = clock or Clock()
    messages: list[str] = []
    online = wait_until_online(
        PveReader(api),
        guest,
        timeout=timeout,
        progress=messages.append,
        timing=Timing(sleep=clock.sleep, monotonic=clock.monotonic),
        internet=internet,
        **options,
    )
    return online, messages, clock


@pytest.fixture
def infra(tmp_path: Path) -> Path:
    directory = tmp_path / "infra"
    directory.mkdir()
    (directory / DEPLOY_FILE).write_text("", encoding="utf-8")
    return directory


def write_inventory(infra: Path, text: str) -> Path:
    path = infra / INVENTORY_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# --- the infra directory ----------------------------------------------------------------


def test_check_infra_dir_returns_the_absolute_directory(infra, monkeypatch):
    monkeypatch.chdir(infra.parent)
    assert check_infra_dir(Path("infra")) == infra.resolve()
    assert check_infra_dir(Path("infra")).is_absolute()


def test_check_infra_dir_expands_the_home_directory(infra, monkeypatch):
    monkeypatch.setenv("HOME", str(infra.parent))
    assert check_infra_dir(Path("~/infra")) == infra.resolve()


def test_check_infra_dir_rejects_a_file(infra):
    with pytest.raises(ConfigError, match=r"deploy\.py is not a directory$"):
        check_infra_dir(infra / DEPLOY_FILE)


def test_check_infra_dir_rejects_a_missing_directory(tmp_path):
    with pytest.raises(ConfigError, match="is not a directory") as error:
        check_infra_dir(tmp_path / "missing")
    assert str(error.value) == f"{tmp_path / 'missing'} is not a directory"


def test_check_infra_dir_needs_a_deploy_file(infra):
    (infra / DEPLOY_FILE).unlink()
    with pytest.raises(
        ConfigError,
        match=r"no deploy\.py in",
    ) as error:
        check_infra_dir(infra)
    assert str(error.value) == f"no deploy.py in {infra.resolve()}"


def test_check_infra_dir_needs_deploy_to_be_a_file(infra):
    (infra / DEPLOY_FILE).unlink()
    (infra / DEPLOY_FILE).mkdir()
    with pytest.raises(ConfigError, match=r"no deploy.py in"):
        check_infra_dir(infra)


def test_no_ct_file_means_no_identity(infra):
    assert identity_from_hcl(infra) == (None, None)


@pytest.mark.parametrize(
    ("text", "identity"),
    [
        ("vmid = 100\n", (100, None)),
        ('hostname = "alma"\n', (None, "alma")),
        ('vmid = 100\nhostname = "alma"\n', (100, "alma")),
    ],
)
def test_identity_from_the_ct_file(infra, text, identity):
    (infra / "ct.hcl").write_text(text, encoding="utf-8")
    assert identity_from_hcl(infra) == identity


def test_an_invalid_ct_file_is_an_error(infra):
    (infra / "ct.hcl").write_text("vmid = = 1\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid HCL2"):
        identity_from_hcl(infra)


# --- which CT is meant ------------------------------------------------------------------

GUESTS = [
    {"type": "lxc", "vmid": 100, "name": "alma", "node": "pve", "status": "stopped"},
    {"type": "qemu", "vmid": 101, "name": "vm", "node": "pve", "status": "running"},
    {"type": "lxc", "vmid": 102, "name": "twin", "node": "pve", "status": "running"},
    {"type": "lxc", "vmid": 103, "name": "twin", "node": "pve2", "status": "running"},
    {"type": "qemu", "vmid": 104, "name": "alma", "node": "pve", "status": "running"},
]


def reader() -> PveReader:
    return PveReader(FakeApi({"cluster/resources": GUESTS}))


def test_find_ct_by_id_even_if_it_is_stopped():
    guest = find_ct(reader(), vmid=100, hostname=None, node=None)
    assert guest == Guest(vmid=100, name="alma", node="pve", kind="lxc", status="stopped")


def test_find_ct_by_id_wins_over_the_hostname():
    assert find_ct(reader(), vmid=102, hostname="alma", node=None).vmid == 102


def test_find_ct_rejects_the_id_of_a_vm():
    with pytest.raises(
        PlanError,
        match=r"ID 101 belongs to a virtual machine \(vm\), not a CT",
    ) as error:
        find_ct(reader(), vmid=101, hostname=None, node=None)
    assert str(error.value) == "ID 101 belongs to a virtual machine (vm), not a CT"


def test_find_ct_rejects_an_unknown_id():
    with pytest.raises(PlanError, match=r"CT 999 does not exist") as error:
        find_ct(reader(), vmid=999, hostname=None, node=None)
    assert str(error.value) == "CT 999 does not exist"


def test_find_ct_by_hostname_ignores_vms_of_the_same_name():
    assert find_ct(reader(), vmid=None, hostname="alma", node=None).vmid == 100


def test_find_ct_by_an_unknown_hostname():
    with pytest.raises(PlanError, match=r"no CT is named 'vm'") as error:
        find_ct(reader(), vmid=None, hostname="vm", node=None)
    assert str(error.value) == "no CT is named 'vm'"


def test_find_ct_by_an_ambiguous_hostname():
    with pytest.raises(
        PlanError,
        match=r"several CTs are named 'twin' \(IDs 102, 103\); use --id",
    ) as error:
        find_ct(reader(), vmid=None, hostname="twin", node=None)
    assert str(error.value) == "several CTs are named 'twin' (IDs 102, 103); use --id"


def test_find_ct_checks_the_node(tmp_path):
    with pytest.raises(PlanError, match=r"CT 103 is on node 'pve2', but") as error:
        find_ct(reader(), vmid=103, hostname=None, node="pve", hcl_path=tmp_path / "ct.hcl")
    assert str(error.value) == f"CT 103 is on node 'pve2', but {tmp_path / 'ct.hcl'} says 'pve'"
    assert find_ct(reader(), vmid=103, hostname=None, node="pve2").vmid == 103


def test_find_ct_node_mismatch_without_a_path():
    with pytest.raises(PlanError, match=r"but ct.hcl says 'pve'"):
        find_ct(reader(), vmid=103, hostname=None, node="pve")


def test_find_ct_needs_an_identity():
    with pytest.raises(ValueError, match=r"find_ct needs vmid or hostname"):
        find_ct(reader(), vmid=None, hostname=None, node=None)


# --- addresses --------------------------------------------------------------------------


# PVE answers for the CT's interfaces in the shapes seen across versions.
QEMU_STYLE = {  # like the QEMU guest agent
    "name": "eth0",
    "hardware-address": "bc:24:11:00:00:01",
    "ip-addresses": [
        {"ip-address": "fe80::1", "ip-address-type": "ipv6", "prefix": 64},
        {"ip-address": "fd00::10", "ip-address-type": "ipv6", "prefix": 64},
        {"ip-address": "192.168.0.10", "ip-address-type": "ipv4", "prefix": 24},
    ],
}


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"inet": "192.168.0.10/24"}, True),
        ({"inet6": "fd00::10/64"}, True),
        ({"inet": "192.168.0.10/24", "inet6": "fd00::10/64"}, True),
        ({"inet": "169.254.1.2/16"}, False),
        ({"inet6": "fe80::1/64"}, False),
        ({"inet": "169.254.1.2/16", "inet6": "fe80::1/64"}, False),
        ({"inet": "169.254.1.2/16", "inet6": "fd00::10/64"}, True),
        ({"inet6": "fe80::1/64", "inet": "192.168.0.10/24"}, True),
        ({"inet": "127.0.0.1/8", "inet6": "::1/128"}, False),
        ({"inet": "0.0.0.0"}, False),
        ({}, False),
        ({"name": "eth0", "inet": None}, False),
        ({"inet": "not an address"}, False),
        ({"inet": ["garbage", "192.168.0.10/24"]}, True),
        ({"inet6": "fe80::1/64 fd00::10/64"}, True),
        ({"inet6": "fe80::1/64,fd00::10/64"}, True),
        (QEMU_STYLE, True),
        ({"ip-addresses": [{"ip-address": "fe80::1"}, {"prefix": 64}, "junk"]}, False),
        ({"ip_addresses": [{"ip-address": "192.168.0.10"}]}, True),
        ({"ip-addresses": None}, False),
    ],
)
def test_has_global_address(entry, expected):
    assert has_global_address(entry) is expected


def test_network_interfaces_are_the_live_ones_without_loopback():
    interfaces = [LO, {"name": "eth10"}, {"name": "eth2"}, ETH0, {"name": "eth2"}, {"inet": "x"}]
    assert network_interfaces(interfaces) == ["eth0", "eth2", "eth10"]
    assert network_interfaces([LO]) == []
    assert network_interfaces([]) == []


def test_pick_address_follows_the_given_order():
    interfaces = [LO, ETH1, ETH0]
    assert pick_address(interfaces, ["eth0", "eth1"]) == "192.168.0.10"
    assert pick_address(interfaces, ["eth1", "eth0"]) == "fd00::10"


def test_pick_address_prefers_ipv4_and_skips_link_local():
    entry = {"name": "eth0", "inet": "169.254.0.5/16", "inet6": "2001:db8::5/64"}
    assert pick_address([entry], ["eth0"]) == "2001:db8::5"
    entry = {"name": "eth0", "inet6": "2001:db8::5/64", "inet": "192.0.2.5/24"}
    assert pick_address([entry], ["eth0"]) == "192.0.2.5"
    assert pick_address([QEMU_STYLE], ["eth0"]) == "192.168.0.10"


def test_pick_address_ignores_interfaces_not_in_the_order():
    assert pick_address([LO, ETH0], ["eth1"]) is None
    assert pick_address([LO, ETH0], []) is None
    assert pick_address([{"name": "eth0", "inet": "fe80::1/64"}], ["eth0"]) is None


# --- waiting ----------------------------------------------------------------------------


def requested(api) -> list[str]:
    return [path for _, path, _ in api.requests]


def test_an_online_ct_does_not_wait():
    api = FakeApi(online_responses())
    online, messages, clock = wait(api)

    assert online == Online(ALMA, [LO, ETH0, ETH1], ["eth0", "eth1"])
    assert messages == ["CT 100 - alma is running and online (eth0 192.168.0.10, eth1 fd00::10)"]
    assert clock.sleeps == []
    assert api.writes == []


def test_the_ct_config_is_never_read():
    api = FakeApi(online_responses())
    wait(api)
    assert requested(api) == [STATE, INTERFACES]  # the CT's own state: not the whole cluster
    assert CONFIG not in requested(api)


def test_the_qemu_agent_style_answer_is_understood():
    api = FakeApi({"cluster/resources": resources(), INTERFACES: [LO, QEMU_STYLE]})
    online, messages, _ = wait(api)
    assert online.waited_for == ["eth0"]
    assert messages == ["CT 100 - alma is running and online (eth0 192.168.0.10)"]


def test_reasons_are_printed_once_each_in_order():
    responses = online_responses()
    responses["cluster/resources"] = scripted(
        resources("stopped"), resources("stopped"), resources(), resources(), resources()
    )
    no_address = [LO, {"name": "eth0"}, {"name": "eth1", "inet6": "fe80::2/64"}]
    responses[INTERFACES] = scripted(no_address, no_address, [LO, ETH0, ETH1])
    api = FakeApi(responses)

    online, messages, clock = wait(api, timeout=60)

    assert online.waited_for == ["eth0", "eth1"]
    assert messages == [
        "Waiting for CT 100 - alma: CT is stopped",
        "Waiting for CT 100 - alma: no interface has an address yet (eth0, eth1)",
        "CT 100 - alma is running and online (eth0 192.168.0.10, eth1 fd00::10)",
    ]
    assert clock.sleeps == [WAIT_INTERVAL] * 4
    assert api.writes == []  # the CT is never started


def test_one_interface_with_an_address_is_enough():
    responses = online_responses()
    responses[INTERFACES] = [LO, ETH0, {"name": "eth1"}]  # e.g. eth1 disconnected or still in DHCP
    online, messages, clock = wait(FakeApi(responses))

    assert online.waited_for == ["eth0"]
    assert messages == ["CT 100 - alma is running and online (eth0 192.168.0.10)"]
    assert clock.sleeps == []


def test_link_local_addresses_are_not_online():
    responses = online_responses()
    responses[INTERFACES] = [{"name": "eth0", "inet": "169.254.3.4/16", "inet6": "fe80::2/64"}]
    with pytest.raises(PlanError, match=r"no interface has an address yet \(eth0\)"):
        wait(FakeApi(responses), timeout=0)


@pytest.mark.parametrize("answer", [[], [LO], None])
def test_without_network_interfaces_running_is_enough(answer):
    api = FakeApi({"cluster/resources": resources(), INTERFACES: answer})
    online, messages, _ = wait(api)

    assert online.waited_for == []
    assert messages == ["CT 100 - alma is running and online (no network interfaces)"]


def test_an_unexpected_answer_is_waited_out():
    responses = online_responses()
    responses[INTERFACES] = scripted({"eth0": "?"}, [LO, ETH0, "junk"])
    online, messages, _ = wait(FakeApi(responses))

    assert messages[0] == "Waiting for CT 100 - alma: unexpected answer for the CT's interfaces: {'eth0': '?'}"
    assert online.interfaces == [LO, ETH0]


def test_an_api_error_on_the_interfaces_is_retried():
    responses = online_responses()
    responses[INTERFACES] = scripted(
        ResourceException(500, "Internal Server Error", "CT 100 not running"), [LO, ETH0, ETH1]
    )
    online, messages, clock = wait(FakeApi(responses))

    assert messages[0].startswith("Waiting for CT 100 - alma: 500 Internal Server Error")
    assert "CT 100 not running" in messages[0]
    assert online.waited_for == ["eth0", "eth1"]
    assert clock.sleeps == [WAIT_INTERVAL]


@pytest.mark.parametrize("status", [401, 403, 501])
def test_a_refused_state_read_is_fatal_at_once(status):
    responses = online_responses()
    responses[STATE] = ResourceException(status, "No", "permission check failed")
    clock = Clock()
    with pytest.raises(PlanError, match=r"^cannot read the state of CT 100: .*\(needs VM.Audit\)$"):
        wait(FakeApi(responses), clock=clock)
    assert clock.sleeps == []


def test_a_state_that_cannot_be_read_for_now_is_waited_for():
    responses = online_responses()
    answers = iter([ResourceException(500, "Internal Server Error", "node busy"), {"status": "running"}])

    def state(**_):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    responses[STATE] = state
    online, messages, clock = wait(FakeApi(responses))
    assert online.guest.status == "running"
    assert messages[0] == "Waiting for CT 100 - alma: 500 Internal Server Error: node busy"
    assert clock.sleeps == [2.0]


@pytest.mark.parametrize(
    "error",
    [
        forbidden(),
        ResourceException(401, "Unauthorized", "no ticket"),
        ResourceException(501, "Not Implemented", "no such method"),
    ],
)
def test_a_refused_network_read_is_fatal_at_once(error):
    responses = online_responses()
    responses[INTERFACES] = error
    clock = Clock()
    with pytest.raises(PlanError, match=r"cannot read the network of CT 100") as raised:
        wait(FakeApi(responses), clock=clock)

    assert str(raised.value).startswith("cannot read the network of CT 100: ")
    assert str(raised.value).endswith(" (needs VM.Audit)")
    assert clock.sleeps == []


def test_the_wait_times_out_with_the_last_reason():
    responses = online_responses()
    responses["cluster/resources"] = scripted(resources("stopped"), resources())
    responses[INTERFACES] = [LO, {"name": "eth0"}, {"name": "eth1"}]
    clock = Clock()
    with pytest.raises(
        PlanError,
        match=r"CT 100 - alma is not running and online after 5 seconds: no interface",
    ) as error:
        wait(FakeApi(responses), timeout=5, clock=clock)

    assert str(error.value) == (
        "CT 100 - alma is not running and online after 5 seconds: no interface has an address "
        "yet (eth0, eth1) (configure waits for a CT but never starts it)"
    )
    assert clock.sleeps == [2.0, 2.0, 1.0]
    assert clock.reads == 5  # the deadline, then once after each of the 4 polls (t = 0, 2, 4, 5)


def test_timeout_zero_looks_exactly_once():
    api = FakeApi({**online_responses(), "cluster/resources": resources("stopped")})
    clock = Clock()
    with pytest.raises(PlanError, match="after 0 seconds: CT is stopped"):
        wait(api, timeout=0, clock=clock)

    assert requested(api) == [STATE]
    assert clock.sleeps == []
    assert clock.reads == 0


def test_a_ct_that_disappears_while_waiting():
    responses = online_responses()
    responses["cluster/resources"] = scripted(resources("stopped"), [])
    with pytest.raises(PlanError, match=r"CT 100 no longer exists") as error:
        wait(FakeApi(responses))
    assert str(error.value) == "CT 100 no longer exists"


def test_the_wait_uses_the_fresh_guest():
    responses = online_responses()
    responses["cluster/resources"] = resources(name="renamed")
    online, messages, _ = wait(FakeApi(responses))
    assert online.guest.name == "renamed"
    assert messages[0].startswith("CT 100 - renamed is running and online")


# --- inventory ---------------------------------------------------------------------------


class Probe:
    def __init__(self, returncode: int = 0, stdout: str = "1\n", stderr: str = "") -> None:
        self.result = SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)
        self.calls: list[tuple[list[str], dict]] = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return self.result


def test_no_inventory_file_means_no_hosts_without_probing(infra):
    probe = Probe()
    assert inventory_has_hosts(infra, run=probe) is False
    assert probe.calls == []


@pytest.mark.parametrize(("stdout", "expected"), [("0\n", False), ("3\n", True)])
def test_the_probe_counts_the_hosts(infra, stdout, expected):
    path = write_inventory(infra, "hosts = []\n")
    probe = Probe(stdout=stdout)

    assert inventory_has_hosts(infra, run=probe) is expected

    argv, kwargs = probe.calls[0]
    assert argv == [sys.executable, "-I", "-c", INVENTORY_PROBE, str(path.resolve())]
    assert Path(argv[-1]).is_absolute()
    assert kwargs["cwd"] == infra
    assert kwargs["check"] is False


def test_a_crashing_probe_is_an_error(infra):
    path = write_inventory(infra, "hosts = [\n")
    probe = Probe(returncode=1, stdout="", stderr="Traceback ...\nSyntaxError: '[' was never closed\n")
    with pytest.raises(ConfigError, match=r"cannot read the inventory") as error:
        inventory_has_hosts(infra, run=probe)
    assert str(error.value) == f"cannot read the inventory {path}: SyntaxError: '[' was never closed"


def test_a_crashing_probe_without_stderr(infra):
    write_inventory(infra, "")
    with pytest.raises(ConfigError, match=r"exit status 2$"):
        inventory_has_hosts(infra, run=Probe(returncode=2, stdout="", stderr=""))


def test_unexpected_probe_output_is_an_error(infra):
    write_inventory(infra, "")
    with pytest.raises(ConfigError, match="unexpected probe output"):
        inventory_has_hosts(infra, run=Probe(stdout="many"))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('hosts = ["a", "b"]\n', True),
        ('web = (["a"], {"ssh_user": "root"})\n', True),
        ('web = [("a", {"ssh_port": 2222})]\n', True),
        ('_private = ["a"]\n', False),
        ("count = 3\nname = 'a'\n", False),
        ("hosts = []\n", False),
        ("hosts = [1, 2, None]\n", False),
        ("", False),
        ("from helper import HOSTS\nhosts = HOSTS\n", True),
    ],
)
def test_the_real_probe(infra, text, expected):
    (infra / "helper.py").write_text('HOSTS = ["@local"]\n', encoding="utf-8")
    write_inventory(infra, text)
    assert inventory_has_hosts(infra) is expected


def test_the_real_probe_reports_a_syntax_error(infra):
    write_inventory(infra, "hosts = [\n")
    with pytest.raises(ConfigError, match=r"cannot read the inventory .*host\.py: SyntaxError"):
        inventory_has_hosts(infra)


def test_the_real_probe_ignores_python_environment_variables(infra, monkeypatch):
    (infra / "sitecustomize.py").write_text("raise SystemExit(9)\n", encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(infra))
    write_inventory(infra, 'hosts = ["a"]\n')
    assert inventory_has_hosts(infra) is True


@pytest.mark.parametrize(
    ("name", "expected"),
    [("alma", "alma"), ("a@b", "ct-100"), ("a,b", "ct-100"), (None, "ct-100"), ("", "ct-100")],
)
def test_inventory_name(name, expected):
    guest = Guest(vmid=100, name=name, node="pve", kind="lxc", status="running")
    assert inventory_name(guest) == expected


# --- the pyinfra command ----------------------------------------------------------------

PVE_DATA = [
    DATA_FLAG,
    "pve_vmid=100",
    DATA_FLAG,
    'pve_node="pve"',
    DATA_FLAG,
    'pve_hostname="alma"',
]


def test_argv_with_the_user_inventory(infra):
    argv = build_argv(
        infra=infra,
        target=Target(ALMA, None),
        user_inventory=True,
        ssh_user="root",
        ssh_port=22,
        extra=[],
    )
    assert argv == [
        sys.executable,
        "-m",
        "pyinfra",
        "inventories/host.py",
        "deploy.py",
        *PVE_DATA,
        DATA_FLAG,
        'pve_address=""',
    ]
    assert not any(arg.startswith("ssh_") for arg in argv)


def test_argv_with_the_generated_inventory(infra):
    argv = build_argv(
        infra=infra,
        target=Target(ALMA, "fd00::10"),
        user_inventory=False,
        ssh_user="admin",
        ssh_port=2222,
        extra=["--dry", "-vv"],
    )
    assert argv == [
        sys.executable,
        "-m",
        "pyinfra",
        "alma",
        "deploy.py",
        *PVE_DATA,
        DATA_FLAG,
        'pve_address="fd00::10"',
        DATA_FLAG,
        'ssh_hostname="fd00::10"',
        DATA_FLAG,
        'ssh_user="admin"',
        DATA_FLAG,
        "ssh_port=2222",
        DATA_FLAG,
        'ssh_strict_host_key_checking="yes"',  # the host key of the CT must be known already
        DATA_FLAG,
        "ssh_look_for_keys=false",  # only the agent offers keys
        "--dry",
        "-vv",
    ]


@pytest.mark.parametrize("extra", [[], ["--"], ["--limit", "web", "--", "-x"], ("-y",)])
def test_extras_are_appended_last_unchanged(infra, extra):
    argv = build_argv(
        infra=infra,
        target=Target(ALMA, "192.168.0.10"),
        user_inventory=False,
        ssh_user="root",
        ssh_port=22,
        extra=extra,
    )
    assert argv[len(argv) - len(extra) :] == list(extra)
    assert argv[len(argv) - len(extra) - 1] == "ssh_look_for_keys=false"


def test_a_new_host_key_of_the_ct_is_accepted_only_when_asked_for(infra):
    def strict(**options):
        argv = build_argv(
            infra=infra,
            target=Target(ALMA, "192.168.0.10"),
            user_inventory=False,
            ssh_user="root",
            ssh_port=22,
            extra=[],
            **options,
        )
        return next(item for item in argv if item.startswith("ssh_strict_host_key_checking="))

    assert strict() == 'ssh_strict_host_key_checking="yes"'
    assert strict(accept_new_host_key=True) == 'ssh_strict_host_key_checking="accept-new"'


def test_a_pct_login_is_strict_whatever_the_host_key_option_says(infra):
    guest = Guest(vmid=100, name="alma", node="pve", kind="lxc", status="running")
    argv = build_argv(
        infra=infra,
        target=Target(guest, None, via=VIA_PCT, node_login=NodeLogin("pve.example")),
        user_inventory=False,
        ssh_user="root",
        ssh_port=22,
        extra=[],
        accept_new_host_key=True,
    )
    assert 'ssh_strict_host_key_checking="yes"' in argv


def test_argv_uses_ct_id_for_unusable_hostnames(infra):
    guest = Guest(vmid=100, name="a@b", node="pve", kind="lxc", status="running")
    argv = build_argv(
        infra=infra,
        target=Target(guest, "192.168.0.10"),
        user_inventory=False,
        ssh_user="root",
        ssh_port=22,
        extra=[],
    )
    assert argv[3] == "ct-100"
    assert 'pve_hostname="a@b"' in argv


def test_the_generated_inventory_needs_an_address(infra):
    with pytest.raises(ValueError, match=r"the generated inventory for"):
        build_argv(
            infra=infra,
            target=Target(ALMA, None),
            user_inventory=False,
            ssh_user="root",
            ssh_port=22,
            extra=[],
        )


def test_clean_env_strips_the_api_credentials():
    environ = {name: "secret" for name in STRIPPED_ENV}
    environ |= {"PATH": "/bin", "PROXMOX_HOST": "pve", "PROXMOX_SSH_USER": "root"}
    before = dict(environ)

    assert clean_env(environ) == {"PATH": "/bin", "PROXMOX_HOST": "pve", "PROXMOX_SSH_USER": "root"}
    assert environ == before
    assert set(STRIPPED_ENV) == {
        "PROXMOX_TOKEN_VALUE",
        "PROXMOX_TOKEN_NAME",
        "PROXMOX_USER",
        "PROXMOX_CA_BUNDLE",
        "PROXMOX_SSL_FINGERPRINT",
    }


def test_clean_env_strips_anything_named_like_a_pve_token_and_keeps_the_rest():
    environ = {
        "PROXMOX_TOKEN_OTHER": "x",
        "proxmox_token_value": "x",
        "STAGING_TOKEN_VALUE": "x",
        "MY_APP_PASSWORD": "kept: the deploy may need it",
        "PATH": "/bin",
    }
    assert clean_env(environ) == {"MY_APP_PASSWORD": "kept: the deploy may need it", "PATH": "/bin"}


def test_run_pyinfra_runs_the_command(tmp_path):
    status = run_pyinfra(
        [
            sys.executable,
            "-c",
            "import os, sys; sys.exit(0 if os.environ['X'] == 'y' and os.getcwd() == sys.argv[1] else 5)",
            str(tmp_path),
        ],
        tmp_path,
        {"X": "y", "PATH": os.environ.get("PATH", "")},
    )
    assert status == 0


# --- configure --------------------------------------------------------------------------


class Runner:
    def __init__(self, status: int = 0, error: Exception | None = None) -> None:
        self.status = status
        self.error = error
        self.calls: list[tuple[list[str], Path, dict]] = []

    def __call__(self, argv, cwd, env):
        self.calls.append((argv, cwd, dict(env)))
        if self.error is not None:
            raise self.error
        return self.status


def ssh_answers(address, port):
    return True


def ssh_silent(address, port):
    return False


def run_configure(infra, api, *, runner=None, probe=None, clock=None, messages=None, **options):
    arguments: dict[str, Any] = {
        "vmid": 100,
        "hostname": None,
        "address": None,
        "ssh_user": "root",
        "ssh_port": 22,
        "extra": [],
        "wait_timeout": DEFAULT_WAIT_TIMEOUT,
        "ssh_probe": ssh_answers,
    } | options
    clock = clock or Clock()
    return configure(
        infra=infra,
        reader=PveReader(api),
        progress=(messages if messages is not None else []).append,
        runner=runner if runner is not None else Runner(),
        probe=probe if probe is not None else Probe(stdout="0\n"),
        timing=Timing(sleep=clock.sleep, monotonic=clock.monotonic),
        **arguments,
    )


def test_configure_runs_pyinfra_with_the_generated_inventory(infra, monkeypatch):
    for name in STRIPPED_ENV:
        monkeypatch.setenv(name, "secret")
    monkeypatch.setenv("KEEP_ME", "1")
    api = FakeApi(online_responses())
    runner = Runner(status=3)
    messages: list[str] = []

    status = run_configure(infra, api, runner=runner, messages=messages, extra=["--dry"])

    assert status == 3
    ((argv, cwd, env),) = runner.calls
    assert argv[3:5] == ["alma", "deploy.py"]
    assert 'ssh_hostname="192.168.0.10"' in argv
    assert argv[-1] == "--dry"
    assert cwd == infra.resolve()
    assert env["KEEP_ME"] == "1"
    assert not set(STRIPPED_ENV) & set(env)
    assert messages == [
        "CT 100 - alma is running and online (eth0 192.168.0.10, eth1 fd00::10)",
        "Configuring CT 100 - alma on node pve via 192.168.0.10",
    ]
    assert api.writes == []


def test_configure_returns_success(infra):
    assert run_configure(infra, FakeApi(online_responses())) == 0


def test_configure_with_the_user_inventory(infra):
    write_inventory(infra, 'hosts = ["@local"]\n')
    runner = Runner()
    messages: list[str] = []

    run_configure(
        infra,
        FakeApi(online_responses()),
        runner=runner,
        probe=Probe(stdout="1\n"),
        messages=messages,
        address="10.0.0.1",
    )

    argv = runner.calls[0][0]
    assert argv[3] == "inventories/host.py"
    assert 'pve_address=""' in argv
    assert not any(arg.startswith("ssh_") for arg in argv)
    assert messages[-1] == "Configuring CT 100 - alma on node pve via inventories/host.py"


def test_configure_with_an_explicit_address(infra):
    runner = Runner()
    run_configure(infra, FakeApi(online_responses()), runner=runner, address="ct.example.org")
    assert 'ssh_hostname="ct.example.org"' in runner.calls[0][0]


@pytest.mark.parametrize("variant", ["address", "user inventory", "generated"])
def test_configure_always_waits_first(infra, variant):
    if variant == "user inventory":
        write_inventory(infra, 'hosts = ["a"]\n')
    responses = online_responses()
    responses["cluster/resources"] = resources("stopped")
    runner = Runner()
    probe = Probe(stdout="1\n" if variant == "user inventory" else "0\n")

    with pytest.raises(PlanError, match="is not running and online after 4 seconds"):
        run_configure(
            infra,
            FakeApi(responses),
            runner=runner,
            probe=probe,
            wait_timeout=4,
            address="10.0.0.1" if variant == "address" else None,
        )

    assert runner.calls == []
    assert probe.calls == []


def test_configure_takes_the_address_from_the_wait(infra):
    responses = online_responses()
    responses[INTERFACES] = scripted([LO, {"name": "eth0"}], [LO, ETH0, ETH1])
    api = FakeApi(responses)
    runner = Runner()

    run_configure(infra, api, runner=runner)

    assert [path for _, path, _ in api.requests].count(INTERFACES) == 2  # two polls, no more
    assert 'ssh_hostname="192.168.0.10"' in runner.calls[0][0]


def test_configure_without_a_network_needs_an_address(infra):
    api = FakeApi({"cluster/resources": resources(), INTERFACES: [LO]})
    runner = Runner()
    with pytest.raises(
        PlanError,
        match=r"CT 100 has no network interface, so there is no address to connect to",
    ) as error:
        run_configure(infra, api, runner=runner, via="ssh")
    assert str(error.value) == (
        "CT 100 has no network interface, so there is no address to connect to (use --address or an inventory file)"
    )
    assert runner.calls == []


def test_configure_reports_that_pyinfra_cannot_run(infra):
    runner = Runner(error=FileNotFoundError(2, "No such file or directory"))
    with pytest.raises(ConfigError, match=r"^cannot run pyinfra: .*No such file or directory"):
        run_configure(infra, FakeApi(online_responses()), runner=runner)


def test_configure_by_hostname(infra):
    runner = Runner()
    run_configure(infra, FakeApi(online_responses()), runner=runner, vmid=None, hostname="alma")
    assert "pve_vmid=100" in runner.calls[0][0]


def test_configure_takes_the_identity_from_the_ct_file(infra):
    (infra / "ct.hcl").write_text('vmid = 100\nhostname = "other"\n', encoding="utf-8")
    runner = Runner()
    run_configure(infra, FakeApi(online_responses()), runner=runner, vmid=None)
    assert "pve_vmid=100" in runner.calls[0][0]


def test_configure_takes_the_hostname_from_the_ct_file(infra):
    (infra / "ct.hcl").write_text('hostname = "alma"\n', encoding="utf-8")
    runner = Runner()
    run_configure(infra, FakeApi(online_responses()), runner=runner, vmid=None)
    assert "pve_vmid=100" in runner.calls[0][0]


def test_configure_needs_an_identity(infra):
    with pytest.raises(
        PlanError,
        match=r"nothing says which CT is meant: set vmid or hostname in the configuration file, or in",
    ) as error:
        run_configure(infra, FakeApi(online_responses()), vmid=None)
    assert str(error.value) == (
        "nothing says which CT is meant: set vmid or hostname in the configuration file, or in "
        f"{infra.resolve() / 'ct.hcl'}"
    )


def test_configure_checks_the_node_of_the_ct_file(infra):
    (infra / "ct.hcl").write_text('vmid = 100\nnode = "pve2"\n', encoding="utf-8")
    with pytest.raises(PlanError, match=r"CT 100 is on node 'pve', but .*ct.hcl says 'pve2'"):
        run_configure(infra, FakeApi(online_responses()), vmid=None)


def test_configure_checks_the_infra_dir_first(tmp_path):
    api = FakeApi(online_responses())
    with pytest.raises(ConfigError, match="is not a directory"):
        run_configure(tmp_path / "missing", api)
    assert api.requests == []


def test_configure_reads_a_real_inventory(infra):
    write_inventory(infra, 'hosts = ["@local"]\n')
    runner = Runner()
    configure(
        infra=infra,
        reader=PveReader(FakeApi(online_responses())),
        vmid=100,
        hostname=None,
        address=None,
        ssh_user="root",
        ssh_port=22,
        extra=[],
        wait_timeout=0,
        progress=lambda message: None,
        runner=runner,
    )
    assert runner.calls[0][0][3] == "inventories/host.py"


# --- optional integration test: the real pyinfra, locally (no network, no PVE) -----------


def _pyinfra_available() -> bool:
    result = subprocess.run([sys.executable, "-c", "import pyinfra"], capture_output=True, check=False)
    return result.returncode == 0


@pytest.mark.skipif(not _pyinfra_available(), reason="pyinfra is not installed")
@pytest.mark.parametrize("name", ["alma", "123", "true"])
def test_the_real_pyinfra_receives_the_data(infra, tmp_path, name):
    """Guards the --data / cwd / inventory-path contract against pyinfra upgrades.

    U5: a hostname that looks like a number or a boolean still arrives as text.
    """
    out = tmp_path / "out.txt"
    (infra / DEPLOY_FILE).write_text(
        "from pyinfra import host\n"
        "from pyinfra.operations import server\n"
        f"open({str(out)!r}, 'w').write(repr([host.data.pve_vmid, host.data.pve_node,\n"
        "    host.data.pve_hostname, host.data.pve_address]))\n"
        "server.shell(name='x', commands=['true'])\n",
        encoding="utf-8",
    )
    write_inventory(infra, 'hosts = ["@local"]\n')
    argv = build_argv(
        infra=infra,
        target=Target(replace(ALMA, name=name), None),
        user_inventory=True,
        ssh_user="root",
        ssh_port=22,
        extra=["--yes"],
    )

    status = run_pyinfra(argv, infra, clean_env(os.environ))

    assert status == 0
    # pyinfra parses --data values: the ID arrives as an int, the names as strings, even "123" and "true"
    assert out.read_text(encoding="utf-8") == f"[100, 'pve', {name!r}, '']"


def test_a_hostname_that_looks_like_a_number_or_a_boolean_is_passed_as_text(infra):
    argv = build_argv(
        infra=infra,
        target=Target(replace(ALMA, name="true"), "192.168.0.10"),
        user_inventory=False,
        ssh_user="root",
        ssh_port=22,
        extra=[],
    )

    assert 'pve_hostname="true"' in argv  # JSON-encoded: pyinfra reads it as the string
    assert "pve_vmid=100" in argv  # the ID stays a number
    assert "ssh_look_for_keys=false" in argv  # pyinfra's JSON false, on purpose


# --- SSH or pct exec (phase 2) ----------------------------------------------------------

REAL_CONNECT = socket.create_connection  # taken before the autouse network guard replaces it
LOGIN = NodeLogin("pve.example.invalid", "root", 22)


class FakeConnection:
    def __init__(self, banner: bytes = b"", error: Exception | None = None) -> None:
        self.banner = banner
        self.error = error
        self.timeouts: list[float] = []

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def recv(self, size):
        if self.error is not None:
            raise self.error
        return self.banner[:size]


def connector(connection=None, error=None):
    calls = []

    def connect(address, timeout):
        calls.append((address, timeout))
        if error is not None:
            raise error
        return connection

    connect.calls = calls
    return connect


def test_ssh_responds_to_an_ssh_banner():
    connection = FakeConnection(b"SSH-2.0-OpenSSH_9.9\r\n")
    connect = connector(connection)
    assert ssh_responds("192.168.0.10", 2222, timeout=3, connect=connect) is True
    assert connect.calls == [(("192.168.0.10", 2222), 3)]
    assert connection.timeouts == [3]


@pytest.mark.parametrize(
    "connect",
    [
        connector(FakeConnection(b"HTTP/1.1 400")),  # something else listens
        connector(FakeConnection(b"")),  # closed at once
        connector(FakeConnection(error=TimeoutError("timed out"))),  # silent
        connector(error=ConnectionRefusedError(111, "Connection refused")),  # no sshd
        connector(error=TimeoutError("timed out")),  # dropped by a firewall
        connector(error=OSError(113, "No route to host")),
    ],
)
def test_ssh_does_not_respond(connect):
    assert ssh_responds("192.168.0.10", 22, connect=connect) is False


def test_ssh_responds_uses_the_socket_module_by_default():
    with pytest.raises(AssertionError, match="network connection"):  # the guard of conftest
        ssh_responds("192.168.0.10", 22)


def local_server(banner: bytes | None):
    """A server on the loopback interface that sends ``banner`` (None: stays silent)."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    done = threading.Event()

    def serve():
        connection, _ = server.accept()
        with connection:
            if banner is not None:
                connection.sendall(banner)
            done.wait(5)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, done, thread


@pytest.mark.parametrize(("banner", "expected"), [(b"SSH-2.0-test\r\n", True), (None, False)])
def test_ssh_responds_with_a_real_local_socket(banner, expected):
    server, done, thread = local_server(banner)
    try:
        port = server.getsockname()[1]
        assert ssh_responds("127.0.0.1", port, timeout=0.5, connect=REAL_CONNECT) is expected
    finally:
        done.set()
        thread.join(5)
        server.close()


def test_pct_inventory_name():
    assert pct_inventory_name(ALMA) == "@pve_lxc/pve/100"


def choose(via, address="192.168.0.10", *, probe=ssh_answers, login=LOGIN, port=22):
    messages: list[str] = []
    probed: list[tuple[str, int]] = []

    def ssh_probe(address, port):
        probed.append((address, port))
        return probe(address, port)

    target = choose_connection(
        ALMA,
        via=via,
        addresses=[address] if isinstance(address, str) else (address or []),
        ssh_port=port,
        node_login=login,
        progress=messages.append,
        ssh_probe=ssh_probe,
    )
    return target, messages, probed


def test_auto_uses_ssh_when_it_answers():
    target, messages, probed = choose("auto", port=2222)
    assert target == Target(ALMA, "192.168.0.10")
    assert messages == []
    assert probed == [("192.168.0.10", 2222)]


def test_auto_falls_back_to_pct_when_ssh_does_not_answer():
    target, messages, _ = choose("auto", "fd00::10", probe=ssh_silent)
    assert target == Target(ALMA, None, VIA_PCT, LOGIN)
    assert messages == ["No SSH server answers on [fd00::10]:22; falling back to pct exec"]


def test_auto_falls_back_to_pct_without_an_address():
    target, messages, probed = choose("auto", None)
    assert target.via == VIA_PCT
    assert messages == ["CT 100 - alma has no address to connect to; falling back to pct exec"]
    assert probed == []


def test_ssh_is_not_probed_when_forced():
    target, messages, probed = choose("ssh", probe=ssh_silent)
    assert target == Target(ALMA, "192.168.0.10")
    assert probed == [] and messages == []


def test_forced_ssh_without_an_address():
    with pytest.raises(PlanError, match="CT 100 has no network interface"):
        choose("ssh", None)


def test_forced_pct_does_not_probe():
    target, _, probed = choose("pct")
    assert target == Target(ALMA, None, VIA_PCT, LOGIN)
    assert probed == []


@pytest.mark.parametrize("via", ["pct", "auto"])
def test_pct_needs_a_node_login(via):
    with pytest.raises(ConfigError, match=r"pct exec needs an SSH login .* PROXMOX_SSH_PUBKEY"):
        choose(via, probe=ssh_silent, login=None)


def test_an_unknown_connection_is_a_programming_error():
    with pytest.raises(ValueError, match=r"unknown connection 'telnet'"):
        choose("telnet")


def test_choose_connection_probes_with_ssh_responds_by_default():
    with pytest.raises(AssertionError, match="network connection"):  # the guard of conftest
        choose_connection(
            ALMA,
            via="auto",
            addresses=["192.168.0.10"],
            ssh_port=22,
            node_login=LOGIN,
            progress=print,
        )


def test_describe_connection():
    assert describe_connection(Target(ALMA, "192.168.0.10")) == "192.168.0.10"
    assert describe_connection(Target(ALMA, None)) == "inventories/host.py"
    login = NodeLogin("2001:db8::1", "admin", 2222)
    assert describe_connection(Target(ALMA, None, VIA_PCT, login)) == ("pct exec through admin@[2001:db8::1]:2222")


def test_argv_with_pct_exec(infra):
    argv = build_argv(
        infra=infra,
        target=Target(ALMA, None, VIA_PCT, NodeLogin("pve.example.invalid", "root", 2200)),
        user_inventory=False,
        ssh_user="ignored",
        ssh_port=22,
        extra=["--dry"],
    )
    assert argv == [
        sys.executable,
        "-m",
        "pyinfra",
        "@pve_lxc/pve/100",
        "deploy.py",
        *PVE_DATA,
        DATA_FLAG,
        'pve_address=""',
        DATA_FLAG,
        'ssh_hostname="pve.example.invalid"',
        DATA_FLAG,
        'ssh_user="root"',
        DATA_FLAG,
        "ssh_port=2200",
        DATA_FLAG,
        'ssh_strict_host_key_checking="yes"',
        DATA_FLAG,
        "ssh_look_for_keys=false",
        "--dry",
    ]


def test_argv_with_pct_exec_needs_a_login(infra):
    with pytest.raises(ValueError, match=r"pct exec for"):
        build_argv(
            infra=infra,
            target=Target(ALMA, None, VIA_PCT),
            user_inventory=False,
            ssh_user="root",
            ssh_port=22,
            extra=[],
        )


def test_configure_falls_back_to_pct_exec(infra):
    runner = Runner()
    messages: list[str] = []

    status = run_configure(
        infra,
        FakeApi(online_responses()),
        runner=runner,
        messages=messages,
        ssh_probe=ssh_silent,
        node_login=LOGIN,
    )

    assert status == 0
    argv = runner.calls[0][0]
    assert argv[3] == "@pve_lxc/pve/100"
    assert 'ssh_hostname="pve.example.invalid"' in argv
    assert 'pve_address=""' in argv
    assert messages[1:] == [
        "No SSH server answers in CT 100 - alma; falling back to pct exec",
        "Configuring CT 100 - alma on node pve via pct exec through root@pve.example.invalid:22",
    ]


def test_configure_uses_pct_exec_for_a_ct_without_network(infra):
    api = FakeApi({"cluster/resources": resources(), INTERFACES: [LO]})
    runner = Runner()
    run_configure(infra, api, runner=runner, node_login=LOGIN)
    assert runner.calls[0][0][3] == "@pve_lxc/pve/100"


def test_configure_probes_an_explicit_address(infra):
    probed = []
    run_configure(
        infra,
        FakeApi(online_responses()),
        address="ct.example.invalid",
        ssh_port=2222,
        ssh_probe=lambda address, port: probed.append((address, port)) or True,
    )
    assert probed == [("ct.example.invalid", 2222)]


def test_configure_never_probes_with_the_user_inventory(infra):
    write_inventory(infra, 'hosts = ["@local"]\n')

    def no_probe(address, port):
        raise AssertionError("the user's inventory is used as is")

    runner = Runner()
    run_configure(
        infra, FakeApi(online_responses()), runner=runner, probe=Probe(stdout="1\n"), ssh_probe=no_probe, via="pct"
    )
    assert runner.calls[0][0][3] == "inventories/host.py"


def test_the_cli_process_never_imports_pyinfra():
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import sys, proxmox.cli, proxmox.configure; "
            "print(sorted({m.split('.')[0] for m in sys.modules} & {'pyinfra', 'pyinfra_cli', 'gevent'}))",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == "[]"


# --- a stopped CT: start it (if the caller says so) instead of waiting ---------------------


def test_a_stopped_ct_is_handed_to_start_before_the_wait(infra):
    responses = online_responses()
    responses["cluster/resources"] = resources("stopped")
    started = []

    def start(guest):
        started.append(guest)
        responses["cluster/resources"] = resources()  # it runs now

    run_configure(infra, FakeApi(responses), start=start)

    assert [(g.vmid, g.status) for g in started] == [(100, "stopped")]


def test_a_stopped_ct_is_started_although_the_cluster_list_does_not_show_its_state_yet(infra):
    responses = online_responses()
    responses["cluster/resources"] = resources("unknown")  # a CT that was created a moment ago
    responses["nodes/pve/lxc/100/status/current"] = {"status": "stopped"}
    started = []

    def start(guest):
        started.append(guest)
        responses["cluster/resources"] = resources()
        responses["nodes/pve/lxc/100/status/current"] = {"status": "running"}

    run_configure(infra, FakeApi(responses), start=start)

    assert [(g.vmid, g.status) for g in started] == [(100, "stopped")]  # what the CT says, not the list


def test_start_is_not_called_for_a_running_ct(infra):
    run_configure(infra, FakeApi(online_responses()), start=lambda guest: pytest.fail("running"))


def test_a_declined_start_stops_everything(infra):
    responses = online_responses()
    responses["cluster/resources"] = resources("stopped")
    runner = Runner()

    def start(guest):
        raise PlanError("nope")

    with pytest.raises(PlanError, match="nope"):
        run_configure(infra, FakeApi(responses), runner=runner, start=start)
    assert runner.calls == []


# --- internet access (a ping from inside the CT) ---------------------------------------


def test_the_ping_command():
    assert ping_command(ALMA) == [
        "timeout",
        str(PING_TIMEOUT),
        "pct",
        "exec",
        "100",
        "--",
        "ping",
        "-c",
        "3",
        INTERNET_HOST,
    ]
    assert INTERNET_HOST == "google.com"


def runs(status=0, stdout="", stderr="", error=None):
    def run(command):
        if error:
            raise error
        return stdout, stderr, status

    return run


@pytest.mark.parametrize(
    ("run", "expected"),
    [
        (runs(0), None),
        (runs(124), "no internet access yet: ping google.com hung for 30 seconds"),
        (
            runs(2, stderr="ping: google.com: Temporary failure in name resolution\n"),
            "no internet access yet: ping google.com failed (ping: google.com: Temporary failure in name resolution)",
        ),
        (
            runs(1, stdout="3 packets transmitted, 0 received\n"),
            "no internet access yet: ping google.com failed (3 packets transmitted, 0 received)",
        ),
        (runs(255), "no internet access yet: ping google.com failed (exit status 255)"),
        (runs(error=ShellError("SSH to root@pve failed")), "cannot check the internet access: SSH to root@pve failed"),
    ],
)
def test_check_internet(run, expected):
    assert check_internet(run, ALMA) == expected


def test_the_wait_goes_on_until_the_ping_works():
    problems = iter(["no internet access yet: ping google.com hung for 30 seconds", None])
    asked = []
    api = FakeApi(online_responses())

    online, messages, clock = wait(api, internet=lambda guest: asked.append(guest.vmid) or next(problems))

    assert asked == [100, 100]
    assert clock.sleeps == [WAIT_INTERVAL]
    assert messages == [
        "Waiting for CT 100 - alma: no internet access yet: ping google.com hung for 30 seconds",
        "CT 100 - alma can reach google.com",
        "CT 100 - alma is running and online (eth0 192.168.0.10, eth1 fd00::10)",
    ]
    assert online.waited_for == ["eth0", "eth1"]


def test_a_ping_that_never_works_times_out_with_its_reason():
    with pytest.raises(PlanError, match=r"after 4 seconds: no internet access yet: ping google.com failed"):
        wait(
            FakeApi(online_responses()),
            timeout=4,
            internet=lambda guest: "no internet access yet: ping google.com failed (x)",
        )


def test_there_is_no_ping_without_an_address():
    api = FakeApi({"cluster/resources": resources(), INTERFACES: [LO, {"name": "eth0"}]})
    with pytest.raises(PlanError, match="no interface has an address yet"):
        wait(api, timeout=0, internet=lambda guest: pytest.fail("no address, no ping"))


def test_there_is_no_ping_for_a_ct_without_a_network():
    api = FakeApi({"cluster/resources": resources(), INTERFACES: [LO]})
    online, _, _ = wait(api, internet=lambda guest: pytest.fail("no network, no ping"))
    assert online.waited_for == []


def test_configure_waits_for_the_internet_before_pyinfra(infra):
    runner = Runner()
    problems = iter(["no internet access yet: ping google.com hung for 30 seconds", None])
    messages: list[str] = []

    run_configure(
        infra, FakeApi(online_responses()), runner=runner, messages=messages, internet=lambda guest: next(problems)
    )

    assert len(runner.calls) == 1
    assert messages[0].startswith("Waiting for CT 100 - alma: no internet access yet")


def test_configure_does_not_run_pyinfra_without_internet(infra):
    runner = Runner()
    with pytest.raises(PlanError, match="no internet access yet"):
        run_configure(
            infra,
            FakeApi(online_responses()),
            runner=runner,
            wait_timeout=0,
            internet=lambda guest: "no internet access yet: x",
        )
    assert runner.calls == []


# --- SSH on every interface before pct exec ---------------------------------------------

ETH0_BOTH = {"name": "eth0", "inet6": "fd00::10/64", "inet": "192.168.0.10/24"}
ETH1_V6 = {"name": "eth1", "inet6": "2001:db8:1::10/64", "inet": "169.254.1.1/16"}


def test_candidate_addresses_cover_all_interfaces_in_order():
    interfaces = [LO, ETH1_V6, ETH0_BOTH]
    assert candidate_addresses(interfaces, ["eth0", "eth1"]) == ["192.168.0.10", "fd00::10", "2001:db8:1::10"]
    assert candidate_addresses(interfaces, ["eth1"]) == ["2001:db8:1::10"]
    assert candidate_addresses(interfaces, []) == []
    assert candidate_addresses([ETH0_BOTH, ETH0_BOTH], ["eth0", "eth0"]) == ["192.168.0.10", "fd00::10"]


def test_the_next_address_is_tried_when_ssh_does_not_answer_on_the_first():
    answering = {"2001:db8:1::10"}
    target, messages, probed = choose(
        "auto",
        ["fd00::10", "2001:db8:1::10", "192.0.2.5"],
        probe=lambda address, port: address in answering,
    )

    assert target == Target(ALMA, "2001:db8:1::10")
    assert probed == [("fd00::10", 22), ("2001:db8:1::10", 22)]  # the third is never tried
    assert messages == ["No SSH server answers on [fd00::10]:22; trying the next address"]


def test_pct_exec_is_the_last_resort_after_every_address():
    target, messages, probed = choose("auto", ["192.168.0.10", "fd00::10"], probe=ssh_silent)

    assert target == Target(ALMA, None, VIA_PCT, LOGIN)
    assert [address for address, _ in probed] == ["192.168.0.10", "fd00::10"]
    assert messages == [
        "No SSH server answers on 192.168.0.10:22; trying the next address",
        "No SSH server answers on [fd00::10]:22; falling back to pct exec",
    ]


def test_forced_ssh_uses_the_first_address_without_probing():
    target, _, probed = choose("ssh", ["192.168.0.10", "fd00::10"], probe=ssh_silent)
    assert target == Target(ALMA, "192.168.0.10") and probed == []


def test_configure_connects_to_the_second_interface_if_the_first_has_no_sshd(infra):
    runner = Runner()
    probed = []

    def ssh_probe(address, port):
        probed.append(address)
        return address == "fd00::10"  # eth1 answers, eth0 does not

    run_configure(infra, FakeApi(online_responses()), runner=runner, ssh_probe=ssh_probe)

    assert probed == ["192.168.0.10", "fd00::10"]
    argv = runner.calls[0][0]
    assert 'ssh_hostname="fd00::10"' in argv and 'pve_address="fd00::10"' in argv


def test_an_explicit_address_is_the_only_one_tried(infra):
    probed = []
    run_configure(
        infra,
        FakeApi(online_responses()),
        runner=Runner(),
        address="ct.example.invalid",
        ssh_probe=lambda address, port: probed.append(address) or False,
        node_login=LOGIN,
    )
    assert probed == ["ct.example.invalid"]


def test_the_ping_host_is_configurable():
    assert ping_command(ALMA, "example.org")[-1] == "example.org"
    assert ping_command(ALMA)[-1] == INTERNET_HOST
    assert "ping example.org failed" in (check_internet(runs(1), ALMA, "example.org") or "")
    assert "ping example.org hung" in (check_internet(runs(124), ALMA, "example.org") or "")


def test_the_wait_names_the_ping_host():
    _, messages, _ = wait(FakeApi(online_responses()), internet=lambda guest: None, internet_host="example.org")
    assert messages[0] == "CT 100 - alma can reach example.org"


def test_configure_passes_the_ping_host_on(infra):
    messages: list[str] = []
    run_configure(
        infra, FakeApi(online_responses()), messages=messages, internet=lambda guest: None, internet_host="example.org"
    )
    assert "CT 100 - alma can reach example.org" in messages


PUBLIC0 = {"name": "eth0", "hwaddr": "bc:24:11:00:00:03", "inet": "203.0.113.5/24"}
PUBLIC1 = {"name": "eth1", "hwaddr": "bc:24:11:00:00:04", "inet6": "2001:db8::5/64"}


@pytest.mark.parametrize(
    ("address", "internal"),
    [
        ("10.1.2.3", True),
        ("172.16.0.1", True),
        ("172.31.255.1", True),
        ("172.32.0.1", False),
        ("192.168.5.5", True),
        ("fd00::10", True),
        ("fc00::1", True),
        ("203.0.113.5", False),
        ("2001:db8::5", False),
    ],
)
def test_is_internal(address, internal):
    assert is_internal(address) is internal


def lookup(interfaces, *, probe, timeout: float = 10):
    api = FakeApi({"cluster/resources": resources(), INTERFACES: interfaces})
    online, _, _ = wait(api)
    clock = Clock()
    messages: list[str] = []
    found = find_ssh_address(
        PveReader(api),
        online,
        port=22,
        timeout=timeout,
        progress=messages.append,
        timing=Timing(sleep=clock.sleep, monotonic=clock.monotonic),
        ssh_probe=probe,
    )
    return found, messages, clock


def test_interface_addresses_lists_each_interface_in_order():
    online, _, _ = wait(FakeApi(online_responses()))
    addresses = interface_addresses(online.interfaces, online.waited_for)
    assert list(addresses.values()) == [["192.168.0.10"], ["fd00::10"]]


def test_the_internal_address_is_preferred_over_a_public_one():
    probed: list[str] = []

    def probe(address, port):
        probed.append(address)
        return True

    found, _, _ = lookup([LO, PUBLIC0, ETH1], probe=probe)
    assert found == "fd00::10"
    assert probed == ["fd00::10"]


def test_internal_addresses_are_retried_until_the_timeout():
    found, _, clock = lookup([LO, ETH0], probe=lambda a, p: False, timeout=5)
    assert found is None
    assert sum(clock.sleeps) == 5


def test_a_single_public_interface_is_tried_after_the_internal_ones():
    found, messages, _ = lookup([LO, ETH1, {**PUBLIC0, "name": "eth2"}], probe=lambda a, p: a == "203.0.113.5")
    assert found == "203.0.113.5"
    assert any("eth2 is the only interface with a public address" in m for m in messages)


def test_several_public_interfaces_are_not_guessed():
    probed: list[str] = []
    found, messages, _ = lookup([LO, PUBLIC0, PUBLIC1], probe=lambda a, p: probed.append(a) or False, timeout=0)
    assert found is None
    assert probed == []
    assert any("not guessing" in m for m in messages)


def test_no_public_address_and_no_answer_is_none_without_a_message():
    found, messages, _ = lookup([LO, ETH0], probe=lambda a, p: False, timeout=0)
    assert found is None
    assert messages == []


def test_no_ssh_address_message_names_the_options():
    online, _, _ = wait(FakeApi(online_responses()))
    text = _no_ssh_address(ALMA, online, 10, 22)
    assert "no SSH server answers on port 22 of CT 100 after 10 seconds" in text
    empty, _, _ = wait(FakeApi({"cluster/resources": resources(), INTERFACES: [LO]}))
    assert "has no network interface" in _no_ssh_address(ALMA, empty, 10, 22)


# --- the address the configuration gives the CT, and the node check before a pct login ----------------


def test_configured_addresses_are_the_static_ones_of_the_net_lines_in_order():
    api = FakeApi(
        {
            CONFIG: {
                "net1": "name=eth1,bridge=vmbr0,ip=10.1.0.5/24,ip6=auto",
                "net0": "name=eth0,bridge=vmbr0,ip=10.0.0.7/24,gw=10.0.0.1",
                "net2": "name=eth2,ip=dhcp",
                "hostname": "alma",
            }
        }
    )
    assert configured_addresses(PveReader(api), ALMA) == ["10.0.0.7", "10.1.0.5"]


def test_configured_addresses_skip_what_is_no_static_address_and_repeats():
    api = FakeApi(
        {
            CONFIG: {
                "net0": "ip=bogus,ip6=fe80::1,ip=10.0.0.7/24",
                "net1": 5,
                "netx": "ip=10.9.9.9/24",
                "net2": "ip=169.254.1.1/16",
                "net3": "ip=10.0.0.7/24",
            }
        }
    )
    assert configured_addresses(PveReader(api), ALMA) == ["10.0.0.7"]


def test_a_config_that_cannot_be_read_gives_no_configured_address():
    api = FakeApi({CONFIG: ResourceException(500, "Internal Server Error", "boom")})
    assert configured_addresses(PveReader(api), ALMA) == []


def test_a_configured_address_is_probed_first_and_a_reported_one_is_the_fallback():
    probed: list[str] = []
    api = FakeApi({"cluster/resources": resources(), INTERFACES: [LO, ETH0, ETH1]})
    online, _, _ = wait(api)
    clock = Clock()

    def probe(address, port):
        probed.append(address)
        return address == "192.168.0.10"  # the reported one answers; the configured one does not

    found = find_ssh_address(
        PveReader(api),
        online,
        port=22,
        timeout=0,
        progress=lambda text: None,
        timing=Timing(sleep=clock.sleep, monotonic=clock.monotonic),
        ssh_probe=probe,
        configured=["192.168.0.99"],
    )

    assert found == "192.168.0.10"
    assert probed[0] == "192.168.0.99"


def test_an_answering_configured_address_wins_over_the_reported_ones():
    probed: list[str] = []
    api = FakeApi({"cluster/resources": resources(), INTERFACES: [LO, ETH0, ETH1]})
    online, _, _ = wait(api)
    clock = Clock()

    found = find_ssh_address(
        PveReader(api),
        online,
        port=22,
        timeout=0,
        progress=lambda text: None,
        timing=Timing(sleep=clock.sleep, monotonic=clock.monotonic),
        ssh_probe=lambda address, port: probed.append(address) or True,
        configured=["192.168.0.99"],
    )

    assert found == "192.168.0.99"
    assert probed == ["192.168.0.99"]  # the reported addresses are not even tried


def test_a_pct_login_checks_the_node_before_it_is_used():
    checked: list[str] = []

    target = choose_connection(
        ALMA,
        via=VIA_PCT,
        addresses=[],
        ssh_port=22,
        node_login=NodeLogin("pve.example.invalid"),
        progress=lambda text: None,
        check_node=checked.append,
    )

    assert target.via == VIA_PCT
    assert checked == ["pve"]


def test_a_failed_node_check_stops_a_pct_login():
    def refuse(node):
        raise ShellError(f"the guest is on node {node}, but the SSH login reaches node other")

    with pytest.raises(ShellError, match="the guest is on node pve"):
        choose_connection(
            ALMA,
            via=VIA_PCT,
            addresses=[],
            ssh_port=22,
            node_login=NodeLogin("pve.example.invalid"),
            progress=lambda text: None,
            check_node=refuse,
        )


def test_an_ssh_login_does_not_check_the_node():
    checked: list[str] = []

    target = choose_connection(
        ALMA,
        via=VIA_SSH,
        addresses=["192.168.0.10"],
        ssh_port=22,
        node_login=None,
        progress=lambda text: None,
        check_node=checked.append,
    )

    assert target.address == "192.168.0.10"
    assert checked == []


def test_an_inventory_that_hangs_is_an_error_and_the_probe_has_a_timeout(infra):
    write_inventory(infra, "hosts = []\n")

    def hangs(argv, **kwargs):
        assert kwargs["timeout"] == INVENTORY_TIMEOUT
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    with pytest.raises(ConfigError, match="did not finish reading within 60 seconds"):
        inventory_has_hosts(infra, run=hangs)
