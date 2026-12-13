import threading
from types import SimpleNamespace

import pytest

from fake_pve import FakeApi, alma_responses, alma_shell, forbidden
from proxmox.ct_state import KIND_CT, KIND_VM, Guest, GuestKind, PveReader, guest_path
from proxmox.ssh import ShellError

ALMA = Guest(vmid=100, name="alma", node="pve", kind="lxc", status="running")


def test_nodes():
    reader = PveReader(FakeApi({"nodes": [{"node": "pve"}, {"node": "pve2"}]}))

    assert reader.nodes() == ["pve", "pve2"]


def test_nodes_of_an_empty_answer():
    assert PveReader(FakeApi({"nodes": None})).nodes() == []


def test_guests_lists_containers_and_virtual_machines_only():
    reader = PveReader(
        FakeApi(
            {
                "cluster/resources": [
                    {"type": "lxc", "vmid": 100, "name": "alma", "node": "pve", "status": "running"},
                    {"type": "qemu", "vmid": "200", "name": "db", "node": "pve2"},
                    {"type": "storage", "id": "storage/pve/local", "node": "pve"},
                    {"type": "lxc", "vmid": 101, "node": "pve"},
                ]
            }
        )
    )

    assert reader.guests() == [
        Guest(100, "alma", "pve", "lxc", "running"),
        Guest(200, "db", "pve2", "qemu", None),
        Guest(101, None, "pve", "lxc", None),
    ]


def test_guests_asks_for_virtual_guests_only():
    api = FakeApi({"cluster/resources": []})

    PveReader(api).guests()

    assert api.requests == [("GET", "cluster/resources", {"type": "vm"})]


def test_guests_of_an_empty_answer():
    assert PveReader(FakeApi({"cluster/resources": None})).guests() == []


def test_read_ct_without_the_firewall_does_not_ask_for_it():
    api = FakeApi(alma_responses())

    current = PveReader(api).read_ct(ALMA, with_firewall=False)

    assert current.guest is ALMA
    assert current.api_digest == "cfg-digest-1"
    assert current.canonical["hostname"] == "alma"
    assert "firewall" not in current.canonical
    assert current.slots.mount_points == {"/srv": "mp0"}
    assert [path for _, path, _ in api.requests] == ["nodes/pve/lxc/100/config"]


def test_read_ct_with_the_firewall():
    current = PveReader(FakeApi(alma_responses())).read_ct(ALMA, with_firewall=True)

    firewall = current.canonical["firewall"]
    assert firewall["options"] == {"enable": True, "radv": False}
    assert len(firewall["rules"]) == 6
    assert firewall["aliases"] == {} and firewall["ipsets"] == {}


def test_read_ct_reads_aliases_and_the_entries_of_every_ip_set():
    responses = alma_responses()
    base = "nodes/pve/lxc/100/firewall"
    responses[f"{base}/aliases"] = [{"name": "LAN", "cidr": "192.0.2.0/24", "comment": "x"}]
    responses[f"{base}/ipset"] = [
        {"name": "trusted", "comment": "ok"},
        {"name": "empty"},
    ]
    responses[f"{base}/ipset/trusted"] = [
        {"cidr": "198.51.100.7", "nomatch": 1},
        {"cidr": "192.0.2.0/24", "comment": "net"},
    ]
    responses[f"{base}/ipset/empty"] = None

    firewall = PveReader(FakeApi(responses)).read_ct(ALMA, with_firewall=True).canonical["firewall"]

    assert firewall["aliases"] == {"lan": {"name": "LAN", "cidr": "192.0.2.0/24", "comment": "x"}}
    assert firewall["ipsets"]["trusted"] == {
        "name": "trusted",
        "comment": "ok",
        "entries": [
            {"cidr": "192.0.2.0/24", "comment": "net"},
            {"cidr": "198.51.100.7/32", "nomatch": True},
        ],
    }
    assert firewall["ipsets"]["empty"] == {"name": "empty", "entries": []}


def test_read_ct_tolerates_empty_firewall_answers():
    responses = alma_responses()
    base = "nodes/pve/lxc/100/firewall"
    for suffix in ("options", "rules", "aliases", "ipset"):
        responses[f"{base}/{suffix}"] = None

    firewall = PveReader(FakeApi(responses)).read_ct(ALMA, with_firewall=True).canonical["firewall"]

    assert firewall == {"options": {}, "rules": [], "aliases": {}, "ipsets": {}}


def test_read_ct_lets_api_errors_through():
    responses = alma_responses()
    responses["nodes/pve/lxc/100/config"] = forbidden("config")

    with pytest.raises(Exception, match="403 Forbidden"):
        PveReader(FakeApi(responses)).read_ct(ALMA, with_firewall=False)


FIREWALL_LISTS = ("firewall/options", "firewall/rules", "firewall/aliases", "firewall/ipset")


class Lists:
    """A FakeApi in which the four firewall lists wait for each other: they only finish if they run at the same time."""

    def __init__(self, responses):
        self.inner = FakeApi(responses)
        self.barrier = threading.Barrier(len(FIREWALL_LISTS), timeout=5)  # BrokenBarrierError if one is read alone
        self.threads: set[int] = set()

    def __call__(self, path):
        resource = self.inner(path)
        if not path.endswith(FIREWALL_LISTS):
            return resource
        return SimpleNamespace(get=lambda **params: self._wait_then(resource, params))

    def _wait_then(self, resource, params):
        self.threads.add(threading.get_ident())
        self.barrier.wait()
        return resource.get(**params)


def test_the_firewall_lists_are_read_at_the_same_time():
    api = Lists(alma_responses())

    PveReader(api).read_ct(ALMA, with_firewall=True)

    assert len(api.threads) == 4  # one thread per list, all of them waiting at the barrier


def test_a_failed_firewall_read_raises_its_error():
    responses = alma_responses()
    responses["nodes/pve/lxc/100/firewall/rules"] = forbidden("rules")

    with pytest.raises(Exception, match="403 Forbidden"):
        PveReader(FakeApi(responses)).read_ct(ALMA, with_firewall=True)


def test_a_ct_without_a_digest():
    responses = alma_responses()
    del responses["nodes/pve/lxc/100/config"]["digest"]

    current = PveReader(FakeApi(responses)).read_ct(ALMA, with_firewall=False)

    assert current.api_digest is None


def test_read_ct_reads_the_raw_lxc_options_over_ssh():
    shell = alma_shell()

    current = PveReader(FakeApi(alma_responses()), shell).read_ct(ALMA, with_firewall=False, with_lxc=True)

    assert current.canonical["lxc"] == {"cgroup2": {"devices_allow": ["c 10:200 rwm"], "devices_deny": ["b *:* m"]}}
    assert shell.reads == [("pve", 100)]


def test_read_ct_does_not_use_ssh_unless_asked():
    shell = alma_shell()

    current = PveReader(FakeApi(alma_responses()), shell).read_ct(ALMA, with_firewall=False)

    assert "lxc" not in current.canonical
    assert shell.reads == []


def test_read_ct_without_an_ssh_login_cannot_read_raw_options():
    with pytest.raises(ShellError, match="no SSH login is configured"):
        PveReader(FakeApi(alma_responses())).read_ct(ALMA, with_firewall=False, with_lxc=True)


def test_read_ct_passes_on_ssh_errors():
    reader = PveReader(FakeApi(alma_responses()), alma_shell().__class__(error=ShellError("boom")))

    with pytest.raises(ShellError, match="boom"):
        reader.read_ct(ALMA, with_firewall=False, with_lxc=True)


def test_the_current_status_is_the_one_the_ct_reports_not_the_one_of_the_cluster_list():
    responses = alma_responses()
    responses["cluster/resources"][0]["status"] = "stopped"  # the list lags behind a start
    responses["nodes/pve/lxc/100/status/current"] = {"status": "running"}
    reader = PveReader(FakeApi(responses))
    listed = reader.find_guest(100)

    assert listed is not None and listed.status == "stopped"
    assert reader.with_current_status(listed).status == "running"


def test_a_ct_that_reports_no_status_keeps_the_listed_one():
    responses = alma_responses()
    responses["nodes/pve/lxc/100/status/current"] = {}
    reader = PveReader(FakeApi(responses))
    listed = reader.find_guest(100)

    assert listed is not None and reader.with_current_status(listed) == listed


def test_a_vm_is_read_below_its_own_api_path():
    vm = Guest(vmid=200, name="db", node="pve2", kind="qemu", status=None)
    reader = PveReader(FakeApi({"nodes/pve2/qemu/200/status/current": {"status": "running", "qmpstatus": "running"}}))

    assert reader.current(vm) == {"status": "running", "qmpstatus": "running"}
    assert reader.status(vm) == "running"
    assert reader.with_current_status(vm).status == "running"


# --- kinds and paths -------------------------------------------------------------------


def test_each_kind_has_its_noun_description_and_api_path_segment():
    assert (GuestKind.CT.noun, GuestKind.CT.description, GuestKind.CT.api) == ("CT", "a container", "lxc")
    assert (GuestKind.VM.noun, GuestKind.VM.description, GuestKind.VM.api) == ("VM", "a virtual machine", "qemu")


def test_guest_paths():
    assert guest_path("pve", KIND_CT) == "nodes/pve/lxc"
    assert guest_path("pve", "qemu") == "nodes/pve/qemu"
    assert guest_path("pve", KIND_CT, 100) == "nodes/pve/lxc/100"
    assert guest_path("pve", KIND_VM, 101, "status", "start") == "nodes/pve/qemu/101/status/start"
    assert guest_path("pve", KIND_CT, "{vmid}", "firewall") == "nodes/pve/lxc/{vmid}/firewall"
    assert guest_path("pve", KIND_CT, 100, "rules", 3) == "nodes/pve/lxc/100/rules/3"


def test_a_guest_path_needs_a_kind_of_guest():
    with pytest.raises(ValueError, match="storage"):
        guest_path("pve", "storage", 100)


def test_a_guest_knows_its_path_noun_and_label():
    vm = Guest(vmid=200, name="db", node="pve2", kind="qemu", status=None)

    assert (ALMA.noun, ALMA.label, ALMA.path()) == ("CT", "CT 100 - alma", "nodes/pve/lxc/100")
    assert (vm.noun, vm.label, vm.path("config")) == ("VM", "VM 200 - db", "nodes/pve2/qemu/200/config")
    assert ALMA.is_ct and not vm.is_ct
