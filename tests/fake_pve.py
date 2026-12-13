"""A fake Proxmox API for tests: ``api(path).get(**params)`` answered from a dict of responses.

Never touches the network. ``FakeApi.requests`` records every request so tests can assert that
planning only reads.
"""

import copy
import re
from typing import Any

from proxmoxer import ResourceException

from proxmox.plan_model import CHECK_OK, Check
from proxmox.ssh import ShellError

TEMPLATE = "local:vztmpl/almalinux-10-default_20250930_amd64.tar.xz"

# CT 100 "alma" exactly as the Proxmox API returns it for tests/ct/almalinux.hcl (plus the values
# Proxmox generates itself: MAC addresses, volume names, the digest).
ALMA_CONFIG: dict[str, Any] = {
    "arch": "amd64",
    "cores": 1,
    "description": "## Some AlmaLinux CT\n",
    "dev0": "/dev/net/tun",
    "digest": "cfg-digest-1",
    "features": "nesting=1",
    "hostname": "alma",
    "memory": 512,
    "mp0": "ct:subvol-100-disk-1,backup=1,mountoptions=discard;lazytime;noatime;nosuid,mp=/srv,size=1G",
    "net0": "name=eth0,bridge=vmbr0,firewall=1,gw6=2001:db8::2,hwaddr=BC:24:11:BB:F1:46,ip6=2001:db8::10/64,type=veth",
    "net1": "name=eth1,bridge=vmbr1,firewall=1,hwaddr=BC:24:11:24:75:8D,ip=dhcp,ip6=dhcp,type=veth",
    "onboot": 1,
    "ostype": "centos",
    "rootfs": "ct:subvol-100-disk-0,mountoptions=discard;lazytime;noatime;nosuid,size=8G",
    "searchdomain": "infra.example.com",
    "swap": 128,
    "unprivileged": 1,
}

ALMA_RULES: list[dict[str, Any]] = [
    {
        "pos": 0,
        "type": "in",
        "action": "ACCEPT",
        "iface": "net1",
        "ipversion": 6,
        "proto": "ipv6-icmp",
        "log": "nolog",
        "enable": 1,
        "digest": "r",
    },
    {
        "pos": 1,
        "type": "in",
        "action": "ACCEPT",
        "iface": "net1",
        "macro": "DNS",
        "log": "nolog",
        "enable": 1,
        "digest": "r",
    },
    {
        "pos": 2,
        "type": "in",
        "action": "ACCEPT",
        "iface": "net0",
        "ipversion": "6",
        "proto": "udp",
        "dest": "2001:db8::10/128",
        "dport": "51820",
        "log": "nolog",
        "enable": 1,
        "digest": "r",
    },
    {"pos": 3, "type": "group", "action": "http", "iface": "net1", "enable": 1, "digest": "r"},
    {
        "pos": 4,
        "type": "in",
        "action": "ACCEPT",
        "iface": "net1",
        "macro": "DNS",
        "log": "nolog",
        "enable": 1,
        "digest": "r",
    },
    {
        "pos": 5,
        "type": "in",
        "action": "ACCEPT",
        "iface": "net1",
        "macro": "DHCPv6",
        "log": "nolog",
        "enable": 1,
        "digest": "r",
    },
]


class FakeResource:
    def __init__(self, api: FakeApi, path: str) -> None:
        self._api = api
        self._path = path

    def get(self, **params: Any) -> Any:
        return self._api.request("GET", self._path, params)

    def post(self, **params: Any) -> Any:
        return self._api.request("POST", self._path, params)

    def put(self, **params: Any) -> Any:
        return self._api.request("PUT", self._path, params)

    def delete(self, **params: Any) -> Any:
        return self._api.request("DELETE", self._path, params)


class FakeApi:
    """Answers requests from ``responses`` (value, exception or callable(**params)).

    GET responses are keyed by path; writes by ``"<METHOD> <path>"`` and succeed with ``None``
    unless a response is given. ``on_write(method, path, params)`` runs after every write, so a
    test can change what later reads return.
    """

    def __init__(self, responses: dict[str, Any], *, on_write: Any = None) -> None:
        self.responses = responses
        self.on_write = on_write
        self.requests: list[tuple[str, str, dict[str, Any]]] = []

    def __call__(self, path: str) -> FakeResource:
        return FakeResource(self, path)

    @property
    def writes(self) -> list[tuple[str, str, dict[str, Any]]]:
        """The changes of the CT; the safety snapshots around them are in ``snapshot_writes``."""
        return [r for r in self.requests if r[0] != "GET" and "/snapshot" not in r[1]]

    @property
    def snapshot_writes(self) -> list[tuple[str, str, dict[str, Any]]]:
        return [r for r in self.requests if r[0] != "GET" and "/snapshot" in r[1]]

    def request(self, method: str, path: str, params: dict[str, Any]) -> Any:
        self.requests.append((method, path, params))
        key = path if method == "GET" else f"{method} {path}"
        if method == "GET" and key not in self.responses:
            derived = _CURRENT.fullmatch(path)
            if derived and "cluster/resources" in self.responses:
                return self._current(int(derived[2]), derived[1])
            raise ResourceException(404, "Not Found", f"no such path: {path}")
        value = self.responses.get(key)
        if callable(value):
            value = value(**params)
        if isinstance(value, Exception):
            raise value
        if method != "GET" and self.on_write is not None:
            self.on_write(method, path, params)
        return copy.deepcopy(value)

    def _current(self, vmid: int, kind: str = "lxc") -> dict[str, Any]:
        """``status/current`` of a guest that the test did not script: what the cluster list says."""
        listed = self.responses["cluster/resources"]
        listed = listed(type="vm") if callable(listed) else listed
        if isinstance(listed, Exception):
            raise listed
        for item in listed or []:
            if item.get("vmid") == vmid:
                return {"vmid": vmid, "name": item.get("name"), "status": item.get("status")}
        raise ResourceException(
            500, "Internal Server Error", f"Configuration file 'nodes/pve/{kind}/{vmid}.conf' does not exist"
        )


# A guest's own state: unless a test scripts it, FakeApi answers it from the cluster resources.
_CURRENT = re.compile(r"nodes/[^/]+/(lxc|qemu)/([0-9]+)/status/current")


def forbidden(path: str = "") -> ResourceException:
    return ResourceException(403, "Forbidden", f"Permission check failed {path}".strip())


def node_responses(*, node: str = "pve") -> dict[str, Any]:
    """A node with the template, storages, bridges and security group the almalinux CT needs."""

    def storage_content(content: str | None = None, **_: Any) -> list[dict[str, str]]:
        if content == "vztmpl":
            return [{"volid": TEMPLATE, "content": "vztmpl"}]
        return []

    return {
        "nodes": [{"node": node}],
        "cluster/resources": [],
        f"nodes/{node}/storage": [
            {"storage": "local", "content": "iso,vztmpl,backup,snippets", "enabled": 1},
            {"storage": "ct", "content": "rootdir,images", "enabled": 1},
        ],
        f"nodes/{node}/storage/local/content": storage_content,
        f"nodes/{node}/storage/ct/content": [
            {"volid": "ct:subvol-100-disk-0"},
            {"volid": "ct:subvol-100-disk-1"},
        ],
        f"nodes/{node}/network": [
            {"iface": "vmbr0", "type": "bridge"},
            {"iface": "vmbr1", "type": "bridge"},
            {"iface": "eth0", "type": "eth"},
        ],
        "pools": [{"poolid": "prod"}],
        "cluster/firewall/groups": [{"group": "http"}],
        "cluster/firewall/aliases": [],
        "cluster/firewall/ipset": [],
        "cluster/sdn/vnets": [],
    }


def alma_responses(*, node: str = "pve", vmid: int = 100) -> dict[str, Any]:
    """A node on which CT ``vmid`` "alma" exists and matches tests/ct/almalinux.hcl."""
    responses = node_responses(node=node)
    base = f"nodes/{node}/lxc/{vmid}"
    responses["cluster/resources"] = [{"type": "lxc", "vmid": vmid, "name": "alma", "node": node, "status": "running"}]
    responses[f"{base}/config"] = copy.deepcopy(ALMA_CONFIG)
    responses[f"{base}/firewall/options"] = {"enable": 1, "radv": 0, "digest": "fw-digest-1"}
    responses[f"{base}/firewall/rules"] = copy.deepcopy(ALMA_RULES)
    responses[f"{base}/firewall/aliases"] = []
    responses[f"{base}/firewall/ipset"] = []
    return responses


# VM 200 "debian" exactly as the Proxmox API returns it for tests/vm/debian.hcl (plus the values Proxmox generates
# itself: the volume names, the CD-ROM drive, the generated IDs, the digest).
DEBIAN_CONFIG: dict[str, Any] = {
    "acpi": 1,
    "agent": "1",
    "bios": "ovmf",
    "boot": "order=scsi0;net0",
    "cores": 2,
    "cpu": "host",
    "description": "Debian lab VM\n",
    "digest": "vm-digest-1",
    "efidisk0": "vmdata:vm-200-disk-0,efitype=4m,pre-enrolled-keys=1,size=4M",
    "ide2": "none,media=cdrom",
    "machine": "q35",
    "memory": 2048,
    "meta": "creation-qemu=9.0.2,ctime=1765000000",
    "name": "debian",
    "net0": "virtio=BC:24:11:AA:BB:01,bridge=vmbr0,firewall=1",
    "onboot": 1,
    "ostype": "l26",
    "scsi0": "vmdata:vm-200-disk-1,discard=on,iothread=1,size=32G",
    "scsihw": "virtio-scsi-single",
    "smbios1": "uuid=5e9b3c9a-7b3c-4f4e-8f3a-0a1b2c3d4e5f",
    "tags": "debian;lab",
    "vmgenid": "0b2c4d6e-8f10-4a2b-9c3d-5e7f9a1b3c5d",
}

DEBIAN_RULES: list[dict[str, Any]] = [
    {
        "pos": 0,
        "type": "in",
        "action": "ACCEPT",
        "iface": "net0",
        "proto": "tcp",
        "dport": "22",
        "log": "nolog",
        "enable": 1,
        "digest": "r",
    }
]

# The config file of CT 100 "alma" on the node: what the API shows, plus the raw lxc.* lines of
# tests/ct/almalinux.hcl, then a snapshot section that must never be touched.
ALMA_CONF = """\
arch: amd64
cores: 1
hostname: alma
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.cgroup2.devices.deny: b *:* m
lxc.apparmor.profile: unconfined
memory: 512
ostype: centos

[before-update]
arch: amd64
lxc.cgroup2.devices.allow: c 226:0 rw
snaptime: 1765000000
"""
NEW_CONF = "arch: amd64\nhostname: alma\nostype: centos\n"  # a CT that was just created


def vm_node_responses(*, node: str = "pve") -> dict[str, Any]:
    """A node with the storages, bridges and disk image the debian VM needs."""
    responses = node_responses(node=node)
    responses[f"nodes/{node}/storage"] = [
        {"storage": "local", "content": "iso,vztmpl,backup,snippets,import", "enabled": 1},
        {"storage": "vmdata", "content": "images,rootdir", "enabled": 1},
        {"storage": "isos", "content": "iso", "enabled": 1},
    ]

    def local_content(content: str | None = None, **_: Any) -> list[dict[str, str]]:
        if content == "import":
            return [{"volid": "local:import/debian-13-genericcloud-amd64.qcow2", "content": "import"}]
        return []

    responses[f"nodes/{node}/storage/local/content"] = local_content
    responses[f"nodes/{node}/storage/vmdata/content"] = [
        {"volid": "vmdata:vm-200-disk-0"},
        {"volid": "vmdata:vm-200-disk-1"},
        {"volid": "vmdata:vm-205-disk-1"},
        {"volid": "vmdata:vm-205-disk-2"},
    ]
    return responses


def debian_responses(*, node: str = "pve", vmid: int = 200) -> dict[str, Any]:
    """A node on which VM ``vmid`` "debian" exists and matches tests/vm/debian.hcl."""
    responses = vm_node_responses(node=node)
    base = f"nodes/{node}/qemu/{vmid}"
    responses["cluster/resources"] = [
        {"type": "qemu", "vmid": vmid, "name": "debian", "node": node, "status": "running"}
    ]
    responses[f"{base}/config"] = copy.deepcopy(DEBIAN_CONFIG)
    responses[f"{base}/firewall/options"] = {"enable": 1, "digest": "fw-digest-1"}
    responses[f"{base}/firewall/rules"] = copy.deepcopy(DEBIAN_RULES)
    responses[f"{base}/firewall/aliases"] = []
    responses[f"{base}/firewall/ipset"] = []
    return responses


class FakeShell:
    """Stand-in for ``NodeShell``: CT config files in memory; never opens a connection.

    ``files`` maps ``(node, vmid)`` to the file's text; a CT that is not in it reads as a CT that
    was just created. ``writes`` records ``(node, vmid, text)``. ``error`` is raised by every call.
    """

    def __init__(self, files: dict[tuple[str, int], str] | None = None, *, error: Exception | None = None) -> None:
        self.files = files if files is not None else {}
        self.error = error
        self.reads: list[tuple[str, int]] = []
        self.writes: list[tuple[str, int, str]] = []

    def run(self, command, *, stdin=None, timeout=None, on_output=None):
        raise AssertionError(f"this fake runs no commands: {command}")  # subclasses answer them

    def check(self) -> Check:
        if self.error:
            return Check("lxc", "failed", str(self.error))
        return Check("lxc", CHECK_OK, "raw LXC options are written over SSH as root@pve")

    def ensure_node(self, node: str) -> None:
        """A fake node is the node: nothing to check."""

    def read_ct_config(self, node: str, vmid: int) -> str:
        if self.error:
            raise self.error
        self.reads.append((node, vmid))
        return self.files.get((node, vmid), NEW_CONF)

    def write_ct_config(self, node: str, vmid: int, previous: str, text: str) -> None:
        if self.error:
            raise self.error
        if previous != self.files.get((node, vmid), NEW_CONF):
            raise ShellError(f"/etc/pve/nodes/{node}/lxc/{vmid}.conf changed while it was being updated")
        self.files[(node, vmid)] = text
        self.writes.append((node, vmid, text))


def alma_shell() -> FakeShell:
    """A node on which CT 100 has the raw lxc.* lines of tests/ct/almalinux.hcl."""
    return FakeShell({("pve", 100): ALMA_CONF})
