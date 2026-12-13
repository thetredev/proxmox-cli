"""Reading the current state of guests (containers, and virtual machines as far as they are listed)
through the Proxmox API (read-only), and the API paths of a guest (``guest_path``)."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any

lazy from proxmoxer import ResourceException

from proxmox.ct_model import Slots, config_from_api
from proxmox.ct_raw import lxc_from_conf
from proxmox.firewall import firewall_digests, firewall_from_api
from proxmox.pve import Api
from proxmox.ssh import Shell, ShellError
from proxmox.vm_model import config_from_api as vm_config_from_api


class GuestKind(StrEnum):
    """A kind of guest; the value is the API's own word for it, which is also its API path segment."""

    CT = "lxc"  # a container
    VM = "qemu"  # a virtual machine

    @property
    def noun(self) -> str:
        """How messages name a guest of this kind: ``CT``, ``VM``."""
        return "CT" if self is GuestKind.CT else "VM"

    @property
    def command(self) -> str:
        """The command group that manages this kind: ``ct``, ``vm``."""
        return "ct" if self is GuestKind.CT else "vm"

    @property
    def description(self) -> str:
        """What a guest of this kind is, in a sentence: ``a container``, ``a virtual machine``."""
        return "a container" if self is GuestKind.CT else "a virtual machine"

    @property
    def name_option(self) -> str:
        """The option of a definition that holds the guest's name: ``hostname`` of a CT, ``name`` of a VM."""
        return "hostname" if self is GuestKind.CT else "name"

    @property
    def api(self) -> str:
        """The segment of the API path: ``nodes/<node>/lxc/<vmid>``, ``nodes/<node>/qemu/<vmid>``."""
        return self.value


KIND_CT, KIND_VM = GuestKind.CT, GuestKind.VM


def guest_path(node: str, kind: str, vmid: int | str | None = None, *more: str | int) -> str:
    """The API path of a guest, or below it: ``guest_path("pve", "lxc", 100, "status", "start")`` is
    ``nodes/pve/lxc/100/status/start``. Without ``vmid`` it is where a new guest of the kind is created
    (``nodes/pve/lxc``). ``vmid`` may be ``plan_model.VMID_PLACEHOLDER``.
    """
    parts = ["nodes", node, GuestKind(kind).api]
    if vmid is not None:
        parts += [str(vmid), *(str(part) for part in more)]
    return "/".join(parts)


class GuestStatus(StrEnum):
    """The states this tool acts on. ``Guest.status`` stays text: the API may report others."""

    RUNNING = "running"
    STOPPED = "stopped"


FIREWALL_READS = 4  # the firewall's lists (options, rules, aliases, IP sets) are read at the same time


@dataclass(frozen=True, slots=True)
class Guest:
    """A container or virtual machine, as listed in the cluster resources."""

    vmid: int
    name: str | None
    node: str
    kind: str  # a GuestKind (the API's own word, compared as text)
    status: str | None  # a GuestStatus, or another state the API reports (None: unknown)

    @property
    def is_ct(self) -> bool:
        """Whether this is a container."""
        return self.kind == KIND_CT

    @property
    def noun(self) -> str:
        """``CT`` or ``VM``, by its kind."""
        return GuestKind(self.kind).noun

    @property
    def label(self) -> str:
        """How messages name it: ``CT 100 - alma``, ``VM 101 - db``."""
        return f"{self.noun} {self.vmid} - {self.name}"

    def path(self, *more: str | int) -> str:
        """Its API path, or one below it: ``guest.path("config")`` is ``nodes/pve/lxc/100/config``."""
        return guest_path(self.node, self.kind, self.vmid, *more)


@dataclass(slots=True)
class CurrentCt:
    """A live guest (a container or a virtual machine) in canonical form."""

    guest: Guest
    canonical: dict[str, Any]
    slots: Slots
    api_digest: str | None  # Proxmox's digest of the CT config
    firewall_digests: dict[str, Any] = field(default_factory=dict)  # Proxmox's digests of the firewall's objects


class PveReader:
    """Read-only access to the Proxmox API (``GET`` requests only).

    ``api`` is a proxmoxer ``ProxmoxAPI`` (or anything with the same ``api(path).get(**params)``).
    ``shell`` reads the raw LXC options, which the API does not show; it is None if no SSH login
    is configured.
    """

    def __init__(self, api: Api, shell: Shell | None = None) -> None:
        """Read through ``api``; ``shell`` is only needed for the raw options of a CT."""
        self._api = api
        self.shell = shell

    def get(self, path: str, **params: Any) -> Any:
        """GET ``path`` of the API."""
        return self._api(path).get(**params)

    def nodes(self) -> list[str]:
        """The names of the nodes of the cluster."""
        return [item["node"] for item in self.get("nodes") or []]

    def guests(self) -> list[Guest]:
        """All containers and virtual machines of the cluster."""
        return [
            Guest(
                vmid=int(item["vmid"]),
                name=item.get("name"),
                node=item["node"],
                kind=item["type"],
                status=item.get("status"),
            )
            for item in self.get("cluster/resources", type="vm") or []
            if item.get("type") in (KIND_CT, KIND_VM)
        ]

    def find_guest(self, vmid: int) -> Guest | None:
        """The CT or VM with ID ``vmid``, or None if the cluster has none."""
        return next((guest for guest in self.guests() if guest.vmid == vmid), None)

    def current(self, guest: Guest) -> dict[str, Any]:
        """What the guest's node says about it right now (``status``, ``name``, ...), by its kind.

        One small request about one guest; the cluster resources list every guest and lag behind.
        """
        return dict(self.get(guest.path("status", "current")) or {})

    def status(self, guest: Guest) -> str | None:
        """The state the guest itself reports right now (``running``, ``stopped``, ...)."""
        return self.current(guest).get("status")

    def with_current_status(self, guest: Guest) -> Guest:
        """``guest`` with the state it reports itself: the cluster list lags a power change by seconds."""
        status = self.status(guest)
        return replace(guest, status=status) if status else guest

    def read_ct(self, guest: Guest, *, with_firewall: bool, with_lxc: bool = False) -> CurrentCt:
        """The config of a container and, if asked, its firewall and raw LXC options."""
        config = self.get(guest.path("config"))
        canonical, slots = config_from_api(config)
        digests: dict[str, Any] = {}
        if with_firewall:
            canonical["firewall"], digests = self._read_firewall(guest.path("firewall"))
        if with_lxc:
            if self.shell is None:
                raise ShellError("raw LXC options are read over SSH, but no SSH login is configured")
            canonical["lxc"] = lxc_from_conf(self.shell.read_ct_config(guest.node, guest.vmid))
        return CurrentCt(guest, canonical, slots, config.get("digest"), digests)

    def read_vm(self, guest: Guest, *, with_firewall: bool, with_lxc: bool = False) -> CurrentCt:
        """The config of a VM (with pending changes applied) and, if asked, its firewall.

        ``with_lxc`` is the CT's raw options: a VM has none (the parameter is what ``GuestType.read_current`` passes).
        """
        config = self.get(guest.path("config"))
        canonical, slots = vm_config_from_api(config)
        digests: dict[str, Any] = {}
        if with_firewall:
            canonical["firewall"], digests = self._read_firewall(guest.path("firewall"))
        return CurrentCt(guest, canonical, slots, config.get("digest"), digests)

    def _read_firewall(self, base: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """The firewall in canonical form, and the digests Proxmox gave its objects.

        The four lists are independent, so they are read at the same time (``FIREWALL_READS`` threads); the details
        of each IP set come after its list. A failed read raises the error of that read.
        """
        with ThreadPoolExecutor(max_workers=FIREWALL_READS) as pool:
            ipset_list = pool.submit(self.get, f"{base}/ipset")
            options_read = pool.submit(self.get, f"{base}/options")
            rules_read = pool.submit(self.get, f"{base}/rules")
            aliases_read = pool.submit(self.get, f"{base}/aliases")
            entries = ipset_list.result() or []
            details = {entry["name"]: pool.submit(self.get, f"{base}/ipset/{entry['name']}") for entry in entries}
            ipsets = {entry["name"]: (entry, details[entry["name"]].result() or []) for entry in entries}
            options = options_read.result() or {}
            rules = rules_read.result() or []
            aliases = aliases_read.result() or []
        return firewall_from_api(options, rules, aliases, ipsets), firewall_digests(options, rules, aliases, ipsets)


def does_not_exist(error: ResourceException) -> bool:
    """Whether an API error says the CT is not there (404, or Proxmox's 500 "does not exist")."""
    return error.status_code == 404 or "does not exist" in f"{error.status_message} {error.content}"
