"""Checks of the configured options against the node: does the template exist, the storage, ...

Every check yields a ``Check`` that is ``ok``, ``failed`` or ``unchecked``. Unchecked means the
answer could not be found through the API (a missing permission, or the question needs a shell on
the node, like whether a device file exists); it is reported, never silently treated as fine.
"""

from collections.abc import Callable, Mapping
from typing import Any

lazy from proxmoxer import ResourceException

from proxmox.ct_state import PveReader
from proxmox.firewall import ALIAS_REFERENCE
from proxmox.model_common import touched_options
from proxmox.plan_model import (
    CHECK_FAILED,
    CHECK_OK,
    CHECK_UNCHECKED,
    OP_ADD,
    OP_CHANGE,
    Change,
    Check,
    Op,
    parse_change_path,
)

_BRIDGE_TYPES = ("bridge", "OVSBridge")
_SHELL = "needs shell access to the node"


class Unavailable(Exception):
    """A lookup that the API did not answer (for example for lack of permission)."""


class Probe:
    """Cached, read-only lookups on one node; failures surface as ``Unavailable``."""

    def __init__(self, reader: PveReader, node: str) -> None:
        """Remember the reader and the node the lookups go to."""
        self._reader = reader
        self._node = node
        self._cache: dict[tuple[str, tuple[tuple[str, Any], ...]], Any] = {}

    def _fetch(self, path: str, **params: Any) -> Any:
        key = (path, tuple(sorted(params.items())))
        if key not in self._cache:
            try:
                self._cache[key] = self._reader.get(path, **params) or []
            except ResourceException as exc:
                self._cache[key] = Unavailable(f"{exc.status_code} {exc.status_message}")
        result = self._cache[key]
        if isinstance(result, Unavailable):
            raise result
        return result

    def storages(self) -> dict[str, Mapping[str, Any]]:
        """The storages of the node by ID."""
        return {item["storage"]: item for item in self._fetch(f"nodes/{self._node}/storage")}

    def volumes(self, storage: str, content: str | None = None) -> set[str]:
        """The volume IDs on ``storage`` (of one content type, if given)."""
        params = {"content": content} if content else {}
        items = self._fetch(f"nodes/{self._node}/storage/{storage}/content", **params)
        return {item["volid"] for item in items}

    def bridges(self) -> set[str]:
        """The bridges and bridge-like devices of the node."""
        items = self._fetch(f"nodes/{self._node}/network")
        return {item["iface"] for item in items if item.get("type") in _BRIDGE_TYPES}

    def vnets(self) -> set[str]:
        """The SDN vnets of the cluster."""
        return {item["vnet"] for item in self._fetch("cluster/sdn/vnets")}

    def pools(self) -> set[str]:
        """The resource pools of the cluster."""
        return {item["poolid"] for item in self._fetch("pools")}

    def groups(self) -> set[str]:
        """The firewall security groups of the cluster."""
        return {item["group"] for item in self._fetch("cluster/firewall/groups")}

    def cluster_aliases(self) -> set[str]:
        """The names of the cluster firewall aliases (lower case)."""
        return {item["name"].lower() for item in self._fetch("cluster/firewall/aliases")}

    def cluster_ipsets(self) -> set[str]:
        """The names of the cluster firewall IP sets (lower case)."""
        return {item["name"].lower() for item in self._fetch("cluster/firewall/ipset")}


def ok(subject: str, detail: str) -> Check:
    """A passed check."""
    return Check(subject, CHECK_OK, detail)


def failed(subject: str, detail: str) -> Check:
    """A failed check; it blocks an apply."""
    return Check(subject, CHECK_FAILED, detail)


def guarded(subject: str, lookup: Callable[[], list[Check]]) -> list[Check]:
    """Run ``lookup``; if the node cannot be read, return an ``unchecked`` check instead of failing."""
    try:
        return lookup()
    except Unavailable as exc:
        return [Check(subject, CHECK_UNCHECKED, f"could not be checked: {exc}")]


def run_checks(
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    changes: list[Change],
    probe: Probe,
    *,
    create: bool,
) -> list[Check]:
    """Check everything the plan is going to apply (everything, for a new CT)."""
    scope = touched_options(changes)
    checks: list[Check] = []

    if create:
        checks.extend(_check_create_options(desired, probe))
    else:
        checks.extend(_check_immutable(changes))

    if "rootfs" in scope and create:
        checks.extend(_check_volume("rootfs", desired["rootfs"], probe))
    for label in new_items(changes, "mount_point", desired.get("mount_points", {}), create):
        checks.extend(_check_volume(f"mount_point[{label}]", desired["mount_points"][label], probe))
    for label in new_items(changes, "device", desired.get("devices", {}), create):
        checks.append(Check(f"device[{label}]", CHECK_UNCHECKED, f"whether {label} exists {_SHELL}"))
    for label in bridge_changes(changes, desired.get("networks", {}), create):
        checks.extend(check_bridge(label, desired["networks"][label]["bridge"], probe))
    if "hookscript" in scope and desired.get("hookscript"):  # not when it is removed
        checks.extend(_check_hookscript(desired["hookscript"], probe))
    if "timezone" in scope and desired.get("timezone") not in (None, "host", "UTC"):  # None: it is removed
        detail = f"whether the zone {desired['timezone']!r} exists {_SHELL}"
        checks.append(Check("timezone", CHECK_UNCHECKED, detail))
    if "firewall" in scope:
        checks.extend(check_firewall_references(desired, current, probe))
    return checks


def _check_create_options(desired: Mapping[str, Any], probe: Probe) -> list[Check]:
    checks: list[Check] = []
    if "ostemplate" not in desired:
        checks.append(failed("ostemplate", "required to create a new CT"))
    else:
        checks.extend(_check_ostemplate(desired["ostemplate"], probe))
    if "pool" in desired:
        checks.extend(guarded("pool", lambda: check_pool(desired["pool"], probe)))
    return checks


def _check_ostemplate(template: str, probe: Probe) -> list[Check]:
    subject = "ostemplate"
    if template.startswith("/"):
        return [Check(subject, CHECK_UNCHECKED, f"whether the file {template} exists {_SHELL}")]
    storage = template.partition(":")[0]

    def lookup() -> list[Check]:
        entry = probe.storages().get(storage)
        if entry is None:
            return [failed(subject, missing_storage(storage))]
        if "vztmpl" not in str(entry.get("content", "")).split(","):
            return [failed(subject, f"storage {storage!r} does not allow container templates")]
        if template not in probe.volumes(storage, "vztmpl"):
            return [failed(subject, f"{template} does not exist (see: pveam list {storage})")]
        return [ok(subject, f"{template} exists")]

    return guarded(subject, lookup)


def missing_storage(storage: str) -> str:
    """The message for a storage that is not on the node."""
    return f"storage {storage!r} does not exist on the node (or the token cannot see it)"


def check_pool(pool: str, probe: Probe) -> list[Check]:
    """Check that the resource pool exists."""
    if pool in probe.pools():
        return [ok("pool", f"pool {pool!r} exists")]
    return [failed("pool", f"pool {pool!r} does not exist")]


def _check_volume(subject: str, body: Mapping[str, Any], probe: Probe) -> list[Check]:
    """A rootfs or mount point: its storage must allow container volumes, or the volume exist."""
    volume = body.get("volume")
    if volume is not None and volume.startswith("/"):
        return [Check(f"{subject}.volume", CHECK_UNCHECKED, f"whether {volume} exists {_SHELL}")]
    storage = body["storage"] if volume is None else volume.partition(":")[0]
    subject = f"{subject}.{'storage' if volume is None else 'volume'}"

    def lookup() -> list[Check]:
        entry = probe.storages().get(storage)
        if entry is None:
            return [failed(subject, missing_storage(storage))]
        if volume is None:
            if "rootdir" not in str(entry.get("content", "")).split(","):
                return [failed(subject, f"storage {storage!r} does not allow container volumes")]
            return [ok(subject, f"storage {storage!r} allows container volumes")]
        if volume not in probe.volumes(storage):
            return [failed(subject, f"volume {volume} does not exist")]
        return [ok(subject, f"volume {volume} exists")]

    return guarded(subject, lookup)


def check_bridge(label: str, bridge: str, probe: Probe) -> list[Check]:
    """Check that the bridge exists on the node (or is an SDN vnet)."""
    subject = f"network[{label}].bridge"

    def lookup() -> list[Check]:
        if bridge in probe.bridges():
            return [ok(subject, f"bridge {bridge!r} exists")]
        try:
            if bridge in probe.vnets():
                return [ok(subject, f"{bridge!r} is an SDN virtual network")]
        except Unavailable:
            pass
        return [failed(subject, f"bridge {bridge!r} does not exist on the node")]

    return guarded(subject, lookup)


def _check_hookscript(volume: str, probe: Probe) -> list[Check]:
    storage = volume.partition(":")[0]

    def lookup() -> list[Check]:
        entry = probe.storages().get(storage)
        if entry is None:
            return [failed("hookscript", missing_storage(storage))]
        if volume not in probe.volumes(storage, "snippets"):
            return [failed("hookscript", f"{volume} does not exist (storage content: snippets)")]
        return [ok("hookscript", f"{volume} exists")]

    return guarded("hookscript", lookup)


def new_items(changes: list[Change], name: str, items: Mapping[str, Any], create: bool) -> list[str]:
    """Labels of collection items that are being added (all of them for a new CT)."""
    if create:
        return list(items)
    labels = []
    for change in changes:
        item = parse_change_path(change.path)
        if item is not None and item.name == name and item.key is None and change.op == OP_ADD:
            labels.append(item.label)
    return labels


def bridge_changes(changes: list[Change], networks: Mapping[str, Any], create: bool) -> list[str]:
    """The bridges a plan adds or changes, which need checking (all of them for a new guest)."""
    if create:
        return [label for label, body in networks.items() if "bridge" in body]
    labels = []
    for change in changes:
        item = parse_change_path(change.path)
        if item is None or item.name != "network" or change.op not in (OP_ADD, OP_CHANGE):
            continue
        if (item.key is None and "bridge" in networks[item.label]) or item.key == "bridge":
            labels.append(item.label)
    return list(dict.fromkeys(labels))


def _check_immutable(changes: list[Change]) -> list[Check]:
    """What cannot be changed on an existing CT, and what can only grow."""
    checks: list[Check] = []
    for change in changes:
        if change.path == "unprivileged":
            checks.append(failed(change.path, "cannot be changed after the CT was created"))
        item = parse_change_path(change.path)
        is_disk = change.path.startswith("rootfs.") or (item is not None and item.name == "mount_point")
        if not is_disk:
            continue
        match (change.path.rsplit(".", 1)[-1], change.op, change.note):
            case ("storage" | "volume", Op.CHANGE, _):
                detail = "moving or replacing a volume is not part of this plan (use pct move-volume)"
                checks.append(failed(change.path, detail))
            case ("size", _, "shrink"):
                checks.append(failed(change.path, f"cannot shrink {change.before} to {change.after}"))
            case ("size", _, _):
                checks.append(ok(change.path, f"grows from {change.before} to {change.after}"))
    return checks


def _reference(spec: str) -> tuple[str, str | None, str] | None:
    """The alias or IP set a ``source``/``dest`` refers to: (kind, scope, lowercase name)."""
    if spec.startswith("+"):
        scope, _, name = spec[1:].rpartition("/")
        return ("ipset", scope or None, name.lower())
    match = ALIAS_REFERENCE.fullmatch(spec)
    if match:
        return ("alias", match["scope"], match["name"].lower())
    return None


def check_firewall_references(
    desired: Mapping[str, Any], current: Mapping[str, Any], probe: Probe, noun: str = "CT"
) -> list[Check]:
    """Check that the aliases, IP sets and groups the firewall rules name exist."""
    wanted = desired.get("firewall", {})
    have = current.get("firewall", {})
    local = {
        "alias": set(wanted.get("aliases", have.get("aliases", {}))),
        "ipset": set(wanted.get("ipsets", have.get("ipsets", {}))),
    }
    datacenter = {"alias": probe.cluster_aliases, "ipset": probe.cluster_ipsets}
    checks: list[Check] = []
    for index, rule in enumerate(wanted.get("rules", [])):
        if rule["type"] == "group":
            checks.extend(_check_group(f"firewall.rule[{index}].action", rule["action"], probe))
        for key in ("source", "dest"):
            reference = _reference(rule[key]) if key in rule else None
            if reference is not None:
                kind, scope, name = reference
                subject = f"firewall.rule[{index}].{key}"
                checks.extend(_check_reference(subject, kind, scope, name, local, datacenter, noun))
    return checks


def _check_group(subject: str, group: str, probe: Probe) -> list[Check]:
    def lookup() -> list[Check]:
        if group in probe.groups():
            return [ok(subject, f"security group {group!r} exists")]
        return [failed(subject, f"security group {group!r} does not exist on the datacenter")]

    return guarded(subject, lookup)


def _check_reference(
    subject: str,
    kind: str,
    scope: str | None,
    name: str,
    local: Mapping[str, set[str]],
    datacenter: Mapping[str, Callable[[], set[str]]],
    noun: str,
) -> list[Check]:
    label = "IP set" if kind == "ipset" else "alias"
    if scope == "sdn":
        return [Check(subject, CHECK_UNCHECKED, f"SDN {label}s are not checked")]
    if scope in (None, "guest") and name in local[kind]:
        return [ok(subject, f"{label} {name!r} is defined for this {noun}")]
    if scope in (None, "dc"):

        def lookup() -> list[Check]:
            if name in datacenter[kind]():
                return [ok(subject, f"{label} {name!r} is defined on the datacenter")]
            return [failed(subject, f"{label} {name!r} is not defined")]

        return guarded(subject, lookup)
    return [failed(subject, f"{label} {name!r} is not defined for this {noun}")]
