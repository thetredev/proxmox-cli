"""Canonical form of a CT definition, and the diff between a definition and a live CT.

Both the HCL configuration and Proxmox's API view of a container are converted to the same
*canonical form* (plain dicts/lists, normalised values) so that they can be compared:

- single blocks (``features``, ``cpu``, ``memory``, ``startup``, ``rootfs``, ``dns``) are dicts;
- ``network``, ``mount_points`` and ``devices`` are dicts keyed by label, label and path;
- ``firewall`` holds ``options``, ``rules`` (an ordered list), ``aliases`` and ``ipsets`` (see ``firewall``).

The parts that are not about CTs (sizes, API values, the diff primitives) are in ``model_common``.

For a CT that exists, the configuration is the whole truth (``complete_with_defaults``): an
option it leaves out is reset to the Proxmox default, or removed, if the CT has it set to
something else, and networks, mount points, devices, firewall rules, aliases, IP sets and raw LXC
rules that are not in the file are removed. Values Proxmox generates itself (a MAC address, the
volume name, ...) are never reset (see the ``_RESET_*`` tables) and never show up as changes.
"""

import copy
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from proxmox import schema
from proxmox.ct_validation import check_variables
from proxmox.firewall import canonical_firewall
from proxmox.layout import Item, Layout, complete_layout, diff_layout
from proxmox.model_common import (
    api_bool,
    canonical_blocks,
    canonical_ip,
    canonical_scalars,
    defaults_of,
    format_size,
    labelled,
    parse_property_string,
    parse_size,
    read_options,
    read_scalars,
    reset,
    resets_of,
    split_list,
)
from proxmox.plan_model import OP_ADD, OP_CHANGE, OP_REMOVE, Change
from proxmox.schema import Kind, Option

# The tables of this module are views of the schema (proxmox.schema), which has every option's
# default, reset value, API name and whether it needs a reboot.
_TOP = schema.by_name(schema.TOP_LEVEL)
_COMPARED_SCALARS = (Kind.TEXT, Kind.BOOL, Kind.INT, Kind.NUMBER, Kind.LIST, Kind.MAP)

# Options that only matter when a CT is created; they are not part of a CT's config afterwards.
CREATE_ONLY_KEYS = schema.names(option for option in schema.TOP_LEVEL if option.create_only)
# Options of this tool, not of the CT: what to do once an apply has succeeded. Never compared.
APPLY_ONLY_KEYS = schema.names(option for option in schema.TOP_LEVEL if option.tool and option.kind is Kind.BOOL)
SCALAR_KEYS = schema.names(
    option
    for option in schema.TOP_LEVEL
    if option.kind in _COMPARED_SCALARS and not option.create_only and not option.tool
)
BLOCK_KEYS = schema.names(option for option in schema.TOP_LEVEL if option.kind is Kind.BLOCK)

MISSING = schema.MISSING
NEVER = schema.NEVER

# --- defaults and resets ------------------------------------------------------------------
#
# For each option: what Proxmox assumes when it is not in a CT's config (``default``; a value the
# file sets to it is no change), and what it is set back to on an existing CT when the file leaves
# it out (``reset``: the default, None to remove the option, or NEVER: left alone, because it cannot
# change after creation or says which CT is meant).

SCALAR_OPTIONS: dict[str, Option] = {name: _TOP[name] for name in SCALAR_KEYS}
VOLUME_OPTIONS: dict[str, Option] = schema.by_name(schema.VOLUME)
BLOCK_OPTIONS: dict[str, dict[str, Option]] = {
    name: schema.by_name(schema.BLOCKS[name]) for name in BLOCK_KEYS if name != "rootfs"
}
ITEM_OPTIONS: dict[str, dict[str, Option]] = {
    name: schema.by_name(schema.BLOCKS[name]) for name in ("mount_point", "device", "network")
}

_SCALAR_DEFAULTS = defaults_of(SCALAR_OPTIONS)
_BLOCK_DEFAULTS = {name: defaults_of(options) for name, options in {**BLOCK_OPTIONS, "rootfs": VOLUME_OPTIONS}.items()}
_ITEM_DEFAULTS = {name: defaults_of(options) for name, options in ITEM_OPTIONS.items()}
# What an option that the configuration leaves out is set back to on an existing CT. Left alone
# are the NEVER options: the volume itself, a network's name, bridge, type and MAC address, ...
_RESET_SCALARS = resets_of(SCALAR_OPTIONS)
_RESET_BLOCKS = {name: resets_of(options) for name, options in BLOCK_OPTIONS.items()}
_RESET_VOLUME = resets_of(VOLUME_OPTIONS)
_RESET_MOUNT_POINT = resets_of(ITEM_OPTIONS["mount_point"])
_RESET_NETWORK = resets_of(ITEM_OPTIONS["network"])
_RESET_DEVICE = resets_of(ITEM_OPTIONS["device"])
# the shape the generic loops of ``layout`` work with, in the order the changes are listed (D2)
_LAYOUT = Layout(
    scalars=SCALAR_KEYS,
    create_only=CREATE_ONLY_KEYS,
    scalar_defaults=_SCALAR_DEFAULTS,
    scalar_resets=_RESET_SCALARS,
    blocks=BLOCK_KEYS,
    block_defaults=_BLOCK_DEFAULTS,
    block_resets={**_RESET_BLOCKS, "rootfs": _RESET_VOLUME},
    items=(
        Item("mount_points", "mount_point", _ITEM_DEFAULTS["mount_point"], _RESET_MOUNT_POINT),
        Item("devices", "device", _ITEM_DEFAULTS["device"], _RESET_DEVICE),
        Item("networks", "network", _ITEM_DEFAULTS["network"], _RESET_NETWORK),
    ),
)

_IP_KEYWORDS = frozenset({"dhcp", "manual", "auto"})

# Options that Proxmox cannot apply to a running CT: a change takes effect after a reboot. Growing
# a volume (``size``) is the exception and happens live. Networks, CPU, memory and the like are
# applied live. ``lxc`` holds the raw lxc.* keys of the config file.
_REBOOT_OPTIONS = frozenset(option.name for option in schema.TOP_LEVEL if option.reboot)
_VOLUME_OPTIONS = frozenset({"rootfs", "mount_point"})
REBOOT_NOTE = "requires reboot"
RECREATE_NOTE = "requires backup and restore, not just a reboot"


# --- the configuration (desired state) -------------------------------------------------


def canonicalize(config: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a validated, parsed HCL config (see ``load_ct_config``) to canonical form."""
    out = canonical_scalars(config, (*CREATE_ONLY_KEYS, *SCALAR_KEYS, *APPLY_ONLY_KEYS))
    if "tags" in out:
        out["tags"] = sorted(out["tags"])
    out.update(canonical_blocks(config, ("features", "cpu", "memory", "startup")))
    if "mount" in out.get("features", {}):
        out["features"]["mount"] = sorted(out["features"]["mount"])
    if "dns" in config:
        out["dns"] = {
            key: canonical_domains(value) if key == "domain" else copy.deepcopy(value)
            for key, value in config["dns"][0].items()
        }
    if "rootfs" in config:
        out["rootfs"] = canonical_volume(config["rootfs"][0])
    if "mount_point" in config:
        out["mount_points"] = labelled(config["mount_point"], canonical_volume)
    if "devices" in config or "device" in config:
        devices: dict[str, Any] = {path: {} for path in config.get("devices", [])}
        for item in config.get("device", []):
            devices.update({path: dict(body) for path, body in item.items()})
        out["devices"] = devices
    if "network" in config:
        out["networks"] = labelled(config["network"], canonical_network)
    if "firewall" in config:
        out["firewall"] = canonical_firewall(config["firewall"][0])
    if "lxc" in config:
        out["lxc"] = _canonical_lxc(config["lxc"][0])
    if "bootstrap" in config:
        body = config["bootstrap"][0]
        # the scripts that run: prepended ones, then the list itself, then the appended ones
        bootstrap: dict[str, Any] = {
            key: [*body.get(f"{key}_prepend", []), *body.get(key, []), *body.get(f"{key}_append", [])]
            for key in schema.BOOTSTRAP_SCRIPTS
        }
        if "variables" in body:
            bootstrap["variables"] = dict(sorted(check_variables(body["variables"]).items()))
        if "timeout" in body:
            bootstrap["timeout"] = body["timeout"]
        if "internet" in body:
            bootstrap["internet"] = dict(body["internet"][0])
        out["bootstrap"] = bootstrap
    return out


def _canonical_lxc(block: Mapping[str, Any]) -> dict[str, Any]:
    """Raw LXC options: ``{"cgroup2": {"devices_allow": [...]}}`` with sorted rules."""
    out: dict[str, Any] = {}
    for controller, bodies in block.items():
        out[controller] = {name: sorted(rules) for name, rules in bodies[0].items()}
    return out


def manages_lxc(desired: Mapping[str, Any]) -> bool:
    """True if the configuration sets raw LXC options (which are read and written over SSH)."""
    return any(body for body in desired.get("lxc", {}).values())


def canonical_domains(domains: list[str] | str | None) -> list[str] | str | None:
    """Search domains as the configuration writes them: one name is a string, several a list."""
    if isinstance(domains, list) and len(domains) == 1:
        return domains[0]
    return copy.deepcopy(domains)


def canonical_volume(body: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of a mount point or root file system block."""
    out = dict(body)
    if "size" in out:
        out["size"] = format_size(parse_size(out["size"]))
    if "mount_options" in out:
        out["mount_options"] = sorted(out["mount_options"])
    return out


def canonical_network(body: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of a network block (its MAC address upper case)."""
    out = {key: value for key, value in body.items() if not (key == "mac_address" and value is None)}
    if "mac_address" in out:
        out["mac_address"] = out["mac_address"].upper()
    if "trunks" in out:
        out["trunks"] = sorted(out["trunks"])
    for key in ("ip", "ip6"):
        if key in out:
            out[key] = _canonical_ip_config(out[key])
    for key in ("gateway", "gateway6"):
        if key in out:
            out[key] = canonical_ip(out[key])
    return out


def _canonical_ip_config(value: str) -> str:
    if value in _IP_KEYWORDS:
        return value
    try:
        return str(ipaddress.ip_interface(value))
    except ValueError:
        return value


# --- the live CT (current state) -------------------------------------------------------


@dataclass(slots=True)
class Slots:
    """Which ``mpN`` and ``devN`` entries of the live CT hold which path."""

    mount_points: dict[str, str] = field(default_factory=dict)
    devices: dict[str, str] = field(default_factory=dict)


def _volume_from_api(props: Mapping[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    volume = props["volume"]
    out["volume"] = volume
    storage, colon, _ = volume.partition(":")
    if colon and not volume.startswith("/"):
        out["storage"] = storage
    if "size" in props:
        out["size"] = format_size(parse_size(props["size"]))
    out.update(read_options(props, schema.MOUNT_POINT))  # a rootfs has no backup or keepattrs
    return out


def _network_from_api(text: str) -> dict[str, Any]:
    props = parse_property_string(text)
    out = read_options(props, schema.NETWORK, skip=("mac_address", "trunks"))
    if "hwaddr" in props:
        out["mac_address"] = props["hwaddr"].upper()
    if "trunks" in props:
        out["trunks"] = sorted(int(vlan) for vlan in split_list(props["trunks"]))
    return canonical_network(out)


def _device_from_api(text: str) -> tuple[str, dict[str, Any]]:
    props = parse_property_string(text, "path")
    return props["path"], read_options(props, schema.DEVICE)


def _features_from_api(text: str) -> dict[str, Any]:
    """Every flag, also one the schema does not know: a rewrite of ``features`` keeps it."""
    props = parse_property_string(text)
    out: dict[str, Any] = {key: api_bool(value) for key, value in props.items() if key not in ("mount",)}
    if "mount" in props:
        out["mount"] = sorted(split_list(props["mount"]))
    return out


def config_from_api(api: Mapping[str, Any]) -> tuple[dict[str, Any], Slots]:
    """Convert a CT's config as returned by ``GET /nodes/{node}/lxc/{vmid}/config``."""
    out: dict[str, Any] = read_scalars(api, SCALAR_OPTIONS.values())
    slots = Slots()
    if "features" in api:
        out["features"] = _features_from_api(api["features"])

    for name in ("cpu", "memory"):
        block = read_options(api, schema.BLOCKS[name])
        if block:
            out[name] = block
    if "startup" in api:
        out["startup"] = read_options(parse_property_string(api["startup"], "order"), schema.STARTUP)

    dns: dict[str, Any] = {}
    if "searchdomain" in api:
        dns["domain"] = canonical_domains(split_list(api["searchdomain"]))
    if "nameserver" in api:
        dns["servers"] = split_list(api["nameserver"])
    if dns:
        out["dns"] = dns

    if "rootfs" in api:
        out["rootfs"] = _volume_from_api(parse_property_string(api["rootfs"], "volume"))
    for key, value in api.items():
        if re.fullmatch(r"mp[0-9]+", key):
            props = parse_property_string(value, "volume")
            path = props.pop("mp")
            out.setdefault("mount_points", {})[path] = _volume_from_api(props)
            slots.mount_points[path] = key
        elif re.fullmatch(r"dev[0-9]+", key):
            path, body = _device_from_api(value)
            out.setdefault("devices", {})[path] = body
            slots.devices[path] = key
        elif re.fullmatch(r"net[0-9]+", key):
            out.setdefault("networks", {})[key] = _network_from_api(value)
    return out, slots


# --- the diff --------------------------------------------------------------------------


def complete_with_defaults(desired: Mapping[str, Any], current: Mapping[str, Any]) -> dict[str, Any]:
    """The configuration of an existing CT with everything it leaves out made explicit.

    The configuration is the whole truth about the CT: what it does not set is reset to the
    default, or removed, if the live CT has it set to something else (see ``_RESET_*`` for what
    cannot be reset). That holds for options, for the options of a block or item that is there,
    and for what is left out altogether: a block, or every network, mount point, device, firewall
    rule, alias, IP set and raw LXC rule. A removed mount point is detached by Proxmox, not
    destroyed. Only what ``current`` contains can be reset, so it must have been read.
    """
    out = copy.deepcopy(dict(desired))
    complete_layout(out, current, _LAYOUT)
    for controller, live in current.get("lxc", {}).items():
        if live:
            body = out.setdefault("lxc", {}).setdefault(controller, {})
            reset(body, live, {name: [] for name in live})
    return out


def diff_config(desired: Mapping[str, Any], current: Mapping[str, Any], *, existing: bool) -> list[Change]:
    """The changes that bring ``current`` to ``desired`` (everything is an addition if new)."""
    changes: list[Change] = []
    diff_layout(changes, desired, current, existing=existing, layout=_LAYOUT)
    if "lxc" in desired:
        _diff_lxc(changes, desired["lxc"], current.get("lxc", {}))
    return changes


def _diff_lxc(
    changes: list[Change], desired: Mapping[str, Mapping[str, list[str]]], current: Mapping[str, Any]
) -> None:
    """Raw options are lists of rules; no rules at all in the file is the same as unset."""
    for controller, body in desired.items():
        for name, rules in body.items():
            old = current.get(controller, {}).get(name, [])
            path = f"lxc.{controller}.{name}"
            if rules == old:
                continue
            if not old:
                changes.append(Change(path, OP_ADD, None, list(rules)))
            elif not rules:
                changes.append(Change(path, OP_REMOVE, list(old), None))
            else:
                changes.append(Change(path, OP_CHANGE, list(old), list(rules)))


def reboot_note(path: str) -> str | None:
    """What applying a change to ``path`` needs of a running CT, or None if it applies live."""
    option = re.split(r"[.\[]", path, maxsplit=1)[0]
    if option == "unprivileged":
        return RECREATE_NOTE
    if option in _VOLUME_OPTIONS and path.endswith(".size"):
        return None
    return REBOOT_NOTE if option in _REBOOT_OPTIONS else None
