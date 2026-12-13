"""Canonical form of a VM definition, and the diff between a definition and a live VM.

The counterpart of ``ct_model``: the HCL configuration and Proxmox's API view of a QEMU VM are converted
to the same *canonical form* (plain dicts/lists, normalised values) so that they can be compared:

- single blocks (``cpu``, ``memory``, ``startup``, ``agent``, ``efi_disk``, ``tpm``) are dicts;
- ``disks`` and ``networks`` are dicts keyed by their slot (``scsi0``, ``net0``): the label is the slot;
- ``boot_order`` is a list in boot order; ``firewall`` is the shared one (see ``firewall``).

For a VM that exists the configuration is the whole truth (``complete_with_defaults``), as for a CT: an
option it leaves out is reset to the Proxmox default, or removed; disks and network cards that are not in
the file are removed (a removed disk is detached: Proxmox keeps it as an unused disk). Cloud-init drives,
CD-ROMs and options this tool does not manage are not in the canonical form, so they are never compared.
"""

import copy
import re
from collections.abc import Mapping
from typing import Any

from proxmox import vm_schema as schema
from proxmox.ct_model import Slots, canonical_network
from proxmox.firewall import canonical_firewall
from proxmox.layout import Item, Layout, complete_layout, diff_layout
from proxmox.model_common import (
    canonical_blocks,
    canonical_scalars,
    compare_mapping,
    defaults_of,
    format_size,
    labelled,
    parse_property_string,
    parse_size,
    read_options,
    read_scalars,
    resets_of,
)
from proxmox.plan_model import OP_ADD, OP_REMOVE, Change
from proxmox.schema import Kind, Option

_TOP = schema.by_name(schema.TOP_LEVEL)
_COMPARED_SCALARS = (Kind.TEXT, Kind.BOOL, Kind.INT, Kind.NUMBER, Kind.LIST, Kind.MAP)

CREATE_ONLY_KEYS = schema.names(option for option in schema.TOP_LEVEL if option.create_only)
APPLY_ONLY_KEYS = schema.names(option for option in schema.TOP_LEVEL if option.tool and option.kind is Kind.BOOL)
SCALAR_KEYS = schema.names(
    option
    for option in schema.TOP_LEVEL
    if option.kind in _COMPARED_SCALARS and not option.create_only and not option.tool
)
BLOCK_KEYS = schema.names(option for option in schema.TOP_LEVEL if option.kind is Kind.BLOCK)

SCALAR_OPTIONS: dict[str, Option] = {name: _TOP[name] for name in SCALAR_KEYS}
BLOCK_OPTIONS: dict[str, dict[str, Option]] = {name: schema.by_name(schema.BLOCKS[name]) for name in BLOCK_KEYS}
ITEM_OPTIONS: dict[str, dict[str, Option]] = {name: schema.by_name(schema.BLOCKS[name]) for name in ("disk", "network")}
# Only used when a disk is created: not compared with a disk that exists.
_DISK_CREATE_ONLY = frozenset(option.name for option in schema.DISK if option.create_only)

_SCALAR_DEFAULTS = defaults_of(SCALAR_OPTIONS)
_BLOCK_DEFAULTS = {name: defaults_of(options) for name, options in BLOCK_OPTIONS.items()}
_ITEM_DEFAULTS = {name: defaults_of(options) for name, options in ITEM_OPTIONS.items()}
_RESET_SCALARS = resets_of(SCALAR_OPTIONS)
_RESET_BLOCKS = {name: resets_of(options) for name, options in BLOCK_OPTIONS.items()}
_RESET_ITEMS = {"disks": resets_of(ITEM_OPTIONS["disk"]), "networks": resets_of(ITEM_OPTIONS["network"])}

# Options a running VM only picks up after a reboot (a change of a disk or network card applies live).
_REBOOT_OPTIONS = frozenset(option.name for option in schema.TOP_LEVEL if option.reboot)
REBOOT_NOTE = "requires reboot"

_NETWORK_MODELS = frozenset(schema.NETWORK_MODELS)
_DISK_KEY = re.compile(r"(?:scsi|virtio|sata|ide)[0-9]+")
# The config keys that hold a disk: the disks, the EFI disk, the TPM state and the unused disks.
DISK_KEY = re.compile(r"(?:scsi|virtio|sata|ide)[0-9]+|efidisk0|tpmstate0|unused[0-9]+")
_NETWORK_KEY = re.compile(r"net[0-9]+")


# --- the configuration (desired state) -------------------------------------------------


def canonicalize(config: Mapping[str, Any]) -> dict[str, Any]:
    """Convert a validated, parsed HCL config (see ``vm.load_vm_config``) to canonical form."""
    out = canonical_scalars(config, (*CREATE_ONLY_KEYS, *SCALAR_KEYS, *APPLY_ONLY_KEYS))
    for key in ("tags", "hotplug"):
        if key in out:
            out[key] = sorted(out[key])  # boot_order is the one list whose order matters
    out.update(canonical_blocks(config, BLOCK_KEYS))
    if "disk" in config:
        out["disks"] = labelled(config["disk"], canonical_disk)
    if "network" in config:
        out["networks"] = labelled(config["network"], canonical_network)
    if "firewall" in config:
        out["firewall"] = canonical_firewall(config["firewall"][0])
    return out


def canonical_disk(body: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of a VM disk block."""
    out = dict(body)
    if "size" in out:
        out["size"] = format_size(parse_size(out["size"]))
    return out


# --- the live VM (current state) -------------------------------------------------------


def _volume_parts(props: Mapping[str, str]) -> dict[str, Any]:
    volume = props["volume"]
    out: dict[str, Any] = {"volume": volume}
    storage, colon, _ = volume.partition(":")
    if colon and not volume.startswith("/"):
        out["storage"] = storage
    return out


def _disk_from_api(text: str) -> dict[str, Any] | None:
    """A disk of the config, or None for what is not a disk of this tool's: a CD-ROM (also the cloud-init drive)."""
    props = parse_property_string(text, "volume")
    if props["volume"] == "none" or props.get("media") == "cdrom":
        return None
    out = _volume_parts(props)
    if "size" in props:
        out["size"] = format_size(parse_size(props["size"]))
    out.update(read_options(props, schema.DISK, skip=("volume", "storage", "size", "import_from")))
    return out


def _network_from_api(text: str) -> dict[str, Any]:
    """``virtio=BC:24:11:..,bridge=vmbr0,tag=5``: the model is the key that holds the MAC address."""
    props = parse_property_string(text, "model")
    out: dict[str, Any] = {}
    for key, value in props.items():
        if key in _NETWORK_MODELS:
            out["model"] = key
            if value:
                out["mac_address"] = value.upper()
    if "model" in props:  # `model=virtio` (the long form) or a bare model
        out["model"] = props["model"]
    if "macaddr" in props:
        out["mac_address"] = props["macaddr"].upper()
    out.update(read_options(props, schema.NETWORK, skip=("model", "mac_address", "trunks")))
    if "trunks" in props:
        out["trunks"] = sorted(int(vlan) for vlan in re.split(r"[;,\s]+", props["trunks"]) if vlan)
    return canonical_network(out)


def _special_disk_from_api(text: str, options: tuple[Option, ...]) -> dict[str, Any]:
    props = parse_property_string(text, "volume")
    return {**_volume_parts(props), **read_options(props, options, skip=("volume", "storage"))}


def config_from_api(api: Mapping[str, Any]) -> tuple[dict[str, Any], Slots]:
    """Convert a VM's config as returned by ``GET /nodes/{node}/qemu/{vmid}/config`` (with pending changes applied).

    A VM has no slots to look up: a disk or network card is its own slot. The returned ``Slots`` is empty.
    """
    out: dict[str, Any] = read_scalars(api, SCALAR_OPTIONS.values())
    if str(api.get("hotplug")) == "0":  # hotplug turned off altogether
        out["hotplug"] = []
    if "boot" in api:
        order = parse_property_string(api["boot"]).get("order")
        if order:
            out["boot_order"] = [device for device in order.split(";") if device]

    cpu = read_options(api, schema.CPU)
    if "cpu" in api:
        model = parse_property_string(api["cpu"], "cputype").get("cputype")
        if model:
            cpu["type"] = model
    if cpu:
        out["cpu"] = cpu
    memory = read_options(api, schema.MEMORY)
    if memory:
        out["memory"] = memory
    if "startup" in api:
        out["startup"] = read_options(parse_property_string(api["startup"], "order"), schema.STARTUP)
    if "agent" in api:
        out["agent"] = read_options(parse_property_string(api["agent"], "enabled"), schema.AGENT)
    if "efidisk0" in api:
        out["efi_disk"] = _special_disk_from_api(api["efidisk0"], schema.EFI_DISK)
    if "tpmstate0" in api:
        out["tpm"] = _special_disk_from_api(api["tpmstate0"], schema.TPM)

    for key, value in api.items():
        if _DISK_KEY.fullmatch(key):
            disk = _disk_from_api(value)
            if disk is not None:
                out.setdefault("disks", {})[key] = disk
        elif _NETWORK_KEY.fullmatch(key):
            out.setdefault("networks", {})[key] = _network_from_api(value)
    return out, Slots()


# --- the diff --------------------------------------------------------------------------


def complete_with_defaults(desired: Mapping[str, Any], current: Mapping[str, Any]) -> dict[str, Any]:
    """The configuration of an existing VM with everything it leaves out made explicit (see the module docstring).

    What it does not set is reset to the default, or removed, if the live VM has it set to something else;
    that holds for options, for the options of a block or item that is there, and for what is left out
    altogether: a block, or every disk, network card, firewall rule, alias and IP set.
    """
    out = copy.deepcopy(dict(desired))
    complete_layout(out, current, _LAYOUT)
    return out


def diff_config(desired: Mapping[str, Any], current: Mapping[str, Any], *, existing: bool) -> list[Change]:
    """The changes that bring ``current`` to ``desired`` (everything is an addition if new)."""
    changes: list[Change] = []
    diff_layout(changes, desired, current, existing=existing, layout=_LAYOUT)
    return changes


def _compare_disks(
    changes: list[Change],
    name: str,
    desired: Mapping[str, Mapping[str, Any]],
    current: Mapping[str, Any],
    defaults: Mapping[str, Any],
) -> None:
    """Like ``compare_collection``, but what only matters when a disk is created is not compared with a disk."""
    for label, item in desired.items():
        if label not in current:
            changes.append(Change(f"{name}[{label}]", OP_ADD, None, dict(item)))
        else:
            kept = {key: value for key, value in item.items() if key not in _DISK_CREATE_ONLY}
            compare_mapping(changes, f"{name}[{label}]", kept, current[label], defaults)
    for label, item in current.items():
        if label not in desired:
            changes.append(Change(f"{name}[{label}]", OP_REMOVE, dict(item), None))


# the shape the generic loops of ``layout`` work with, in the order the changes are listed (D2)
_LAYOUT = Layout(
    scalars=SCALAR_KEYS,
    create_only=CREATE_ONLY_KEYS,
    scalar_defaults=_SCALAR_DEFAULTS,
    scalar_resets=_RESET_SCALARS,
    blocks=BLOCK_KEYS,
    block_defaults=_BLOCK_DEFAULTS,
    block_resets=_RESET_BLOCKS,
    items=(
        Item("disks", "disk", _ITEM_DEFAULTS["disk"], _RESET_ITEMS["disks"], compare=_compare_disks),
        Item("networks", "network", _ITEM_DEFAULTS["network"], _RESET_ITEMS["networks"]),
    ),
)


def reboot_note(path: str) -> str | None:
    """What applying a change to ``path`` needs of a running VM, or None if it applies live."""
    option = re.split(r"[.\[]", path, maxsplit=1)[0]
    return REBOOT_NOTE if option in _REBOOT_OPTIONS else None
