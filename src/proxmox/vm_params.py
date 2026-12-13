"""The Proxmox API calls (steps) that create a VM or bring it to the configured state.

The counterpart of ``ct_params``: the steps are data, not actions, and a plan stores them so that applying it
later needs no further interpretation of the configuration. Property strings (``scsi0``, ``net0``, ``agent``)
are written from the canonical form; ``step_problem`` says what a step of a diff file may contain.
"""

import re
from collections.abc import Iterable, Mapping
from typing import Any

from proxmox import vm_schema as schema
from proxmox.ct_params import property_string, startup_string
from proxmox.ct_state import KIND_VM, guest_path
from proxmox.firewall import FIREWALL_STEP_SHAPES, firewall_steps
from proxmox.model_common import api_value, gib, touched_options
from proxmox.plan_model import OP_ADD, OP_REMOVE, VMID_PLACEHOLDER, Change, Step, parse_change_path
from proxmox.schema import Kind, Option
from proxmox.vm_model import SCALAR_KEYS

_TOP = schema.by_name(schema.TOP_LEVEL)


def _api_names(options: Iterable[Option]) -> dict[str, str]:
    return {option.name: option.api for option in options if option.api is not None}


# What is written as it is: lists have a format of their own (tags, hotplug, boot_order).
_SCALAR_PARAMS = _api_names(_TOP[name] for name in SCALAR_KEYS if _TOP[name].kind is not Kind.LIST)
_CPU_PARAMS = _api_names(schema.CPU)
_MEMORY_PARAMS = _api_names(schema.MEMORY)


def _api_pairs(options: tuple[Option, ...]) -> tuple[tuple[str, str], ...]:
    """(name, API name) of the options that are part of a property string, in the order of the API names."""
    return tuple(sorted(((option.name, option.api) for option in options if option.api), key=lambda pair: pair[1]))


_DISK_OPTIONS = _api_pairs(tuple(option for option in schema.DISK if option.name != "import_from"))
_NETWORK_OPTIONS = _api_pairs(schema.NETWORK)
_AGENT_OPTIONS = _api_pairs(schema.AGENT)
_EFI_OPTIONS = _api_pairs(schema.EFI_DISK)
_TPM_OPTIONS = _api_pairs(schema.TPM)

# --- what a step may contain (a diff file is untrusted data, see apply._validate_steps) ----

_NUMBERED = re.compile(r"(?:scsi|virtio|sata|ide)[0-9]+|net[0-9]+|efidisk0|tpmstate0")
_DISK = re.compile(r"(?:scsi|virtio|sata|ide)[0-9]+")
_CONFIG_KEYS = frozenset(
    {
        *_SCALAR_PARAMS.values(),
        *_CPU_PARAMS.values(),
        *_MEMORY_PARAMS.values(),
        "agent",
        "boot",
        "cpu",
        "hotplug",
        "startup",
        "tags",
    }
)
_CREATE_KEYS = _CONFIG_KEYS | {option.api for option in schema.TOP_LEVEL if option.create_only and option.api}
# (method, path below nodes/<node>/qemu/<vmid>, allowed parameters); "" is the path of a new VM,
# nodes/<node>/qemu. A POST to the config is the asynchronous variant of the PUT (it allocates disks).
_STEP_SHAPES: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("POST", re.compile(""), _CREATE_KEYS),
    ("PUT", re.compile("config"), _CONFIG_KEYS | {"delete", "digest"}),
    ("POST", re.compile("config"), _CONFIG_KEYS | {"delete", "digest"}),
    ("PUT", re.compile("resize"), frozenset({"disk", "size"})),
    *FIREWALL_STEP_SHAPES,
)


def step_problem(step: Step, node: str, vmid: int) -> str | None:
    """Why ``step`` is not a call this tool makes on VM ``vmid`` (None: it is one).

    The path must be the VM's (or, to create it, the node's ``qemu``), the parameters must be ones the tool sets
    there, and their values plain text or numbers.
    """
    base = guest_path(node, KIND_VM)
    if step.path == base:
        below = ""
    elif step.path.startswith(f"{base}/{vmid}/"):
        below = step.path[len(f"{base}/{vmid}/") :]
    else:
        return f"unexpected API path {step.path!r}"
    if ".." in below.split("/"):
        return f"unexpected API path {step.path!r}"
    allowed = next(
        (keys for method, path, keys in _STEP_SHAPES if method == step.method and path.fullmatch(below)), None
    )
    if allowed is None:
        return f"unexpected API path {step.path!r} for {step.method}"
    numbered = below in ("", "config")
    for key, value in step.params.items():
        if key not in allowed and not (numbered and _NUMBERED.fullmatch(key)):
            return f"unexpected parameter {key!r} for {step.method} {step.path}"
        if isinstance(value, bool) or not isinstance(value, str | int | float):
            return f"parameter {key!r} for {step.method} {step.path} must be text or a number"
    for name in str(step.params.get("delete", "")).split(",") if "delete" in step.params else ():
        if name in ("delete", "digest") or (name not in allowed and not (numbered and _NUMBERED.fullmatch(name))):
            return f"unexpected option {name!r} to delete for {step.method} {step.path}"
    if below == "resize" and not _DISK.fullmatch(str(step.params.get("disk"))):
        return f"unexpected disk {step.params.get('disk')!r} to resize"
    return None


# --- values ----------------------------------------------------------------------------


def _disk_pairs(body: Mapping[str, Any]) -> list[tuple[str, Any]]:
    pairs: list[tuple[str, Any]] = []
    for key, api in _DISK_OPTIONS:
        value = body.get(key)
        pairs.append((api, ("on" if value else "ignore") if key == "discard" and value is not None else value))
    return pairs


def disk_string(body: Mapping[str, Any]) -> str:
    """A disk: an existing volume (``volume``), or a new one (``storage:GiB``; ``storage:0,import-from=...``)."""
    if "volume" in body:
        first, extra = body["volume"], [("size", body.get("size"))]
    elif "import_from" in body:  # the size is the image's; a larger ``size`` is a resize after the import
        first, extra = f"{body['storage']}:0", [("import-from", body["import_from"])]
    else:
        first, extra = f"{body['storage']}:{gib(body['size'])}", []
    return property_string(first, sorted(_disk_pairs(body) + extra))


def network_string(body: Mapping[str, Any]) -> str:
    """``virtio=BC:24:11:..,bridge=vmbr0,...``: the model is the key of the MAC address."""
    model = body.get("model", "virtio")
    first = f"{model}={body['mac_address']}" if body.get("mac_address") else model
    return property_string(first, [(api, body.get(key)) for key, api in _NETWORK_OPTIONS])


def agent_string(agent: Mapping[str, Any]) -> str:
    """The ``agent`` property string."""
    return property_string(None, [(api, agent.get(key)) for key, api in _AGENT_OPTIONS])


def _special_disk_string(body: Mapping[str, Any], options: tuple[tuple[str, str], ...]) -> str:
    """The ``efidisk0`` / ``tpmstate0`` disk: a new one on a storage (Proxmox sizes it itself) or an existing volume."""
    first = body["volume"] if "volume" in body else f"{body['storage']}:1"
    return property_string(first, [(api, body.get(key)) for key, api in options])


def efi_disk_string(body: Mapping[str, Any]) -> str:
    """The ``efidisk0`` property string."""
    return _special_disk_string(body, _EFI_OPTIONS)


def tpm_string(body: Mapping[str, Any]) -> str:
    """The ``tpmstate0`` property string."""
    return _special_disk_string(body, _TPM_OPTIONS)


def boot_order_string(devices: list[str]) -> str:
    """The ``boot`` property string for an explicit boot order."""
    return "order=" + ";".join(devices)


def hotplug_string(items: list[str]) -> str:
    """The hotplugged kinds, comma separated; ``0`` turns hotplug off."""
    return ",".join(items) if items else "0"


# --- creating a VM ---------------------------------------------------------------------


def create_steps(node: str, vmid: int | None, desired: Mapping[str, Any]) -> list[Step]:
    """The calls that create the VM, grow imported disks, and then configure its firewall."""
    vmid_value: Any = vmid if vmid is not None else VMID_PLACEHOLDER
    params: dict[str, Any] = {"vmid": vmid_value}
    if "pool" in desired:
        params["pool"] = desired["pool"]
    params.update(_config_params(desired))
    steps = [Step("POST", guest_path(node, KIND_VM), params, "create the virtual machine")]
    steps.extend(
        _resize_step(node, vmid_value, label, disk["size"])
        for label, disk in desired.get("disks", {}).items()
        if "import_from" in disk and "size" in disk
    )
    steps.extend(firewall_steps(guest_path(node, KIND_VM, vmid_value, "firewall"), desired, {}, None))
    return steps


def _resize_step(node: str, vmid: Any, disk: str, size: str) -> Step:
    return Step(
        "PUT", guest_path(node, KIND_VM, vmid, "resize"), {"disk": disk, "size": size}, f"grow {disk} to {size}"
    )


def _config_params(desired: Mapping[str, Any]) -> dict[str, Any]:
    """The config options of a new VM as API parameters."""
    params: dict[str, Any] = {}
    for key, api in _SCALAR_PARAMS.items():
        if key in desired:
            params[api] = api_value(desired[key])
    if desired.get("tags"):
        params["tags"] = ";".join(desired["tags"])
    if "hotplug" in desired:
        params["hotplug"] = hotplug_string(desired["hotplug"])
    if desired.get("boot_order"):
        params["boot"] = boot_order_string(desired["boot_order"])
    cpu = desired.get("cpu", {})
    for key, api in _CPU_PARAMS.items():
        if key in cpu:
            params[api] = api_value(cpu[key])
    if "type" in cpu:
        params["cpu"] = cpu["type"]
    for key, api in _MEMORY_PARAMS.items():
        if key in desired.get("memory", {}):
            params[api] = desired["memory"][key]
    if "startup" in desired:
        params["startup"] = startup_string(desired["startup"])
    if "agent" in desired:
        params["agent"] = agent_string(desired["agent"])
    if "efi_disk" in desired:
        params["efidisk0"] = efi_disk_string(desired["efi_disk"])
    if "tpm" in desired:
        params["tpmstate0"] = tpm_string(desired["tpm"])
    for label, body in desired.get("disks", {}).items():
        params[label] = disk_string(body)
    for label, body in desired.get("networks", {}).items():
        params[label] = network_string(body)
    return params


# --- updating a VM ---------------------------------------------------------------------


def update_steps(
    node: str,
    vmid: int,
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    slots: Any,
    changes: list[Change],
    *,
    api_digest: str | None,
    destroy_volumes: bool = False,
) -> list[Step]:
    """The calls that bring an existing VM (and its firewall) to the configured state.

    ``slots`` and ``destroy_volumes`` are what the CT's counterpart takes: a VM's disk is its own slot, and a
    removed disk stays an unused disk of the VM (destroying it is not part of the plan yet).
    """
    touched = touched_options(changes)
    params, delete, resizes, allocates = _update_config(desired, current, changes, touched)

    steps: list[Step] = []
    if delete:
        params["delete"] = ",".join(delete)
    if params:
        if api_digest:
            params["digest"] = api_digest
        method = "POST" if allocates else "PUT"  # the POST is a task: it allocates (or imports) a disk
        steps.append(Step(method, guest_path(node, KIND_VM, vmid, "config"), params, "update the configuration"))
    steps.extend(_resize_step(node, vmid, disk, size) for disk, size in resizes)
    if "firewall" in desired and "firewall" in touched:
        options = {
            change.path.split(".", 1)[1]
            for change in changes
            if change.path.startswith("firewall.") and "[" not in change.path
        }
        steps.extend(
            firewall_steps(guest_path(node, KIND_VM, vmid, "firewall"), desired, current.get("firewall", {}), options)
        )
    return steps


def _update_config(
    desired: Mapping[str, Any], current: Mapping[str, Any], changes: list[Change], touched: set[str]
) -> tuple[dict[str, Any], list[str], list[tuple[str, str]], bool]:
    params: dict[str, Any] = {}
    delete: list[str] = []
    resizes: list[tuple[str, str]] = []

    def put(api: str, value: Any) -> None:
        """Set an option; one that is to be unset (``None``, an empty text or list) is removed."""
        if value is None or value in ("", []):
            delete.append(api)
        else:
            params[api] = value

    for key, api in _SCALAR_PARAMS.items():
        if key in touched:
            put(api, api_value(desired[key]))
    if "tags" in touched:
        put("tags", ";".join(desired["tags"]))
    if "hotplug" in touched:
        params["hotplug"] = hotplug_string(desired["hotplug"])
    if "boot_order" in touched:
        order = desired["boot_order"]
        put("boot", boot_order_string(order) if order else None)

    for change in changes:
        block, _, key = change.path.partition(".")
        if block == "cpu":
            put("cpu" if key == "type" else _CPU_PARAMS[key], api_value(change.after))
        elif block == "memory":
            put(_MEMORY_PARAMS[key], api_value(change.after))
    if "startup" in touched:
        put("startup", startup_string({**current.get("startup", {}), **desired["startup"]}))
    if "agent" in touched:
        put("agent", agent_string({**current.get("agent", {}), **desired["agent"]}))

    allocates = False
    if "efi_disk" in touched and "efi_disk" not in current:
        params["efidisk0"] = efi_disk_string(desired["efi_disk"])
        allocates = True
    if "tpm" in touched and "tpm" not in current:
        params["tpmstate0"] = tpm_string(desired["tpm"])
        allocates = True

    for change in changes:
        item = parse_change_path(change.path)
        if item is None or item.name not in ("disk", "network"):
            continue
        name, label, key = item
        removing = change.op == OP_REMOVE and key is None
        if removing:
            delete.append(label)
        elif name == "network":
            params[label] = network_string({**current.get("networks", {}).get(label, {}), **desired["networks"][label]})
        elif change.op == OP_ADD and key is None:
            disk = desired["disks"][label]
            params[label] = disk_string(disk)
            allocates = True
            if "import_from" in disk and "size" in disk:
                resizes.append((label, disk["size"]))
        elif key == "size":
            resizes.append((label, desired["disks"][label]["size"]))
        elif key not in ("storage", "volume"):
            kept = {k: v for k, v in desired["disks"][label].items() if k not in ("storage", "size", "volume")}
            params[label] = disk_string({**current["disks"][label], **kept})
    return params, delete, resizes, allocates
