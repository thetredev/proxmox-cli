"""The Proxmox API calls (steps) that create a CT or bring it to the configured state.

The steps are data, not actions: nothing here talks to Proxmox. A plan stores them so that
applying it later needs no further interpretation of the configuration.
"""

import re
from collections.abc import Iterable, Mapping
from typing import Any

from proxmox import schema
from proxmox.ct_model import SCALAR_KEYS, Slots, manages_lxc
from proxmox.ct_raw import DEVICES_KEY, RAW_KEYS, is_own_volume, raw_params
from proxmox.ct_state import KIND_CT, guest_path
from proxmox.firewall import FIREWALL_STEP_SHAPES, firewall_steps
from proxmox.model_common import api_value, gib, touched_options
from proxmox.plan_model import (
    METHOD_DESTROY,
    METHOD_SSH,
    OP_REMOVE,
    SECRET_FROM_ENV,
    SECRET_FROM_FILE,
    VMID_PLACEHOLDER,
    Change,
    Step,
    parse_change_path,
)
from proxmox.schema import Kind, Option
from proxmox.step_check import StepSpec, check_step

# HCL name -> API name, from the schema (proxmox.schema). The order of a property string's
# parts is the API names' (``name`` first for a network), as Proxmox writes them.
_TOP = schema.by_name(schema.TOP_LEVEL)


def _api_names(options: Iterable[Option]) -> dict[str, str]:
    return {option.name: option.api for option in options if option.api is not None}


_SCALAR_PARAMS = _api_names(_TOP[name] for name in SCALAR_KEYS if _TOP[name].kind not in (Kind.LIST, Kind.MAP))
_CPU_PARAMS = _api_names(schema.CPU)
_MEMORY_PARAMS = _api_names(schema.MEMORY)


def _api_pairs(options: tuple[Option, ...], *, first: str | None = None) -> tuple[tuple[str, str], ...]:
    pairs = sorted(((option.name, option.api) for option in options if option.api), key=lambda pair: pair[1])
    return tuple(sorted(pairs, key=lambda pair: pair[0] != first))  # stable: `first` moves to the front


_VOLUME_OPTIONS = _api_pairs(schema.MOUNT_POINT)
_NETWORK_OPTIONS = _api_pairs(schema.NETWORK, first="name")
_DEVICE_OPTIONS = _api_pairs(schema.DEVICE)
_FEATURE_OPTIONS = tuple(sorted(schema.names(schema.FEATURES)))
_STARTUP_OPTIONS = schema.names(schema.STARTUP)


# --- what a step may contain (a diff file is untrusted data, see apply._validate_steps) ----

_NUMBERED = re.compile(r"(?:mp|net|unused)[0-9]+")
_DISK = re.compile(r"rootfs|mp[0-9]+")
_CONFIG_KEYS = frozenset(
    {
        *(option.api for option in schema.TOP_LEVEL if option.api and not option.create_only and not option.tool),
        *(option.api for options in (schema.CPU, schema.MEMORY, schema.DNS) for option in options if option.api),
    }
)
_CREATE_KEYS = _CONFIG_KEYS | {option.api for option in schema.TOP_LEVEL if option.create_only and option.api}
# (method, path below nodes/<node>/lxc/<vmid>, allowed parameters); "" is the path of a new CT,
# nodes/<node>/lxc. A parameter "delete" lists options to remove: each must be allowed as well.
# The firewall's are the same for every kind of guest (``firewall.FIREWALL_STEP_SHAPES``).
_STEP_SHAPES: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("POST", re.compile(""), _CREATE_KEYS),
    ("PUT", re.compile("config"), _CONFIG_KEYS | {"delete", "digest"}),
    ("PUT", re.compile("resize"), frozenset({"disk", "size"})),
    *FIREWALL_STEP_SHAPES,
)


_SPEC = StepSpec(
    KIND_CT,
    _STEP_SHAPES,
    _NUMBERED,
    _DISK,
    secret_password=True,
)


def step_problem(step: Step, node: str, vmid: int) -> str | None:
    """Why ``step`` is not a call this tool makes on CT ``vmid`` (None: it is one).

    The checks are shared with the other kinds (``step_check.check_step``).
    """
    return check_step(step, node, vmid, _SPEC)


# --- values ----------------------------------------------------------------------------


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, list):
        return ";".join(str(item) for item in value)
    return str(value)


def property_string(first: str | None, pairs: list[tuple[str, Any]]) -> str:
    """``first,key=value,...``; pairs whose value is None are left out."""
    parts = [first] if first else []
    parts.extend(f"{key}={_text(value)}" for key, value in pairs if value is not None)
    return ",".join(parts)


def network_string(body: Mapping[str, Any]) -> str:
    """The ``netN`` property string of a network block."""
    return property_string(None, [(api, body.get(key)) for key, api in _NETWORK_OPTIONS])


def device_string(path: str, body: Mapping[str, Any]) -> str:
    """The ``devN`` property string of a device passthrough block."""
    return property_string(path, [(api, body.get(key)) for key, api in _DEVICE_OPTIONS])


def volume_string(body: Mapping[str, Any], *, mount_path: str | None = None) -> str:
    """A rootfs or mount point: a new volume (``storage:GiB``) or an existing one (``volume``)."""
    if "volume" in body:
        first, extra = body["volume"], [("size", body.get("size"))]
    else:
        first, extra = f"{body['storage']}:{gib(body['size'])}", []
    pairs = [(api, body.get(key)) for key, api in _VOLUME_OPTIONS]
    if mount_path is not None:
        pairs.append(("mp", mount_path))
    return property_string(first, pairs + extra)


def features_string(features: Mapping[str, Any]) -> str:
    """``key=value`` pairs; an empty ``mount`` list is left out (it is the default)."""
    pairs = [(key, features.get(key)) for key in _FEATURE_OPTIONS]
    return property_string(None, [(key, value) for key, value in pairs if value != []])


def startup_string(startup: Mapping[str, Any]) -> str:
    """The ``startup`` property string."""
    return property_string(None, [(key, startup.get(key)) for key in _STARTUP_OPTIONS])


def environment_string(environment: Mapping[str, str]) -> str:
    """The ``environment`` option value: ``NAME=value`` entries separated by NUL."""
    return "\0".join(f"{name}={value}" for name, value in environment.items())


def free_slot(prefix: str, used: set[str]) -> str:
    """The first unused ``mpN``/``devN`` name."""
    index = 0
    while f"{prefix}{index}" in used:
        index += 1
    return f"{prefix}{index}"


# --- creating a CT ---------------------------------------------------------------------


def create_steps(node: str, vmid: int | None, desired: Mapping[str, Any]) -> list[Step]:
    """The calls that create the CT and then configure its firewall."""
    vmid_value: Any = vmid if vmid is not None else VMID_PLACEHOLDER
    params: dict[str, Any] = {"vmid": vmid_value}
    for key in ("ostemplate", "password", "pool"):
        if key in desired:
            params[key] = desired[key]
    if "password_env" in desired:
        params["password"] = {SECRET_FROM_ENV: desired["password_env"]}
    if "password_file" in desired:
        params["password"] = {SECRET_FROM_FILE: desired["password_file"]}
    if "ssh_public_keys" in desired:
        params["ssh-public-keys"] = "\n".join(desired["ssh_public_keys"])
    for key, api in (("start", "start"), ("ha_managed", "ha-managed")):
        if key in desired:
            params[api] = api_value(desired[key])
    params.update(_config_params(desired))

    steps = [Step("POST", guest_path(node, KIND_CT), params, "create the container")]
    steps.extend(device_steps(node, vmid_value, desired, {}, force=bool(desired.get("devices"))))
    if manages_lxc(desired):
        raw = {key: rules for key, rules in raw_params(desired["lxc"]).items() if rules}
        steps.extend(_raw_lxc_steps(node, vmid_value, raw))
    steps.extend(firewall_steps(guest_path(node, KIND_CT, vmid_value, "firewall"), desired, {}, None))
    return steps


def removed_volumes(changes: list[Change]) -> dict[str, str]:
    """The disk of every mount point that the changes remove (bind mounts have none)."""
    removed = {}
    for change in changes:
        item = parse_change_path(change.path)
        if item is not None and item.name == "mount_point" and item.key is None and change.op == OP_REMOVE:
            volume = str((change.before or {}).get("volume", ""))
            if is_own_volume(volume, None):
                removed[item.label] = volume
    return removed


def destroy_steps(node: str, vmid: int, changes: list[Change]) -> list[Step]:
    """The steps that destroy the disks of removed mount points."""
    return [
        Step(
            METHOD_DESTROY,
            guest_path(node, KIND_CT, vmid, "config"),
            {"volume": volume},
            f"destroy the disk {volume} of the removed mount point {label}",
        )
        for label, volume in removed_volumes(changes).items()
    ]


def device_steps(
    node: str,
    vmid: Any,
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    *,
    force: bool,
) -> list[Step]:
    """The edit of the CT's ``devN`` lines over SSH, as all configured devices.

    Only ``root@pam`` may set devices through the API, an API token never may, so they are
    written into the CT's config file. ``force``: there is a device change to make.
    """
    if not force:
        return []
    entries = [
        device_string(path, {**current.get("devices", {}).get(path, {}), **body})
        for path, body in desired.get("devices", {}).items()
    ]
    paths = ", ".join(desired.get("devices", {})) or "none"
    return [
        Step(METHOD_SSH, guest_path(node, KIND_CT, vmid, "raw"), {DEVICES_KEY: entries}, f"set the devices ({paths})")
    ]


def _raw_lxc_steps(node: str, vmid: Any, raw: Mapping[str, list[str]]) -> list[Step]:
    """The edit of the CT's raw lxc.* lines over SSH (nothing if there is nothing to set)."""
    if not raw:
        return []
    names = ", ".join(sorted(raw))
    return [Step(METHOD_SSH, guest_path(node, KIND_CT, vmid, "raw"), dict(raw), f"set raw LXC options ({names})")]


def _config_params(desired: Mapping[str, Any]) -> dict[str, Any]:
    """The config options of a new container as API parameters."""
    params: dict[str, Any] = {}
    for key, api in _SCALAR_PARAMS.items():
        if key in desired:
            params[api] = api_value(desired[key])
    if desired.get("tags"):
        params["tags"] = ";".join(desired["tags"])
    if desired.get("environment"):
        params["env"] = environment_string(desired["environment"])
    for key, api in _CPU_PARAMS.items():
        if key in desired.get("cpu", {}):
            params[api] = desired["cpu"][key]
    for key, api in _MEMORY_PARAMS.items():
        if key in desired.get("memory", {}):
            params[api] = desired["memory"][key]
    if "features" in desired:
        params["features"] = features_string(desired["features"])
    if "startup" in desired:
        params["startup"] = startup_string(desired["startup"])
    dns = desired.get("dns", {})
    if dns.get("domain"):
        params["searchdomain"] = space_separated(dns["domain"])
    if dns.get("servers"):
        params["nameserver"] = " ".join(dns["servers"])
    params["rootfs"] = volume_string(desired["rootfs"])  # required, so always present
    for path, body in desired.get("mount_points", {}).items():
        params[free_slot("mp", set(params))] = volume_string(body, mount_path=path)
    for label, body in desired.get("networks", {}).items():  # devices: see device_steps
        params[label] = network_string(body)
    return params


# --- updating a CT ---------------------------------------------------------------------


def update_steps(
    node: str,
    vmid: int,
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    slots: Slots,
    changes: list[Change],
    *,
    api_digest: str | None,
    destroy_volumes: bool = False,
    firewall_digests: Mapping[str, Any] | None = None,
) -> list[Step]:
    """The calls that bring an existing CT (and its firewall) to the configured state.

    ``destroy_volumes``: also destroy the disks of the mount points that are removed.
    """
    touched = touched_options(changes)
    params, delete, resizes = _update_config(desired, current, slots, changes, touched)

    steps: list[Step] = []
    if delete:
        params["delete"] = ",".join(delete)
    if params:
        if api_digest:
            params["digest"] = api_digest
        steps.append(Step("PUT", guest_path(node, KIND_CT, vmid, "config"), params, "update the configuration"))
    for disk, size in resizes:
        steps.append(
            Step(
                "PUT", guest_path(node, KIND_CT, vmid, "resize"), {"disk": disk, "size": size}, f"grow {disk} to {size}"
            )
        )
    if destroy_volumes:
        steps.extend(destroy_steps(node, vmid, changes))
    steps.extend(
        device_steps(
            node,
            vmid,
            desired,
            current,
            force=any(change.path.startswith("device[") for change in changes),
        )
    )
    if "lxc" in touched:
        raw = raw_params(desired["lxc"])
        changed = {RAW_KEYS[change.path.removeprefix("lxc.")] for change in changes if change.path.startswith("lxc.")}
        steps.extend(_raw_lxc_steps(node, vmid, {key: raw[key] for key in raw if key in changed}))
    if "firewall" in desired and "firewall" in touched:
        options = {
            change.path.split(".", 1)[1]
            for change in changes
            if change.path.startswith("firewall.") and "[" not in change.path
        }
        steps.extend(
            firewall_steps(
                guest_path(node, KIND_CT, vmid, "firewall"),
                desired,
                current.get("firewall", {}),
                options,
                firewall_digests,
            )
        )
    return steps


def _update_config(
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    slots: Slots,
    changes: list[Change],
    touched: set[str],
) -> tuple[dict[str, Any], list[str], list[tuple[str, str]]]:
    params: dict[str, Any] = {}
    delete: list[str] = []
    resizes: list[tuple[str, str]] = []

    for key, api in _SCALAR_PARAMS.items():
        if key in touched:
            if desired[key] in (None, ""):  # reset to the default: remove the option
                delete.append(api)
            else:
                params[api] = api_value(desired[key])
    _set_or_delete(params, delete, "tags", ";".join(desired.get("tags", [])), "tags" in touched)
    if "environment" in touched:
        _set_or_delete(params, delete, "env", environment_string(desired["environment"]), True)

    for change in changes:
        block, _, key = change.path.partition(".")
        if block in ("cpu", "memory"):
            api = (_CPU_PARAMS if block == "cpu" else _MEMORY_PARAMS)[key]
            _set_or_delete(params, delete, api, change.after, True, keep_zero=True)
    if "features" in touched:
        features = features_string({**current.get("features", {}), **desired["features"]})
        _set_or_delete(params, delete, "features", features, True)
    if "startup" in touched:
        startup = startup_string({**current.get("startup", {}), **desired["startup"]})
        _set_or_delete(params, delete, "startup", startup, True)
    for change in changes:
        if change.path.startswith("dns."):
            key = change.path.split(".")[1]
            api = "searchdomain" if key == "domain" else "nameserver"
            value = space_separated(change.after) if change.after else None
            _set_or_delete(params, delete, api, value, True)

    _update_rootfs(params, resizes, desired, current, changes)
    _update_items(params, delete, resizes, desired, current, slots, changes)
    return params, delete, resizes


def space_separated(value: str | list[str]) -> str:
    """A value that is one string or a list of strings, as Proxmox wants it (separated by space)."""
    return value if isinstance(value, str) else " ".join(value)


def _set_or_delete(
    params: dict[str, Any],
    delete: list[str],
    api: str,
    value: Any,
    wanted: bool,
    *,
    keep_zero: bool = False,
) -> None:
    if not wanted:
        return
    if _is_unset(value, keep_zero=keep_zero):
        delete.append(api)
    else:
        params[api] = value


def _is_unset(value: Any, *, keep_zero: bool) -> bool:
    """None, False and empty values remove an option; so does 0, unless ``keep_zero`` (a CPU limit of 0)."""
    if value is None or value is False:
        return True
    if value == 0 and not isinstance(value, bool):
        return not keep_zero
    return not value


def _update_rootfs(
    params: dict[str, Any],
    resizes: list[tuple[str, str]],
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    changes: list[Change],
) -> None:
    keys = {change.path.split(".", 1)[1] for change in changes if change.path.startswith("rootfs.")}
    if "size" in keys:
        resizes.append(("rootfs", desired["rootfs"]["size"]))
    if keys - {"size", "storage", "volume"}:
        merged = _merge_volume(current["rootfs"], desired["rootfs"])
        params["rootfs"] = volume_string(merged)


def _merge_volume(current: Mapping[str, Any], desired: Mapping[str, Any]) -> dict[str, Any]:
    """The current volume with the options the configuration sets (storage and size stay)."""
    merged = dict(current)
    merged.update({k: v for k, v in desired.items() if k not in ("storage", "size", "volume")})
    return merged


def _update_items(
    params: dict[str, Any],
    delete: list[str],
    resizes: list[tuple[str, str]],
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    slots: Slots,
    changes: list[Change],
) -> None:
    mount_slots = dict(slots.mount_points)
    used_mp = set(mount_slots.values())

    for change in changes:
        item = parse_change_path(change.path)
        if item is None or item.name not in ("network", "mount_point"):
            continue
        name, label, key = item
        removing = change.op == OP_REMOVE and key is None

        if name == "network":
            if removing:
                delete.append(label)
            else:
                merged = {**current.get("networks", {}).get(label, {}), **desired["networks"][label]}
                params[label] = network_string(merged)
        else:
            if removing:
                delete.append(mount_slots[label])
                used_mp.discard(mount_slots.pop(label))
                continue
            slot = mount_slots.get(label)
            if slot is None:  # a new mount point
                slot = mount_slots[label] = free_slot("mp", used_mp)
                used_mp.add(slot)
                params[slot] = volume_string(desired["mount_points"][label], mount_path=label)
                continue
            if key == "size":
                resizes.append((slot, desired["mount_points"][label]["size"]))
            elif key not in ("storage", "volume"):
                merged = _merge_volume(current["mount_points"][label], desired["mount_points"][label])
                params[slot] = volume_string(merged, mount_path=label)


# --- the firewall ----------------------------------------------------------------------
