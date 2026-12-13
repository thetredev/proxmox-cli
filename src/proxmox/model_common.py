"""The parts of the canonical form that are not about one kind of guest.

Sizes, values as the API returns them (``api_bool``, ``from_api``, property strings, ``read_options`` by
the schema's API names and kinds), the defaults and reset tables of a schema table, and the diff
primitives (``compare``, ``compare_mapping``, ``compare_collection``, ``reset``), and the steps that
``canonicalize`` and ``config_from_api`` share (``canonical_scalars``, ``canonical_blocks``, ``labelled``,
``read_scalars``). ``ct_model``, ``vm_model`` and ``firewall`` are built from them.
"""

import copy
import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from proxmox import schema
from proxmox.plan_model import OP_ADD, OP_CHANGE, OP_REMOVE, Change
from proxmox.schema import Kind, Option

MISSING = schema.MISSING

_SIZE = re.compile(r"([0-9]+(?:\.[0-9]+)?)([KMGT](?:iB)?)?")

_UNITS = (("T", 1024**4), ("G", 1024**3), ("M", 1024**2), ("K", 1024))


# --- defaults and resets of a schema table ------------------------------------------------


def defaults_of(options: dict[str, Option]) -> dict[str, Any]:
    """What Proxmox assumes for each option that is not set."""
    return {key: option.default for key, option in options.items() if option.default is not MISSING}


def resets_of(options: dict[str, Option]) -> dict[str, Any]:
    """What each option that can be reset is set back to when a configuration leaves it out."""
    return {key: option.reset_value for key, option in options.items() if option.resettable}


# --- sizes and values -----------------------------------------------------------------


def parse_size(text: str) -> int:
    """Bytes in a size like ``8G`` or ``512M`` (without a unit, the number is bytes)."""
    match = _SIZE.fullmatch(text)
    if not match:
        raise ValueError(f"not a size: {text!r}")
    number, unit = match.groups()
    multiplier = dict(_UNITS)[unit[0]] if unit else 1
    return int(float(number) * multiplier)


def format_size(size: int) -> str:
    """The shortest exact form of a size in bytes, e.g. ``8G``."""
    for unit, multiplier in _UNITS:
        if size and size % multiplier == 0:
            return f"{size // multiplier}{unit}"
    return str(size)


def gib(size: str) -> str:
    """A size as a number of GiB for ``storage:SIZE_IN_GiB``, e.g. ``8`` or ``0.5``."""
    value = parse_size(size) / 1024**3
    return f"{value:.9f}".rstrip("0").rstrip(".")


def canonical_ip(value: str) -> str:
    """``value`` as a canonical IP address or CIDR (the empty string if it is not one)."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def api_bool(value: Any) -> bool:
    """A flag as the API returns it (1, "1", "on", ...); anything else is false.

    Lenient on purpose, unlike ``config._parse_bool`` (which rejects what it does not know): this
    reads what Proxmox wrote, not what a user typed.
    """
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def split_list(text: str) -> list[str]:
    """Split a list at ``;``, ``,`` and white space; empty items are dropped."""
    return [item for item in re.split(r"[;,\s]+", text) if item]


def parse_property_string(text: str, default_key: str | None = None) -> dict[str, str]:
    """Parse ``key=value,key=value`` (a bare first value is stored under ``default_key``)."""
    result: dict[str, str] = {}
    for raw_part in text.split(","):
        part = raw_part.strip()
        if not part:
            continue
        key, equals, value = part.partition("=")
        if equals:
            result[key] = value
        elif default_key is not None and default_key not in result:
            result[default_key] = key
        else:
            raise ValueError(f"unexpected value {key!r} in {text!r}")
    return result


def number(text: Any) -> int | float:
    """``text`` as an int if it is whole, else a float."""
    value = float(text)
    return int(value) if value == int(value) else value


def from_api(kind: Kind, value: Any) -> Any:
    """A value as the API returns it, in canonical form, by the option's kind."""
    match kind:
        case Kind.BOOL:
            return api_bool(value)
        case Kind.INT:
            return int(value)
        case Kind.NUMBER:
            return number(value)
        case Kind.LIST:
            return sorted(split_list(str(value)))  # the order of these lists does not matter
        case Kind.MAP:
            return dict(item.split("=", 1) for item in str(value).split("\0") if item)
        case _:
            return value  # text as Proxmox wrote it


def read_options(props: Mapping[str, Any], options: Iterable[Option], *, skip: Iterable[str] = ()) -> dict[str, Any]:
    """The values of ``options`` in ``props`` (keyed by API name), by the schema's API names and kinds."""
    skipped = set(skip)
    return {
        option.name: from_api(option.kind, props[option.api])
        for option in options
        if option.api is not None and option.api in props and option.name not in skipped
    }


def read_scalars(api: Mapping[str, Any], options: Iterable[Option]) -> dict[str, Any]:
    """The options a live guest's config sets, in the canonical form (a description without trailing whitespace)."""
    out = read_options(api, options)
    if "description" in out:
        out["description"] = str(out["description"]).rstrip()
    return out


def canonical_scalars(config: Mapping[str, Any], keys: Iterable[str]) -> dict[str, Any]:
    """The options of ``keys`` that a configuration sets, copied (a description without trailing whitespace)."""
    out = {key: copy.deepcopy(config[key]) for key in keys if key in config}
    if "description" in out:
        out["description"] = out["description"].rstrip()
    return out


def canonical_blocks(config: Mapping[str, Any], names: Iterable[str]) -> dict[str, dict[str, Any]]:
    """The single-section blocks of ``names`` that a configuration has: the body of the one section, copied."""
    return {name: dict(config[name][0]) for name in names if name in config}


def labelled(items: Iterable[Mapping[str, Any]], convert: Callable[[Mapping[str, Any]], Any]) -> dict[str, Any]:
    """A collection of labelled items (each a mapping of one label to its body) by label, each body converted."""
    return {label: convert(body) for item in items for label, body in item.items()}


# --- the diff --------------------------------------------------------------------------


def same(desired: Any, current: Any) -> bool:
    """Whether the desired and the current value are the same (a bool is never equal to an int)."""
    return isinstance(desired, bool) == isinstance(current, bool) and desired == current


def compare(changes: list[Change], path: str, desired: Any, current: Any, note: str = "") -> None:
    """Add a change for ``path`` if the desired value differs; None means: remove it."""
    if desired is None:  # explicitly unset
        if current is not MISSING and current is not None:
            changes.append(Change(path, OP_REMOVE, current, None))
    elif current is MISSING:
        changes.append(Change(path, OP_ADD, None, desired))
    elif not same(desired, current):
        changes.append(Change(path, OP_CHANGE, current, desired, note))


def compare_mapping(
    changes: list[Change],
    prefix: str,
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    defaults: Mapping[str, Any],
) -> None:
    """Compare two maps key by key and add the changes."""
    for key, value in desired.items():
        path = f"{prefix}.{key}"
        note = ""
        if key == "size" and key in current:
            note = "grow" if parse_size(value) > parse_size(current[key]) else "shrink"
        compare(changes, path, value, current.get(key, defaults.get(key, MISSING)), note)


def compare_collection(
    changes: list[Change],
    name: str,
    desired: Mapping[str, Mapping[str, Any]],
    current: Mapping[str, Mapping[str, Any]],
    defaults: Mapping[str, Any],
) -> None:
    """Compare two collections of labelled items and add the changes."""
    for label, item in desired.items():
        if label not in current:
            changes.append(Change(f"{name}[{label}]", OP_ADD, None, dict(item)))
        else:
            compare_mapping(changes, f"{name}[{label}]", item, current[label], defaults)
    for label, item in current.items():
        if label not in desired:
            changes.append(Change(f"{name}[{label}]", OP_REMOVE, dict(item), None))


def reset(wanted: dict[str, Any], live: Mapping[str, Any], resets: Mapping[str, Any]) -> None:
    """Add to ``wanted`` the options it leaves out but the live guest has set to something else."""
    for key, default in resets.items():
        if key in wanted or key not in live:
            continue
        value = live[key]
        if value is None or (default is not None and same(default, value)):
            continue
        wanted[key] = copy.deepcopy(default)


def api_value(value: Any) -> Any:
    """A canonical value as the API expects it (booleans become 1/0)."""
    if isinstance(value, bool):
        return int(value)
    return value


def touched_options(changes: list[Change]) -> set[str]:
    """The top-level options (``rootfs``, ``network``, ...) that the changes touch."""
    return {re.split(r"[.\[]", change.path, maxsplit=1)[0] for change in changes}
