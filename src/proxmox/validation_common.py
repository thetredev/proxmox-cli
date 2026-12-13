"""Value rules that are not about one kind of guest: the block helpers of the validators, and checks of
names, tags, descriptions, sizes, storages, volumes, MAC addresses, bridges, IP configuration and the
limits of a network device (MTU, VLANs, rate).

``ct_validation`` (and the firewall rules in ``firewall``) are built from these. Every check raises
``ConfigError`` with ``where`` (the block, e.g. ``network "net0"``) in front of the message.
"""

import ipaddress
import re
from collections.abc import Mapping
from typing import Any

from proxmox.config import ConfigError

MIN_VMID, MAX_VMID = 100, 999999999  # the IDs Proxmox allows (also for --id)
MAX_DESCRIPTION_LENGTH = 8192
MAX_DOMAIN_LENGTH = 253
_MIN_MTU, _MAX_MTU = 64, 65535
_MIN_VLAN, _MAX_VLAN = 1, 4094

DOMAIN_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")  # a node name (and one label of a host name)
STORAGE_ID = re.compile(r"[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9]")
VOLUME_ID = re.compile(r"[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9]:[^\s,]+")
PATH_CHARS = re.compile(r"[^\s,\x00]+")
PREFIX_LENGTH = re.compile(r"[0-9]{1,3}")
_SIZE = re.compile(r"([0-9]+(?:\.[0-9]+)?)[KMGT]?")
_INTERFACE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,15}")
_MAC_ADDRESS = re.compile(r"[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_+.-]*")


# --- blocks and plain values -------------------------------------------------------------


def check_keys(where: str, mapping: Mapping[str, Any], allowed: tuple[str, ...]) -> None:
    """Reject keys of ``mapping`` that are not in ``allowed``."""
    unknown = sorted(set(mapping) - set(allowed))
    if unknown:
        raise ConfigError(f"{where}: unknown option(s): {', '.join(unknown)} (allowed: {', '.join(allowed)})")


def single_block(data: Mapping[str, Any], name: str, allowed: tuple[str, ...]) -> dict[str, Any] | None:
    """Return the body of the optional, unlabelled block ``name`` (at most one)."""
    if name not in data:
        return None
    blocks = data[name]
    if not isinstance(blocks, list) or not all(isinstance(block, dict) for block in blocks):
        raise ConfigError(f"{name} must be a block: {name} {{ ... }}")
    if len(blocks) > 1:
        raise ConfigError(f"only one {name} block is allowed")
    (block,) = blocks
    check_keys(name, block, allowed)
    return block


def repeated_blocks(data: Mapping[str, Any], name: str) -> list[dict[str, Any]]:
    """Return the bodies of all unlabelled ``name { ... }`` blocks, in order."""
    blocks = data.get(name, [])
    if not isinstance(blocks, list) or not all(isinstance(block, dict) for block in blocks):
        raise ConfigError(f"{name} must be a block: {name} {{ ... }}")
    return blocks


def labeled_blocks(data: Mapping[str, Any], name: str) -> dict[str, dict[str, Any]]:
    """Return the bodies of all ``name "label" { ... }`` blocks, keyed by label."""
    hint = f'{name} must be a labelled block: {name} "label" {{ ... }}'
    blocks = data.get(name, [])
    if not isinstance(blocks, list):
        raise ConfigError(hint)

    result: dict[str, dict[str, Any]] = {}
    for block in blocks:
        if not isinstance(block, dict) or len(block) != 1:
            raise ConfigError(hint)
        ((label, body),) = block.items()
        if not isinstance(body, dict):
            raise ConfigError(hint)
        if label in result:
            raise ConfigError(f'duplicate {name} "{label}"')
        result[label] = body
    return result


def is_int(value: Any) -> bool:
    """Whether ``value`` is an int (a bool is not)."""
    return isinstance(value, int) and not isinstance(value, bool)


def check_bool(where: str, key: str, value: Any) -> None:
    """Require a bool."""
    if not isinstance(value, bool):
        raise ConfigError(f"{where}: {key} must be true or false, got {value!r}")


def check_flags(where: str, block: Mapping[str, Any], keys: tuple[str, ...]) -> None:
    """Require every flag among ``keys`` that is present to be a bool."""
    for key in keys:
        if key in block:
            check_bool(where, key, block[key])


# the largest integer a JSON number carries exactly: a value above it cannot be sent to the API or stored in a diff file
MAX_INT = 2**53


def check_int(where: str, key: str, value: Any, *, minimum: int, maximum: int | None = None) -> None:
    """Require an int in the range; without ``maximum`` the range ends at ``MAX_INT``."""
    upper = MAX_INT if maximum is None else maximum
    if not is_int(value) or value < minimum or value > upper:
        bounds = f"at least {minimum} and at most {upper}" if maximum is None else f"between {minimum} and {maximum}"
        raise ConfigError(f"{where}: {key} must be an integer {bounds}, got {value!r}")


# a network rate limit in MB/s: 1,000,000 MB/s (about 1 TB/s) is far above any link
MAX_RATE_LIMIT = 1_000_000


def _plain(number: float) -> str:
    """A bound as a reader writes it: 1000000 and not 1e+06."""
    return f"{number:.0f}" if float(number).is_integer() else f"{number:g}"


def check_number(where: str, key: str, value: Any, *, minimum: float, maximum: float) -> None:
    """Require a number in the range."""
    if isinstance(value, bool) or not isinstance(value, int | float) or not minimum <= value <= maximum:
        raise ConfigError(
            f"{where}: {key} must be a number between {_plain(minimum)} and {_plain(maximum)}, got {value!r}"
        )


def check_str(where: str, key: str, value: Any) -> str:
    """Require a string and return it."""
    if not isinstance(value, str):
        raise ConfigError(f"{where}: {key} must be a string, got {value!r}")
    return value


def check_pattern(where: str, key: str, value: Any, pattern: re.Pattern[str], hint: str) -> str:
    """Require a string that matches ``pattern`` and return it."""
    text = check_str(where, key, value)
    if not pattern.fullmatch(text):
        raise ConfigError(f"{where}: {key} must be {hint}, got {text!r}")
    return text


def check_choice(where: str, key: str, value: Any, choices: Any) -> None:
    """Require one of ``choices``."""
    if not isinstance(value, str) or value not in choices:
        allowed = ", ".join(sorted(choices))
        raise ConfigError(f"{where}: {key} must be one of {allowed}, got {value!r}")


def check_str_list(where: str, key: str, value: Any, *, unique: bool = True) -> list[str]:
    """Require a list of strings (unique unless ``unique`` is False) and return it."""
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"{where}: {key} must be a list of strings, got {value!r}")
    if unique and len(set(value)) != len(value):
        raise ConfigError(f"{where}: {key} must not contain duplicates, got {value!r}")
    return value


def check_comment(where: str, value: Any) -> None:
    """Require a valid comment (no line breaks)."""
    comment = check_str(where, "comment", value)
    if "\n" in comment or "\r" in comment:
        raise ConfigError(f"{where}: comment must not contain a line break, got {comment!r}")


def require(where: str, block: Mapping[str, Any], *keys: str) -> None:
    """Require the keys in ``block``."""
    for key in keys:
        if key not in block:
            raise ConfigError(f"{where}: {key} is required")


def is_clean_absolute_path(path: str) -> bool:
    """True if ``path`` is absolute, without empty, ``.`` or ``..`` parts or spaces/commas."""
    if not path.startswith("/") or path.endswith("/") or not PATH_CHARS.fullmatch(path):
        return False
    return all(part not in ("", ".", "..") for part in path[1:].split("/"))


# --- names, network devices and other values every kind of guest has ------------------------


def validate_hostname(value: Any, key: str = "hostname") -> None:
    """A DNS name: dot-separated labels of letters, digits and hyphens (``key`` is the option that holds it)."""
    hostname = check_str("config", key, value)
    labels = hostname.split(".")
    if len(hostname) > MAX_DOMAIN_LENGTH or not all(DOMAIN_LABEL.fullmatch(x) for x in labels):
        raise ConfigError(
            f"config: {key} must consist of letters, digits and hyphens "
            f"(dot-separated labels of at most 63 characters), got {value!r}"
        )


def check_volume_id(where: str, key: str, value: Any) -> str:
    """Require a volume ID like ``local:vztmpl/x``."""
    return check_pattern(where, key, value, VOLUME_ID, "a volume ID like local:snippets/hook.pl")


def check_interface_name(where: str, key: str, value: Any, description: str) -> str:
    """Require a valid interface name; ``description`` says what it names in the error."""
    name = check_str(where, key, value)
    if not _INTERFACE_NAME.fullmatch(name) or name in (".", ".."):
        raise ConfigError(f"{where}: {key} must be {description} (1-15 letters, digits, '_', '.' or '-'), got {name!r}")
    return name


def check_mac_address(where: str, value: Any) -> str:
    """Require a valid MAC address and return it."""
    mac = check_str(where, "mac_address", value)
    if not _MAC_ADDRESS.fullmatch(mac):
        raise ConfigError(f"{where}: mac_address must look like BC:24:11:BB:F1:46, got {mac!r}")
    if int(mac[:2], 16) & 1:
        raise ConfigError(f"{where}: mac_address must be a unicast address, got {mac!r}")
    return mac


def check_network_addressing(where: str, block: Mapping[str, Any]) -> None:
    """Static addressing: ``ip``/``gateway`` (IPv4) and ``ip6``/``gateway6`` (IPv6)."""
    if "ip" in block:
        _check_ip_config(where, "ip", block["ip"], version=4, keywords=("dhcp", "manual"))
    if "ip6" in block:
        _check_ip_config(where, "ip6", block["ip6"], version=6, keywords=("auto", "dhcp", "manual"))
    for key, version in (("gateway", 4), ("gateway6", 6)):
        if key in block:
            text = check_str(where, key, block[key])
            try:  # zone IDs (fe80::1%eth0) are accepted by ipaddress but not by Proxmox
                valid = "%" not in text and ipaddress.ip_address(text).version == version
            except ValueError:
                valid = False
            if not valid:
                raise ConfigError(f"{where}: {key} must be an IPv{version} address, got {text!r}")


def _check_ip_config(where: str, key: str, value: Any, *, version: int, keywords: tuple[str, ...]) -> None:
    text = check_str(where, key, value)
    if text in keywords:
        return
    address, slash, prefix = text.partition("/")
    try:
        # Proxmox requires an address with a prefix length of 8 to 32 (IPv4) or 8 to 128 (IPv6).
        valid = (
            bool(slash)
            and "%" not in address  # zone IDs are accepted by ipaddress but not by Proxmox
            and PREFIX_LENGTH.fullmatch(prefix) is not None
            and 8 <= int(prefix) <= (32 if version == 4 else 128)
            and ipaddress.ip_address(address).version == version
        )
    except ValueError:
        valid = False
    if not valid:
        options = ", ".join(keywords)
        raise ConfigError(
            f"{where}: {key} must be an IPv{version} address with prefix length (like "
            f"{'192.0.2.10/24' if version == 4 else '2001:db8::10/64'}), or one of {options}, "
            f"got {text!r}"
        )


def check_network_limits(where: str, block: Mapping[str, Any]) -> None:
    """Validate ``mtu``, ``vlan`` and ``rate`` of a network block."""
    if "mtu" in block:
        check_int(where, "mtu", block["mtu"], minimum=_MIN_MTU, maximum=_MAX_MTU)
    if "vlan_tag" in block:
        check_int(where, "vlan_tag", block["vlan_tag"], minimum=_MIN_VLAN, maximum=_MAX_VLAN)
    if "trunks" in block:
        trunks = block["trunks"]
        if not isinstance(trunks, list):
            raise ConfigError(f"{where}: trunks must be a list of VLAN IDs, got {trunks!r}")
        for vlan in trunks:
            check_int(where, "trunks entry", vlan, minimum=_MIN_VLAN, maximum=_MAX_VLAN)
        if len(set(trunks)) != len(trunks):
            raise ConfigError(f"{where}: trunks must not contain duplicates, got {trunks!r}")
    if "rate_limit" in block:
        check_number(where, "rate_limit", block["rate_limit"], minimum=0, maximum=MAX_RATE_LIMIT)


def check_description(where: str, value: Any) -> str:
    """Require a valid description and return it."""
    description = check_str(where, "description", value)
    if len(description) > MAX_DESCRIPTION_LENGTH:
        raise ConfigError(
            f"{where}: description must be at most {MAX_DESCRIPTION_LENGTH} characters, got {len(description)}"
        )
    return description


def check_tags(where: str, value: Any) -> list[str]:
    """Require valid tags and return them."""
    tags = check_str_list(where, "tags", value)
    for tag in tags:
        check_pattern(where, "tags entry", tag, _TAG, "letters, digits, '_', '+', '.' or '-'")
    return tags


def check_storage_id(where: str, value: Any) -> str:
    """Require a valid storage ID and return it."""
    storage = check_str(where, "storage", value)
    if not STORAGE_ID.fullmatch(storage):
        raise ConfigError(f"{where}: storage must be a storage ID like local-lvm, got {storage!r}")
    return storage


def check_size(where: str, value: Any) -> str:
    """A positive size like ``8G`` or ``512M`` (a number of bytes without a unit)."""
    size = check_str(where, "size", value)
    match = _SIZE.fullmatch(size)
    if not match or float(match.group(1)) <= 0:
        raise ConfigError(f"{where}: size must be a positive size like 8G or 512M, got {size!r}")
    return size
