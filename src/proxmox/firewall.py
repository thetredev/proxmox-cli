"""The firewall of a guest (CT or VM): its options, rules, aliases and IP sets.

Proxmox gives CTs and VMs the same firewall below their API path (``nodes/<node>/lxc/<vmid>/firewall``
and ``.../qemu/<vmid>/firewall``), so everything about it is here, once: the value rules of the
``firewall`` block (``validate_firewall``), its canonical form (``canonical_firewall``, from the API:
``firewall_from_api``), what a configuration that leaves parts out resets (``complete_firewall``), the
diff (``diff_firewall``) and the steps that apply it (``firewall_steps``, and ``FIREWALL_STEP_SHAPES``:
what such a step may contain). The value rules come from the ``pve-firewall`` sources.
"""

import copy
import ipaddress
import re
from collections.abc import Mapping, Sequence
from typing import Any

from proxmox import schema
from proxmox.config import ConfigError
from proxmox.model_common import (
    MISSING,
    api_bool,
    api_value,
    canonical_ip,
    compare,
    compare_mapping,
    defaults_of,
    read_options,
    reset,
    resets_of,
)
from proxmox.plan_model import OP_ADD, OP_CHANGE, OP_REMOVE, Change, Step
from proxmox.pve_firewall_data import (
    ICMP_TYPE_NAMES,
    ICMPV6_TYPE_NAMES,
    MACRO_NAMES,
    PROTOCOL_NAMES,
    PROTOCOL_NUMBERS,
    SERVICE_NAMES,
)
from proxmox.schema import Kind, Option
from proxmox.validation_common import (
    PREFIX_LENGTH,
    check_choice,
    check_comment,
    check_flags,
    check_keys,
    check_str,
    is_int,
    labeled_blocks,
    repeated_blocks,
    require,
    single_block,
)

LOG_LEVELS = frozenset({"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "nolog"})
POLICIES = frozenset({"ACCEPT", "REJECT", "DROP"})
RULE_TYPES = ("in", "out", "group")
RULE_ACTIONS = ("ACCEPT", "DROP", "REJECT")
# Protocols for which the Proxmox firewall accepts ports (names and numbers): udp, udplite, tcp,
# dccp and sctp.
PROTOCOLS_WITH_PORTS = frozenset({"udp", "17", "udplite", "136", "tcp", "6", "dccp", "33", "sctp", "132"})
# Protocols that fix the IP version of a rule.
_IP_VERSION_BY_PROTO = {"icmp": 4, "icmpv6": 6, "ipv6-icmp": 6}
# ICMP type names accepted by ``icmp_type``, by protocol.
_ICMP_TYPES_BY_PROTO = {
    "icmp": ICMP_TYPE_NAMES,
    "icmpv6": ICMPV6_TYPE_NAMES,
    "ipv6-icmp": ICMPV6_TYPE_NAMES,
}
_MACROS_BY_LOWERCASE = {name.lower(): name for name in MACRO_NAMES}

# The keys each block allows come from the schema (proxmox.schema), in its order.
_FIREWALL_FLAGS = schema.names(option for option in schema.FIREWALL_OPTIONS if option.kind is Kind.BOOL)
_FIREWALL_KEYS = schema.names(schema.FIREWALL)
_ALIAS_KEYS = schema.ALIAS
_IPSET_KEYS = schema.IPSET
_IPSET_ENTRY_KEYS = schema.IPSET_ENTRY
_RULE_KEYS = schema.RULE
_GROUP_RULE_KEYS = schema.GROUP_RULE
FIREWALL_OPTION_KEYS = schema.names(schema.FIREWALL_OPTIONS)
FIREWALL_OPTIONS: dict[str, Option] = schema.by_name(schema.FIREWALL_OPTIONS)
_FIREWALL_DEFAULTS = defaults_of(FIREWALL_OPTIONS)
_RESET_FIREWALL = resets_of(FIREWALL_OPTIONS)

_MAX_PORT = 65535
_MAX_PORT_NUMBERS = 15  # in a dport list; a range counts as two
_MAX_DEST_LENGTH = 512
_MAX_ALIAS_LENGTH = 64

# Proxmox API schema for security groups: pattern [A-Za-z][A-Za-z0-9\-\_]+, 2-18 characters.
_GROUP_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,17}")
# Firewall alias and IP set names: [A-Za-z][A-Za-z0-9\-\_]+, 2-64 characters.
_FIREWALL_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,63}")
# Firewall aliases and IP sets as referenced from rules, optionally scoped.
# A reference to a firewall alias: [dc/|guest/]name. IP addresses never match (digits or ':' first).
ALIAS_REFERENCE = re.compile(r"(?:(?P<scope>dc|guest)/)?(?P<name>[A-Za-z][A-Za-z0-9_-]+)")
_ALIAS = ALIAS_REFERENCE
_IPSET = re.compile(r"\+(?:guest/|dc/|sdn/)?[A-Za-z][A-Za-z0-9_-]+")
_PORT_NUMBER = re.compile(r"[0-9]+")
_PORT_RANGE = re.compile(r"([0-9]+):([0-9]+)")

# A rule's fields as API parameters: `enable` is always sent (see rule_params), `ipversion` never.
_RULE_PARAMS = tuple(key for key in schema.RULE if key not in ("enable", "ipversion"))
_RULE_STEP_KEYS = frozenset({*(key.replace("_", "-") for key in _RULE_PARAMS), "enable"})

# What a firewall step may contain (a diff file is untrusted data, see apply._validate_steps):
# (method, path below the guest's API path, allowed parameters). A parameter "delete" lists
# options to remove: each must be allowed as well.
FIREWALL_STEP_SHAPES: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("PUT", re.compile("firewall/options"), frozenset({*FIREWALL_OPTION_KEYS, "delete", "digest"})),
    ("POST", re.compile("firewall/rules"), _RULE_STEP_KEYS),
    ("PUT", re.compile("firewall/rules/[0-9]+"), _RULE_STEP_KEYS | {"delete", "digest"}),
    ("DELETE", re.compile("firewall/rules/[0-9]+"), frozenset({"digest"})),
    ("POST", re.compile("firewall/aliases"), frozenset({"name", "cidr", "comment"})),
    ("PUT", re.compile("firewall/aliases/[^/]+"), frozenset({"cidr", "comment", "digest"})),
    ("DELETE", re.compile("firewall/aliases/[^/]+"), frozenset({"digest"})),
    ("POST", re.compile("firewall/ipset"), frozenset({"name", "comment", "rename"})),
    ("DELETE", re.compile("firewall/ipset/[^/]+"), frozenset({"force"})),
    ("POST", re.compile("firewall/ipset/[^/]+"), frozenset({"cidr", "nomatch", "comment"})),
    # an entry's path ends with its CIDR, which has a slash of its own: ipset/lan/10.0.0.0/24
    ("PUT", re.compile("firewall/ipset/[^/]+/[^/]+(?:/[0-9]+)?"), frozenset({"nomatch", "comment", "digest"})),
    ("DELETE", re.compile("firewall/ipset/[^/]+/[^/]+(?:/[0-9]+)?"), frozenset({"digest"})),
)
# A digest is what Proxmox answers a read with: a write that carries the digest of the object it changes is refused
# if the object changed since (the "detected modified configuration" answer). Only the writes that take one get it
# (not a POST, nor the removal of a whole IP set).


# --- validation ----------------------------------------------------------------------


def validate_firewall(data: Mapping[str, Any], networks: frozenset[str]) -> None:
    """Validate a ``firewall`` block; ``networks`` are the network labels its options may name."""
    block = single_block(data, "firewall", _FIREWALL_KEYS)
    if block is None:
        return
    check_flags("firewall", block, _FIREWALL_FLAGS)
    for key in ("log_level_in", "log_level_out"):
        if key in block:
            check_choice("firewall", key, block[key], LOG_LEVELS)
    for key in ("policy_in", "policy_out"):
        if key in block:
            check_choice("firewall", key, block[key], POLICIES)

    rules = block.get("rule", [])
    if not isinstance(rules, list) or not all(isinstance(rule, dict) for rule in rules):
        raise ConfigError("firewall: rule must be a block: rule { ... }")
    for position, rule in enumerate(rules, start=1):
        _validate_rule(f"firewall rule #{position}", rule, networks)

    _validate_aliases(block)
    _validate_ipsets(block)


def _validate_aliases(firewall: Mapping[str, Any]) -> None:
    seen: set[str] = set()
    for name, alias in labeled_blocks(firewall, "alias").items():
        where = f'firewall alias "{name}"'
        _check_firewall_name("firewall alias", name)
        if name.lower() in seen:  # Proxmox treats alias names case-insensitively
            raise ConfigError(f"{where}: duplicate alias name (names are case-insensitive)")
        seen.add(name.lower())
        check_keys(where, alias, _ALIAS_KEYS)
        require(where, alias, "cidr")
        _check_ip_or_cidr(where, "cidr", alias["cidr"], allow_alias=False)
        if "comment" in alias:
            check_comment(where, alias["comment"])


def _validate_ipsets(firewall: Mapping[str, Any]) -> None:
    for name, ipset in labeled_blocks(firewall, "ipset").items():
        where = f'firewall ipset "{name}"'
        _check_firewall_name("firewall ipset", name)
        check_keys(where, ipset, _IPSET_KEYS)
        if "comment" in ipset:
            check_comment(where, ipset["comment"])
        for position, entry in enumerate(repeated_blocks(ipset, "entry"), start=1):
            entry_where = f"{where} entry #{position}"
            check_keys(entry_where, entry, _IPSET_ENTRY_KEYS)
            require(entry_where, entry, "cidr")
            _check_ip_or_cidr(entry_where, "cidr", entry["cidr"], allow_alias=True)
            check_flags(entry_where, entry, ("nomatch",))
            if "comment" in entry:
                check_comment(entry_where, entry["comment"])


def _check_firewall_name(kind: str, name: str) -> None:
    if not _FIREWALL_NAME.fullmatch(name):
        raise ConfigError(
            f"{kind}: label must be a name of 2-64 letters, digits, '_' or '-' starting with a letter, got {name!r}"
        )


def _check_ip_or_cidr(where: str, key: str, value: Any, *, allow_alias: bool) -> None:
    """An IP address or CIDR network (host bits are cleaned by Proxmox), or optionally an alias."""
    text = check_str(where, key, value)
    if allow_alias and _ALIAS.fullmatch(text) and len(text) <= _MAX_ALIAS_LENGTH:
        return
    try:
        _parse_ip_or_network(text, strict=False)
    except ValueError:
        what = "an IP address, CIDR network or alias" if allow_alias else "an IP address or CIDR"
        raise ConfigError(f"{where}: {key} must be {what}, got {text!r}") from None


def _validate_rule(where: str, rule: Mapping[str, Any], networks: frozenset[str]) -> None:
    check_keys(where, rule, _RULE_KEYS)
    require(where, rule, "type", "action")

    rule_type = rule["type"]
    check_choice(where, "type", rule_type, RULE_TYPES)
    if rule_type == "group":
        _validate_group_rule(where, rule)
    else:
        check_choice(where, "action", rule["action"], RULE_ACTIONS)
        if "log" in rule:
            check_choice(where, "log", rule["log"], LOG_LEVELS)

    if "iface" in rule:
        iface = check_str(where, "iface", rule["iface"])
        if iface not in networks:
            declared = ", ".join(sorted(networks)) or "none"
            raise ConfigError(f"{where}: iface {iface!r} is not a declared network (declared: {declared})")
    check_flags(where, rule, ("enable",))
    if "comment" in rule:
        check_comment(where, rule["comment"])
    if "ipversion" in rule and not (is_int(rule["ipversion"]) and rule["ipversion"] in (4, 6)):
        raise ConfigError(f"{where}: ipversion must be 4 or 6, got {rule['ipversion']!r}")

    proto = _validate_rule_proto(where, rule["proto"]) if "proto" in rule else None
    if "macro" in rule:
        _validate_rule_macro(where, rule["macro"])
    source_version = _validate_rule_address(where, "source", rule) if "source" in rule else None
    dest_version = _validate_rule_address(where, "dest", rule) if "dest" in rule else None
    for key in ("sport", "dport"):
        if key in rule:
            _validate_rule_port(where, key, rule[key], proto)
    if "icmp_type" in rule:
        _validate_rule_icmp_type(where, rule["icmp_type"], proto)
    _check_ip_versions(where, rule, proto, {"source": source_version, "dest": dest_version})


def _validate_rule_proto(where: str, value: Any) -> str:
    """Check ``proto`` (a protocol name or number from /etc/protocols); return it as a string."""
    if is_int(value):
        proto = str(value)
    elif isinstance(value, str):
        proto = value
    else:
        raise ConfigError(f"{where}: proto must be a protocol name or number, got {value!r}")
    if proto not in PROTOCOL_NAMES and proto not in PROTOCOL_NUMBERS:
        raise ConfigError(
            f"{where}: unknown proto {value!r}; use a protocol name such as tcp, udp or icmp, "
            f"or a protocol number (see /etc/protocols)"
        )
    return proto


def _validate_rule_macro(where: str, value: Any) -> None:
    macro = check_str(where, "macro", value)
    if macro.lower() not in _MACROS_BY_LOWERCASE:  # Proxmox matches macro names case-insensitively
        raise ConfigError(f"{where}: unknown macro {macro!r}; use a firewall macro such as DNS")


def _validate_rule_port(where: str, key: str, value: Any, proto: str | None) -> None:
    if proto is None:
        raise ConfigError(f"{where}: {key} requires proto")
    if proto not in PROTOCOLS_WITH_PORTS:
        raise ConfigError(
            f"{where}: proto {proto!r} does not support ports; {key} needs tcp, udp, udplite, dccp or sctp"
        )
    problem = _port_spec_problem(value)
    if problem:
        raise ConfigError(f"{where}: invalid {key} {value!r}: {problem}")


def _port_spec_problem(value: Any) -> str | None:
    """Return why ``value`` is not a valid port specification, or None if it is valid.

    Valid is a port number (0-65535), or a string holding a comma-separated list of port
    numbers, ranges like ``80:85`` and service names such as ``http``. At most 15 port numbers
    may be listed, and a range counts as two.
    """
    if is_int(value):
        return None if 0 <= value <= _MAX_PORT else f"ports go from 0 to {_MAX_PORT}"
    if not isinstance(value, str) or not value:
        return "expected a port number or a port specification such as '80:85' or 'http,https'"

    numbers = 0
    for item in value.split(","):
        if not item:
            return "extraneous comma in list"
        if range_match := _PORT_RANGE.fullmatch(item):
            low, high = int(range_match.group(1)), int(range_match.group(2))
            if max(low, high) > _MAX_PORT:
                return f"ports go from 0 to {_MAX_PORT} (in {item!r})"
            if low > high:
                return f"backwards range {item!r}, did you mean '{high}:{low}'?"
            numbers += 2
        elif _PORT_NUMBER.fullmatch(item):
            if int(item) > _MAX_PORT:
                return f"ports go from 0 to {_MAX_PORT} (in {item!r})"
            numbers += 1
        elif item not in SERVICE_NAMES:
            return f"{item!r} is neither a port, a port range nor a known service name"
    if numbers > _MAX_PORT_NUMBERS:
        return f"too many port numbers (more than {_MAX_PORT_NUMBERS}; a range counts as two)"
    return None


def _validate_rule_icmp_type(where: str, value: Any, proto: str | None) -> None:
    types = _ICMP_TYPES_BY_PROTO.get(proto or "")
    if types is None:
        raise ConfigError(f"{where}: icmp_type requires proto icmp, icmpv6 or ipv6-icmp")
    icmp_type = check_str(where, "icmp_type", value)
    if icmp_type not in types:
        raise ConfigError(
            f"{where}: unknown icmp_type {icmp_type!r} for proto {proto!r}; use a type name such as echo-request"
        )


def _check_ip_versions(
    where: str,
    rule: Mapping[str, Any],
    proto: str | None,
    address_versions: Mapping[str, int | None],
) -> None:
    """Reject rules whose protocol, addresses and ipversion do not agree on IPv4/IPv6."""
    claims: list[tuple[str, int]] = []
    if proto in _IP_VERSION_BY_PROTO:
        claims.append((f"proto {proto!r}", _IP_VERSION_BY_PROTO[proto]))
    for key, version in address_versions.items():
        if version is not None:
            claims.append((f"{key} {rule[key]!r}", version))
    if "ipversion" in rule:
        claims.append(("ipversion", rule["ipversion"]))
    if len({version for _, version in claims}) > 1:
        detail = ", ".join(f"{what} is IPv{version}" for what, version in claims)
        raise ConfigError(f"{where}: conflicting IP versions: {detail}")


def _validate_group_rule(where: str, rule: Mapping[str, Any]) -> None:
    check_keys(where, rule, _GROUP_RULE_KEYS)
    group = check_str(where, "action", rule["action"])
    if not _GROUP_NAME.fullmatch(group):
        raise ConfigError(f"{where}: action must be a security group name, got {group!r}")


def _validate_rule_address(where: str, key: str, rule: Mapping[str, Any]) -> int | None:
    """Check ``source`` or ``dest``; return its IP version, or None for an alias or IP set."""
    spec = check_str(where, key, rule[key])
    try:
        return _parse_address_spec(spec)
    except ValueError as exc:
        raise ConfigError(f"{where}: invalid {key} {spec!r}: {exc}") from None


def _parse_address_spec(spec: str) -> int | None:
    """Parse a Proxmox address spec; return its IP version, or None for an alias or IP set.

    A spec is an IP set (``+name``), an alias (``name``, ``dc/name`` or ``guest/name``), a single
    address range (``first-last``), or a comma-separated list of IP addresses and CIDR networks.
    IPv4 and IPv6 must not be mixed.
    """
    if len(spec) > _MAX_DEST_LENGTH:
        raise ValueError(f"longer than {_MAX_DEST_LENGTH} characters")
    if spec.startswith("+"):
        if not _IPSET.fullmatch(spec) or len(spec) > _MAX_ALIAS_LENGTH + 1:
            raise ValueError("not a valid IP set name")
        return None
    if _ALIAS.fullmatch(spec):
        if len(spec) > _MAX_ALIAS_LENGTH:
            raise ValueError("alias name is too long")
        return None

    elements = spec.split(",")
    versions: set[int] = set()
    for element in elements:
        if not element:
            raise ValueError("extraneous comma in list")
        ends = element.split("-")
        if len(ends) > 2:
            raise ValueError(f"{element!r} is not an IP address, CIDR network or range")
        if len(ends) == 2:
            if len(elements) > 1:
                raise ValueError("an address range cannot be combined with other entries")
            first, last = _parse_ip(ends[0]), _parse_ip(ends[1])
            if first.version != last.version:
                raise ValueError("a range must not mix IPv4 and IPv6 addresses")
            if first > last:
                raise ValueError(f"range {element!r} ends before it starts")
            versions.add(first.version)
        else:
            versions.add(_parse_ip_or_network(element))
    if len(versions) > 1:
        raise ValueError("must not mix IPv4 and IPv6 addresses")
    return versions.pop()


def _parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        if "%" in text:  # IPv6 zone IDs are accepted by ipaddress but not by Proxmox
            raise ValueError(text)
        return ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"{text!r} is not a valid IPv4 or IPv6 address") from None


def _parse_ip_or_network(text: str, *, strict: bool = True) -> int:
    """Return the IP version of an address or CIDR network.

    With ``strict`` the host bits of a network must be zero (as for rule addresses); Proxmox
    cleans them for aliases and IP sets, which pass ``strict=False``.
    """
    address, slash, prefix = text.partition("/")
    if not slash:
        return _parse_ip(text).version
    try:
        if "%" in address or not PREFIX_LENGTH.fullmatch(prefix):
            raise ValueError(text)
        return ipaddress.ip_network(text, strict=strict).version
    except ValueError:
        detail = "; host bits must be zero" if strict else ""
        raise ValueError(f"{text!r} is not a valid CIDR network (like 192.0.2.0/24{detail})") from None


# --- canonical form, the live firewall and the diff -------------------------------------


def canonical_cidr(value: str) -> str:
    """An IP address or network as ``address/prefix`` (host bits cleaned); aliases unchanged."""
    if ALIAS_REFERENCE.fullmatch(value):
        return value
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return value


def canonical_address_spec(spec: str) -> str:
    """Normalise a rule's ``source``/``dest``: IP sets and aliases stay, addresses are compressed."""
    if spec.startswith("+") or ALIAS_REFERENCE.fullmatch(spec):
        return spec
    parts = []
    for element in spec.split(","):
        if "-" in element:
            parts.append("-".join(canonical_ip(end) for end in element.split("-")))
        elif "/" in element:
            parts.append(canonical_cidr(element))
        else:
            parts.append(canonical_ip(element))
    return ",".join(parts)


def canonical_rule(rule: Mapping[str, Any]) -> dict[str, Any]:
    """A firewall rule without what Proxmox derives or defaults (position, digest, ipversion)."""
    out: dict[str, Any] = {}
    for raw_key, raw_value in rule.items():
        key = raw_key.replace("-", "_")
        value = raw_value
        if key in ("pos", "digest", "ipversion"):
            continue
        if key == "enable":
            if not api_bool(value):
                out["enable"] = False
            continue
        if key == "log" and value == "nolog":
            continue
        if key == "comment" and not value:
            continue
        if key in ("dport", "sport", "proto"):
            value = str(value)
        elif key == "macro":
            value = _MACROS_BY_LOWERCASE.get(str(value).lower(), value)
        elif key in ("source", "dest"):
            value = canonical_address_spec(value)
        out[key] = value
    return out


def canonical_firewall(block: Mapping[str, Any]) -> dict[str, Any]:
    """The canonical form of a ``firewall`` block."""
    out: dict[str, Any] = {}
    options = {key: block[key] for key in FIREWALL_OPTION_KEYS if key in block}
    if options:
        out["options"] = options
    if "rule" in block:
        out["rules"] = [canonical_rule(rule) for rule in block["rule"]]
    if "alias" in block:
        out["aliases"] = {
            name.lower(): _canonical_alias(name, body) for item in block["alias"] for name, body in item.items()
        }
    if "ipset" in block:
        out["ipsets"] = {
            name.lower(): _canonical_ipset(name, body.get("comment"), body.get("entry", []))
            for item in block["ipset"]
            for name, body in item.items()
        }
    return out


def _canonical_alias(name: str, body: Mapping[str, Any]) -> dict[str, Any]:
    out = {"name": name, "cidr": canonical_cidr(body["cidr"])}
    if body.get("comment"):
        out["comment"] = body["comment"]
    return out


def _canonical_ipset(name: str, comment: str | None, entries: Sequence[Mapping[str, Any]]) -> dict:
    out: dict[str, Any] = {"name": name, "entries": []}
    if comment:
        out["comment"] = comment
    for entry in entries:
        item = {"cidr": canonical_cidr(entry["cidr"])}
        if entry.get("nomatch"):
            item["nomatch"] = True
        if entry.get("comment"):
            item["comment"] = entry["comment"]
        out["entries"].append(item)
    out["entries"].sort(key=lambda item: item["cidr"])
    return out


def firewall_from_api(
    options: Mapping[str, Any],
    rules: Sequence[Mapping[str, Any]],
    aliases: Sequence[Mapping[str, Any]],
    ipsets: Mapping[str, tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]]],
) -> dict[str, Any]:
    """Convert a guest's firewall as returned by the API to canonical form.

    ``ipsets`` maps an IP set's name to its API entry and the list of its entries.
    """
    return {
        "options": read_options(options, schema.FIREWALL_OPTIONS),
        "rules": [canonical_rule(rule) for rule in rules],
        "aliases": {alias["name"].lower(): _canonical_alias(alias["name"], alias) for alias in aliases},
        "ipsets": {
            name.lower(): _canonical_ipset(name, entry.get("comment"), entries)
            for name, (entry, entries) in ipsets.items()
        },
    }


def complete_firewall(wanted: Mapping[str, Any] | None, live: Mapping[str, Any]) -> dict[str, Any]:
    """The configured firewall of an existing guest with what it leaves out made explicit.

    Options it does not set are reset (see ``_RESET_FIREWALL``); rules, aliases and IP sets it
    leaves out altogether are removed. Empty if there is nothing to set.
    """
    firewall = copy.deepcopy(dict(wanted or {}))
    options = firewall.get("options", {})
    reset(options, live.get("options", {}), _RESET_FIREWALL)
    if options:
        firewall["options"] = options
    for key, empty in (("rules", []), ("aliases", {}), ("ipsets", {})):
        if key not in firewall and live.get(key):
            firewall[key] = empty
    return firewall


def diff_firewall(
    changes: list[Change], desired: Mapping[str, Any], current: Mapping[str, Any], use_defaults: bool
) -> None:
    """Add the changes between the desired and the current firewall to ``changes``."""
    if "options" in desired:
        defaults = _FIREWALL_DEFAULTS if use_defaults else {}
        compare_mapping(changes, "firewall", desired["options"], current.get("options", {}), defaults)

    if "rules" in desired:
        current_rules = current.get("rules", [])
        for index in range(max(len(desired["rules"]), len(current_rules))):
            new = desired["rules"][index] if index < len(desired["rules"]) else MISSING
            old = current_rules[index] if index < len(current_rules) else MISSING
            path = f"firewall.rule[{index}]"
            if old is MISSING:
                changes.append(Change(path, OP_ADD, None, new))
            elif new is MISSING:
                changes.append(Change(path, OP_REMOVE, old, None))
            elif new != old:
                changes.append(Change(path, OP_CHANGE, old, new))

    if "aliases" in desired:
        _diff_aliases(changes, desired["aliases"], current.get("aliases", {}))
    if "ipsets" in desired:
        _diff_ipsets(changes, desired["ipsets"], current.get("ipsets", {}))


def _diff_aliases(changes: list[Change], desired: Mapping[str, Mapping[str, Any]], current: Mapping[str, Any]) -> None:
    for key, alias in desired.items():
        old = current.get(key)
        path = f"firewall.alias[{alias['name']}]"
        if old is None:
            changes.append(Change(path, OP_ADD, None, dict(alias)))
        else:
            for field_name in ("cidr", "comment"):
                compare(changes, f"{path}.{field_name}", alias.get(field_name, ""), old.get(field_name, ""))
    for key, old in current.items():
        if key not in desired:
            changes.append(Change(f"firewall.alias[{old['name']}]", OP_REMOVE, dict(old), None))


def _diff_ipsets(changes: list[Change], desired: Mapping[str, Mapping[str, Any]], current: Mapping[str, Any]) -> None:
    for key, ipset in desired.items():
        old = current.get(key)
        path = f"firewall.ipset[{ipset['name']}]"
        if old is None:
            changes.append(Change(path, OP_ADD, None, copy.deepcopy(ipset)))
            continue
        compare(changes, f"{path}.comment", ipset.get("comment", ""), old.get("comment", ""))
        new_entries = {entry["cidr"]: entry for entry in ipset["entries"]}
        old_entries = {entry["cidr"]: entry for entry in old["entries"]}
        for cidr, entry in new_entries.items():
            entry_path = f"{path}.entry[{cidr}]"
            if cidr not in old_entries:
                changes.append(Change(entry_path, OP_ADD, None, dict(entry)))
            elif entry != old_entries[cidr]:
                changes.append(Change(entry_path, OP_CHANGE, old_entries[cidr], dict(entry)))
        for cidr, entry in old_entries.items():
            if cidr not in new_entries:
                changes.append(Change(f"{path}.entry[{cidr}]", OP_REMOVE, dict(entry), None))
    for key, old in current.items():
        if key not in desired:
            changes.append(Change(f"firewall.ipset[{old['name']}]", OP_REMOVE, copy.deepcopy(old), None))


# --- steps ---------------------------------------------------------------------------


def rule_params(rule: Mapping[str, Any]) -> dict[str, Any]:
    """A canonical firewall rule as API parameters."""
    params: dict[str, Any] = {key.replace("_", "-"): rule[key] for key in _RULE_PARAMS if key in rule}
    params["enable"] = int(rule.get("enable", True))
    return params


def firewall_digests(
    options: Mapping[str, Any],
    rules: Sequence[Mapping[str, Any]],
    aliases: Sequence[Mapping[str, Any]],
    ipsets: Mapping[str, tuple[Mapping[str, Any], Sequence[Mapping[str, Any]]]],
) -> dict[str, Any]:
    """The digests Proxmox gives the firewall's objects as read (what a write of each one must carry).

    Options: one digest. Rules: a list, by position. Aliases: by lower-case name. IP sets: by lower-case name,
    with the digest of each entry by CIDR.
    """
    return {
        "options": options.get("digest"),
        "rules": [rule.get("digest") for rule in rules],
        "aliases": {alias["name"].lower(): alias.get("digest") for alias in aliases},
        "ipsets": {
            name.lower(): {"entries": {entry["cidr"]: entry.get("digest") for entry in entries}}
            for name, (_entry, entries) in ipsets.items()
        },
    }


def _with_digest(params: dict[str, Any], digest: Any) -> dict[str, Any]:
    """The parameters of a write, with the digest of the object it changes (if Proxmox gave one)."""
    return {**params, "digest": digest} if digest else params


def firewall_steps(
    base: str,
    desired: Mapping[str, Any],
    current: Mapping[str, Any],
    options: set[str] | None,
    digests: Mapping[str, Any] | None = None,
) -> list[Step]:
    """The calls that bring a guest's firewall to the configured state.

    ``options`` names the firewall options that differ (None: set all configured options). ``digests`` is
    ``firewall_digests`` of the live firewall: each write of an existing object carries that object's digest.
    """
    wanted = desired.get("firewall", {})
    if not wanted:
        return []
    digests = digests or {}
    steps = _option_steps(base, wanted, options, digests.get("options"))

    rules = wanted.get("rules")
    rule_updates: list[Step] = []
    deletions: list[Step] = []
    additions: list[Step] = []
    if rules is not None:
        current_rules = current.get("rules", [])
        for index, (new, old) in enumerate(zip(rules, current_rules, strict=False)):
            if new != old:
                params = rule_params(new)
                unset = sorted(key.replace("_", "-") for key in old if key in _RULE_PARAMS and key not in new)
                if unset:
                    params["delete"] = ",".join(unset)
                rule_updates.append(
                    Step(
                        "PUT",
                        f"{base}/rules/{index}",
                        _with_digest(params, _at(digests.get("rules"), index)),
                        f"update rule #{index}",
                    )
                )
        for position in reversed(range(len(rules), len(current_rules))):
            deletions.append(
                Step(
                    "DELETE",
                    f"{base}/rules/{position}",
                    _with_digest({}, _at(digests.get("rules"), position)),
                    f"delete rule #{position}",
                )
            )
        for index in range(len(current_rules), len(rules)):
            additions.append(Step("POST", f"{base}/rules", rule_params(rules[index]), f"add rule #{index}"))

    removals, updates = _alias_and_ipset_steps(base, wanted, current, digests)
    return [*steps, *rule_updates, *deletions, *removals, *updates, *additions]


def _at(items: Any, index: int) -> Any:
    """The digest at ``index`` of a list of digests (None if there is none)."""
    return items[index] if isinstance(items, list) and index < len(items) else None


def _option_steps(base: str, wanted: Mapping[str, Any], options: set[str] | None, digest: Any) -> list[Step]:
    configured = wanted.get("options", {})
    changed = {key: value for key, value in configured.items() if options is None or key in options}
    if not changed:
        return []
    params = {key: api_value(value) for key, value in changed.items() if value is not None}
    unset = [key for key, value in changed.items() if value is None]
    if unset:  # reset to the default: remove the option
        params["delete"] = ",".join(unset)
    return [Step("PUT", f"{base}/options", _with_digest(params, digest), "set the firewall options")]


def _alias_and_ipset_steps(
    base: str, wanted: Mapping[str, Any], current: Mapping[str, Any], digests: Mapping[str, Any]
) -> tuple[list[Step], list[Step]]:
    removals: list[Step] = []
    updates: list[Step] = []
    alias_digests = digests.get("aliases") or {}
    set_digests = digests.get("ipsets") or {}

    if "aliases" in wanted:
        have = current.get("aliases", {})
        for key, old in have.items():
            if key not in wanted["aliases"]:
                removals.append(
                    Step(
                        "DELETE",
                        f"{base}/aliases/{old['name']}",
                        _with_digest({}, alias_digests.get(key)),
                        f"delete alias {old['name']}",
                    )
                )
        for key, alias in wanted["aliases"].items():
            params = {"cidr": alias["cidr"], "comment": alias.get("comment", "")}
            if key not in have:
                updates.append(
                    Step("POST", f"{base}/aliases", {"name": alias["name"], **params}, f"add alias {alias['name']}")
                )
            elif (alias["cidr"], alias.get("comment", "")) != (have[key]["cidr"], have[key].get("comment", "")):
                updates.append(
                    Step(
                        "PUT",
                        f"{base}/aliases/{have[key]['name']}",
                        _with_digest(params, alias_digests.get(key)),
                        f"update alias {alias['name']}",
                    )
                )

    if "ipsets" in wanted:
        have = current.get("ipsets", {})
        for key, old in have.items():
            if key not in wanted["ipsets"]:
                removals.append(
                    Step("DELETE", f"{base}/ipset/{old['name']}", {"force": 1}, f"delete IP set {old['name']}")
                )
        for key, ipset in wanted["ipsets"].items():
            updates.extend(_ipset_steps(base, ipset, have.get(key), (set_digests.get(key) or {}).get("entries", {})))
    return removals, updates


def _ipset_steps(
    base: str, ipset: Mapping[str, Any], old: Mapping[str, Any] | None, entry_digests: Mapping[str, Any]
) -> list[Step]:
    name = ipset["name"]
    steps: list[Step] = []
    if old is None:
        steps.append(
            Step("POST", f"{base}/ipset", {"name": name, "comment": ipset.get("comment", "")}, f"add IP set {name}")
        )
        old = {"entries": []}
    elif ipset.get("comment", "") != old.get("comment", ""):
        steps.append(
            Step(
                "POST",
                f"{base}/ipset",
                {"name": name, "rename": name, "comment": ipset.get("comment", "")},
                f"update IP set {name}",
            )
        )
    old_entries = {entry["cidr"]: entry for entry in old["entries"]}
    new_entries = {entry["cidr"]: entry for entry in ipset["entries"]}
    set_path = f"{base}/ipset/{name}"
    for cidr in old_entries:
        if cidr not in new_entries:
            steps.append(
                Step(
                    "DELETE",
                    f"{set_path}/{cidr}",
                    _with_digest({}, entry_digests.get(cidr)),
                    f"remove {cidr} from IP set {name}",
                )
            )
    for cidr, entry in new_entries.items():
        params = {"nomatch": int(entry.get("nomatch", False)), "comment": entry.get("comment", "")}
        if cidr not in old_entries:
            steps.append(Step("POST", set_path, {"cidr": cidr, **params}, f"add {cidr} to IP set {name}"))
        elif entry != old_entries[cidr]:
            steps.append(
                Step(
                    "PUT",
                    f"{set_path}/{cidr}",
                    _with_digest(params, entry_digests.get(cidr)),
                    f"update {cidr} in IP set {name}",
                )
            )
    return steps
