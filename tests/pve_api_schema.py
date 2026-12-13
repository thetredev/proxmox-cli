"""What Proxmox VE's API accepts, from the schema gathered from a node (``pve_api_data``), for ``StatefulApi``.

``problems`` checks the parameters of one call the way the API does: a name the call does not define, a missing
required one, a value of the wrong type, out of range, outside the allowed words or the pattern, and the keys and
values of a property string (``net0``, ``rootfs``, ...). Nothing here is read from the tool's own schema: that is what
is under test. Two things are not in the gathered data: a few formats the API describes only by name (written out
below, from the Proxmox VE documentation), and the strictness about Python booleans (``True`` is not ``1``: the tool
sends numbers, and a step that sends a bool is refused when it is applied).
"""

import ipaddress
import re
from typing import Any

from pve_api_data import SCHEMA

_PATH_PARAMETERS = re.compile(r"\{([a-z]+)\}")
_TEMPLATES: dict[str, list[tuple[re.Pattern[str], str]]] = {}
_FLAG_WORDS = {"1": 1, "on": 1, "yes": 1, "true": 1, "0": 0, "off": 0, "no": 0, "false": 0}

# formats the API names without describing: the keys of a property string, from the Proxmox VE documentation
_NAMED_PROPERTY_STRINGS: dict[str, tuple[str | None, set[str]]] = {
    "pve-qm-boot": (None, {"order"}),
    "pve-startup-order": (None, {"order", "up", "down"}),
    "pve-lxc-dev-string": ("path", {"deny-write", "gid", "mode", "uid"}),
    "pve-vm-cpu-conf": ("cputype", {"cputype", "flags", "hidden", "hv-vendor-id", "phys-bits", "reported-model"}),
}
_HOTPLUG = {"disk", "network", "usb", "memory", "cpu"}
_MAC = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")
_DISK_SIZE = re.compile(r"\d+(?:\.\d+)?[KMGT]?")
_DNS_NAME = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)*")
_TAG = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_+.-]*")


def _perl(pattern: str) -> re.Pattern[str] | None:
    """A Perl regular expression of the schema as a Python one (``(?^:`` is Perl's "reset the flags")."""
    try:
        return re.compile(pattern.replace("(?^:", "(?:"))
    except re.error:
        return None  # a construct Python does not have: the value is not checked against it


def _templates(method: str) -> list[tuple[re.Pattern[str], str]]:
    if method not in _TEMPLATES:
        made = []
        for template, calls in SCHEMA.items():
            if method in calls:
                parts = re.split(r"(\{[a-z]+\})", template)
                body = "".join(
                    (".+" if part == "{cidr}" else "[^/]+") if part.startswith("{") else re.escape(part)
                    for part in parts
                )
                made.append((re.compile(body), template))
        _TEMPLATES[method] = made
    return _TEMPLATES[method]


def template_of(method: str, path: str) -> str | None:
    """The API viewer's path of a request (``nodes/pve/lxc/100/config`` -> ``/nodes/{node}/lxc/{vmid}/config``)."""
    for pattern, template in _templates(method):
        if pattern.fullmatch("/" + path):
            return template
    return None


def parameters(method: str, path: str) -> dict[str, dict[str, Any]] | None:
    """The parameters a call defines (None: the API has no such call)."""
    template = template_of(method, path)
    return None if template is None else SCHEMA[template][method]


def _definition(defined: dict[str, dict[str, Any]], name: str) -> dict[str, Any] | None:
    if name in defined:
        return defined[name]
    for key, definition in defined.items():  # ``net[n]``: net0, net1, ...
        if key.endswith("[n]") and re.fullmatch(re.escape(key[:-3]) + r"\d+", name):
            return definition
    return None


def create_only(path: str) -> set[str]:
    """What a creation takes that is no option of the guest's config (``vmid``, ``ostemplate``, ``password``, ...)."""
    kind = "lxc" if "/lxc" in path else "qemu"
    post = SCHEMA[f"/nodes/{{node}}/{kind}"]["POST"]
    put = SCHEMA[f"/nodes/{{node}}/{kind}/{{vmid}}/config"]["PUT"]
    return {name for name in post if _definition(put, name) is None}


def problems(method: str, path: str, params: dict[str, Any]) -> list[str]:
    """What the API would refuse about ``params`` of ``method path`` (an empty list: it takes them)."""
    defined = parameters(method, path)
    if defined is None:
        return [f"Method '{method} /{path}' not implemented"]
    path_names = {found[1] for found in _PATH_PARAMETERS.finditer(template_of(method, path) or "")}
    found: list[str] = []
    for name, value in params.items():
        definition = _definition(defined, name)
        if definition is None or name in path_names:
            found.append(f"property is not defined in schema: {name}")
        elif name == "delete" or definition.get("format") == "pve-configid-list":
            found.extend(_configid_list(name, value, defined))
        else:
            found.extend(_value(name, value, definition))
    for name, definition in defined.items():
        if not definition.get("optional") and name not in path_names and name not in params:
            found.append(f"{name}: property is missing and it is not optional")
    return found


def _configid_list(name: str, value: Any, defined: dict[str, dict[str, Any]]) -> list[str]:
    if not isinstance(value, str) or not value:
        return [f"{name}: type check failed (not a non-empty string)"]
    return [
        f"{name}: '{item}' is not an option of this call"
        for item in value.split(",")
        if _definition(defined, item) is None
    ]


def _whole(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"-?\d+", value):
        return int(value)
    return None


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str) and re.fullmatch(r"-?\d+(?:\.\d+)?", value):
        return float(value)
    return None


def _value(name: str, value: Any, definition: dict[str, Any]) -> list[str]:
    """The problems with one value (a parameter, or a key of a property string)."""
    kind = definition.get("type")
    if kind is None:  # an alias of another key: nothing to check
        return []
    if kind == "boolean":
        if isinstance(value, bool):
            return [f"{name}: type check failed (a boolean has to be sent as 0 or 1)"]
        ok = str(value).lower() in _FLAG_WORDS
        return [] if ok else [f"{name}: type check failed (value '{value}' is not a boolean)"]
    if kind in ("integer", "number"):
        number = _whole(value) if kind == "integer" else _number(value)
        if number is None:
            what = "an integer" if kind == "integer" else "a number"
            return [f"{name}: type check failed (value '{value}' is not {what})"]
        if "minimum" in definition and number < definition["minimum"]:
            return [f"{name}: value {value} is smaller than the minimum {definition['minimum']}"]
        if "maximum" in definition and number > definition["maximum"]:
            return [f"{name}: value {value} is greater than the maximum {definition['maximum']}"]
        return []
    if kind == "array":
        return []
    if isinstance(value, int | float) and not isinstance(value, bool):
        value = str(value)  # a form value is text whatever the caller's type was (``memory=4096``)
    if not isinstance(value, str):
        return [f"{name}: type check failed (value {value!r} is not a string)"]
    if "minLength" in definition and len(value) < definition["minLength"]:
        return [f"{name}: value is too short"]
    if "maxLength" in definition and len(value) > definition["maxLength"]:
        return [f"{name}: value is too long (the maximum is {definition['maxLength']})"]
    if "enum" in definition and value not in definition["enum"]:
        return [f"{name}: value '{value}' does not have a value in the enumeration {', '.join(definition['enum'][:8])}"]
    if "pattern" in definition:
        pattern = _perl(definition["pattern"])
        if pattern is not None and not pattern.fullmatch(value):
            return [f"{name}: value '{value}' does not match the format {definition['pattern']}"]
    format_ = definition.get("format")
    if isinstance(format_, dict):
        return _property_string(name, value, format_)
    if isinstance(format_, str):
        return _named_format(name, value, format_)
    return []


def _named_format(name: str, value: str, format_: str) -> list[str]:
    if format_ in _NAMED_PROPERTY_STRINGS:
        first, keys = _NAMED_PROPERTY_STRINGS[format_]
        return _property_string(name, value, {key: {"type": "string", "optional": 1} for key in keys}, first)
    if format_ == "pve-hotplug-features":
        parts = value.split(",")
        return [] if value in ("0", "1") or set(parts) <= _HOTPLUG else [f"{name}: invalid format - '{value}'"]
    checks: dict[str, Any] = {
        "mac-addr": lambda: _MAC.fullmatch(value),
        "disk-size": lambda: _DISK_SIZE.fullmatch(value),
        "pve-configid": lambda: re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]+", value),
        "dns-name": lambda: _DNS_NAME.fullmatch(value),
        "pve-tag-list": lambda: all(_TAG.fullmatch(tag) for tag in re.split(r"[;, ]", value) if tag) and value,
        "ipv4": lambda: _address(value, 4),
        "ipv6": lambda: _address(value, 6),
        "pve-ipv4-config": lambda: value in ("dhcp", "manual") or _interface(value, 4),
        "pve-ipv6-config": lambda: value in ("auto", "dhcp", "manual") or _interface(value, 6),
    }
    if format_ in checks and not checks[format_]():
        return [f"{name}: invalid format - '{value}' is not a {format_}"]
    return []


def _address(value: str, version: int) -> bool:
    try:
        return ipaddress.ip_address(value).version == version
    except ValueError:
        return False


def _interface(value: str, version: int) -> bool:
    try:
        return ipaddress.ip_interface(value).version == version
    except ValueError:
        return False


def _property_string(name: str, value: str, keys: dict[str, dict[str, Any]], first: str | None = None) -> list[str]:
    """The keys of ``key=value,key=value`` (and the value without a key that stands for the ``default_key``)."""
    if not value:
        return [f"{name}: type check failed (not a non-empty string)"]
    default_keys = [key for key, definition in keys.items() if definition.get("default_key")]
    found: dict[str, str] = {}
    for position, item in enumerate(value.split(",")):
        key, equals, text = item.partition("=")
        if not equals:  # the value of the default key, or the name of a key that stands for itself (``virtio``)
            if position == 0 and first is not None:
                key, text = first, item
            elif position == 0 and len(default_keys) == 1:
                key, text = default_keys[0], item
            elif key in keys and keys[key] == {}:
                text = ""  # a model name on its own
            elif key in keys and keys[key].get("type") == "boolean" and keys[key].get("default_key"):
                text = "1"
            else:
                return [f"{name}: invalid format - '{item}' is not key=value"]
        if key not in keys and not (first is not None and key == first):
            return [f"{name}: invalid format - format error: unknown key '{key}'"]
        if text == "" and keys.get(key) != {}:
            return [f"{name}: invalid format - '{key}' has no value"]
        problem = _value(f"{name}.{key}", text, keys.get(key, {"type": "string"})) if text else []
        if problem:
            return problem
        found[key] = text
    for key, definition in keys.items():
        if (
            not definition.get("optional")
            and definition != {}
            and key not in found
            and not _alias_given(key, keys, found)
        ):
            return [f"{name}: invalid format - missing property '{key}'"]
    return []


def _alias_given(key: str, keys: dict[str, dict[str, Any]], found: dict[str, str]) -> bool:
    """A model (``virtio``) that is given on its own satisfies the key that wants a model."""
    return keys[key].get("default_key") == 1 and any(other != key and keys.get(other) == {} for other in found)
