"""Sanity checks for a parsed CT definition (the dict returned by ``load_ct_config``).

The schema covers the container options that Proxmox VE lets you set in the web UI and with
``pct`` (create and set), plus the container's firewall options, rules, aliases and IP sets.
Option names follow Proxmox with a few readability changes (``start_on_boot`` for ``onboot``,
``architecture`` for ``arch``, ``read_only`` for ``ro``, ...). The value rules come from the
Proxmox VE API schema and the ``pve-container``, ``pve-common`` and ``pve-firewall`` sources.
The checks that are not about CTs are in ``validation_common``, the firewall's in ``firewall``.

Values that are present are checked; options are optional unless stated otherwise. Unknown
options are rejected so that typos do not pass silently. Internal state that Proxmox manages
itself (``lock``, ``unused[n]``, snapshots, ``digest``, ``pos``) is not part of the schema.
"""

import ipaddress
import re
from collections.abc import Mapping
from typing import Any

from proxmox import schema
from proxmox.config import ConfigError, is_api_token_variable
from proxmox.ct_raw import is_device_entry
from proxmox.firewall import validate_firewall
from proxmox.scalars import OPERATOR, PLAIN, apply_operator
from proxmox.schema import Kind
from proxmox.validation_common import (
    DOMAIN_LABEL,
    MAX_DOMAIN_LENGTH,
    MAX_VMID,
    MIN_VMID,
    PATH_CHARS,
    VOLUME_ID,
    check_bool,
    check_choice,
    check_description,
    check_flags,
    check_int,
    check_interface_name,
    check_keys,
    check_mac_address,
    check_network_addressing,
    check_network_limits,
    check_number,
    check_pattern,
    check_size,
    check_storage_id,
    check_str,
    check_str_list,
    check_tags,
    check_volume_id,
    is_clean_absolute_path,
    labeled_blocks,
    require,
    single_block,
    validate_hostname,
)

OSTYPES = frozenset(
    {
        "alpine",
        "archlinux",
        "centos",
        "debian",
        "devuan",
        "fedora",
        "gentoo",
        "nixos",
        "opensuse",
        "ubuntu",
        "unmanaged",
    }
)
ARCHITECTURES = frozenset({"amd64", "arm64", "armhf", "i386", "riscv32", "riscv64"})
CONSOLE_MODES = frozenset({"shell", "console", "tty"})
MOUNT_OPTIONS = frozenset({"discard", "lazytime", "noatime", "nodev", "noexec", "nosuid"})
NETWORK_TYPES = frozenset({"veth"})

# The keys each block allows come from the schema (proxmox.schema), in its order.
_TOP_LEVEL_KEYS = schema.names(schema.TOP_LEVEL)
_BOOLEAN_OPTIONS = schema.names(option for option in schema.TOP_LEVEL if option.kind is Kind.BOOL)
_FEATURE_FLAGS = schema.names(option for option in schema.FEATURES if option.kind is Kind.BOOL)
_FEATURES_KEYS = schema.names(schema.FEATURES)
_CPU_KEYS = schema.names(schema.CPU)
_MEMORY_KEYS = schema.names(schema.MEMORY)
_STARTUP_KEYS = schema.names(schema.STARTUP)
_VOLUME_KEYS = schema.names(schema.VOLUME)
_VOLUME_FLAGS = schema.names(option for option in schema.VOLUME if option.kind is Kind.BOOL)
_ROOTFS_KEYS = schema.names(schema.ROOTFS)
_MOUNT_POINT_KEYS = schema.names(schema.MOUNT_POINT)
_DEVICE_KEYS = schema.names(schema.DEVICE)
_DNS_KEYS = schema.names(schema.DNS)
_NETWORK_KEYS = schema.names(schema.NETWORK)
_NETWORK_FLAGS = schema.names(option for option in schema.NETWORK if option.kind is Kind.BOOL)
_BOOTSTRAP_SCRIPT_KEYS = (*schema.BOOTSTRAP_SCRIPTS, *schema.BOOTSTRAP_EXTRA)  # every list of scripts
_BOOTSTRAP_KEYS = schema.BOOTSTRAP
_INTERNET_KEYS = schema.INTERNET
_MAX_INTERNET_TIMEOUT = 86400  # seconds
MAX_SCRIPT_TIMEOUT = 86400  # seconds a bootstrap script may be given
VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# `{{ NAME }}` in a bootstrap script; `\{{ NAME }}` (group 1) is the literal text `{{ NAME }}`. An operator
# after the name (group 3: | > ' ", with chomping and indentation indicators; group 4: the word plain) reads
# the value in one of YAML's multiline scalar styles, see `scalars`
PLACEHOLDER = re.compile(
    r"(\\)?\{\{\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*(" + OPERATOR + r")|\s+(" + PLAIN + r")\b)?\s*\}\}"
)
_LXC_KEYS = schema.LXC
_CGROUP2_KEYS = schema.CGROUP2

_MIN_PASSWORD_LENGTH = 5
# One way to give the root password: in the file, or where to read it when the plan is applied.
PASSWORD_KEYS = ("password", "password_env", "password_file")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_MAX_OSTEMPLATE_LENGTH = 255
_MAX_TTY = 6
_MIN_CORES, _MAX_CORES = 1, 8192
_MAX_CPU_LIMIT = 8192
_MAX_CPU_UNITS = 500000
_MIN_MEMORY = 16  # MiB
_MAX_DEVICES = 256
_MAX_NETWORKS = 32  # net0 .. net31

# Container templates on a storage: <storage>:vztmpl/<file>; Proxmox accepts .tar and
# .tar.{gz,xz,zst,bz2} there. Template paths are unpacked by file name suffix, which also knows lzo.
_TEMPLATE_VOLUME = re.compile(r"[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9]:vztmpl/[^/\s,]+(?:\.tar|\.tar\.(?:gz|xz|zst|bz2))")
_TEMPLATE_PATH = re.compile(r"/[^\n]*\.tar(?:\.(?:gz|bz2|xz|lzo|zst))?")
_BACKUP_VOLUME = re.compile(r"[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9]:backup/.+")
_BAD_PATH_SEQUENCE = re.compile(r"/\.\.?/|/\.\.?$|^\.\./")  # Proxmox: no /./, /../ or trailing /..
_PVE_IFACE = re.compile(r"[A-Za-z][A-Za-z0-9_]{1,20}(?:[:.][0-9]+)?")
_ENTRYPOINT = re.compile(r"[^\x00-\x08\x0a-\x1f\x7f]+")
# A host name or address to ping: never something that looks like an option (``-f``).
PING_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,252}")
_ENV_NAME = re.compile(r"[A-Za-z0-9_]+")
_ENV_VALUE = re.compile(r"[^\x00-\x08\x0a-\x1f\x7f]*")
_TIMEZONE = re.compile(r"[A-Za-z]+(?:/[A-Za-z0-9_+-]+)+")
_POOL_ID = re.compile(r"[A-Za-z0-9._-]+")
_SSH_PUBLIC_KEY = re.compile(
    r"(?:ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r" [A-Za-z0-9+/]+={0,3}(?: [^\r\n]*)?"
)
_IDMAP = re.compile(r"passthrough|[ug]:[0-9]+:[0-9]+:[1-9][0-9]*(?:;[ug]:[0-9]+:[0-9]+:[1-9][0-9]*)*")
_DEVICE_MODE = re.compile(r"0[0-7]{3}")
_FILESYSTEM_TYPE = re.compile(r"[A-Za-z0-9_]+")
_NETWORK_LABEL = re.compile(r"net(0|[1-9][0-9]*)")
# A device cgroup rule as LXC takes it: "a" (all devices) or "<c|b> <major>:<minor> <rwm>".
_CGROUP_DEVICE_RULE = re.compile(r"a|[cb] (?:\*|[0-9]+):(?:\*|[0-9]+) [rwm]{1,3}")


def validate_ct_config(data: Mapping[str, Any]) -> None:
    """Validate a parsed CT definition.

    Raises:
        ConfigError: describing the first problem found.
    """
    check_keys("config", data, _TOP_LEVEL_KEYS)
    _validate_scalars(data)
    _validate_creation_options(data)
    _validate_features(data)
    _validate_cpu(data)
    _validate_memory(data)
    _validate_startup(data)
    _validate_rootfs(data)
    _validate_mount_points(data)
    _validate_devices(data)
    _validate_dns(data)
    networks = _validate_networks(data)
    validate_firewall(data, networks)
    _validate_lxc(data)
    _validate_bootstrap(data)


# --- generic helpers -------------------------------------------------------------------


# --- top-level options -----------------------------------------------------------------


def _validate_scalars(data: Mapping[str, Any]) -> None:
    if "hostname" in data:
        validate_hostname(data["hostname"])
    if "ostype" in data:
        check_choice("config", "ostype", data["ostype"], OSTYPES)
    if "architecture" in data:
        check_choice("config", "architecture", data["architecture"], ARCHITECTURES)
    check_flags("config", data, _BOOLEAN_OPTIONS)
    if "description" in data:
        check_description("config", data["description"])
    if "console_mode" in data:
        check_choice("config", "console_mode", data["console_mode"], CONSOLE_MODES)
    if "tty" in data:
        check_int("config", "tty", data["tty"], minimum=0, maximum=_MAX_TTY)
    if "entrypoint" in data:
        check_pattern(
            "config",
            "entrypoint",
            data["entrypoint"],
            _ENTRYPOINT,
            "a non-empty command without control characters",
        )
    if "environment" in data:
        _validate_environment(data["environment"])
    if "hookscript" in data:
        check_volume_id("config", "hookscript", data["hookscript"])
    if "timezone" in data:
        _validate_timezone(data["timezone"])
    if "tags" in data:
        check_tags("config", data["tags"])


def _validate_environment(value: Any) -> None:
    if not isinstance(value, dict):
        raise ConfigError(
            f'config: environment must be a map of variable names to values, like {{ LANG = "C" }}, got {value!r}'
        )
    for name, item in value.items():
        if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
            raise ConfigError(f"environment: variable names must be letters, digits or '_', got {name!r}")
        if not isinstance(item, str) or not _ENV_VALUE.fullmatch(item):
            raise ConfigError(f"environment: value of {name} must be a string without control characters, got {item!r}")


def _validate_timezone(value: Any) -> None:
    timezone = check_str("config", "timezone", value)
    # Proxmox accepts "host", "UTC" or a zone listed in /usr/share/zoneinfo/zone.tab; the zone
    # list is not available here, so only the form (Area/Location) is checked.
    if timezone not in ("host", "UTC") and not _TIMEZONE.fullmatch(timezone):
        raise ConfigError(f"config: timezone must be host, UTC or a zone like Europe/Berlin, got {timezone!r}")


def _validate_creation_options(data: Mapping[str, Any]) -> None:
    """Options used when the container is created (and for placement)."""
    if "vmid" in data:
        check_int("config", "vmid", data["vmid"], minimum=MIN_VMID, maximum=MAX_VMID)
    if "node" in data:
        check_pattern("config", "node", data["node"], DOMAIN_LABEL, "a node name (letters, digits, '-')")
    if "pool" in data:
        check_pattern("config", "pool", data["pool"], _POOL_ID, "a pool ID (letters, digits, '.', '_', '-')")
    if "ostemplate" in data:
        _validate_ostemplate(data["ostemplate"])
    given = [key for key in PASSWORD_KEYS if key in data]
    if len(given) > 1:
        raise ConfigError(f"config: set only one of {', '.join(given)} (they are three ways to give the same password)")
    if "password" in data:
        password = check_str("config", "password", data["password"])
        if len(password) < _MIN_PASSWORD_LENGTH:
            raise ConfigError(f"config: password must be at least {_MIN_PASSWORD_LENGTH} characters long")
    if "password_env" in data:
        name = check_pattern("config", "password_env", data["password_env"], ENV_NAME, "an environment variable name")
        if is_api_token_variable(name):
            raise ConfigError(f"config: password_env must not name the PVE API token variable {name}")
    if "password_file" in data:
        path = check_str("config", "password_file", data["password_file"])
        if not (path.startswith("/") or path.startswith("~/")) or "\n" in path:
            raise ConfigError(f"config: password_file must be an absolute path (or start with ~/), got {path!r}")
    if "ssh_public_keys" in data:
        for key in check_str_list("config", "ssh_public_keys", data["ssh_public_keys"]):
            if not _SSH_PUBLIC_KEY.fullmatch(key):
                raise ConfigError(
                    f"config: ssh_public_keys entries must be single-line OpenSSH public keys "
                    f"like 'ssh-ed25519 AAAA... comment', got {key!r}"
                )


def _validate_ostemplate(value: Any) -> None:
    """Check ``ostemplate``, the second argument of ``pct create``.

    Proxmox accepts a template volume (``storage:vztmpl/<file>``) or, for root, an absolute path
    to a template archive. Backups (``storage:backup/...``) and ``-`` (stdin) are only for
    restoring, which this schema does not cover.
    """
    template = check_str("config", "ostemplate", value)
    expected = (
        f"config: ostemplate must be a template volume like "
        f"local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst, or an absolute path to a template "
        f"archive (.tar, .tar.gz, .tar.xz, .tar.zst or .tar.bz2; at most "
        f"{_MAX_OSTEMPLATE_LENGTH} characters)"
    )
    if len(template) > _MAX_OSTEMPLATE_LENGTH:
        raise ConfigError(f"{expected}, got {len(template)} characters")

    if template.startswith("/"):
        # Compression is derived from the file name; lzo is only known for plain paths.
        is_archive = _TEMPLATE_PATH.fullmatch(template) is not None
        if not is_archive or "\x00" in template:
            raise ConfigError(f"{expected}, got {template!r}")
        return

    if template == "-":
        raise ConfigError(f"{expected}; '-' (read from stdin) is only for restoring, got '-'")
    if _BACKUP_VOLUME.fullmatch(template):
        raise ConfigError(f"{expected}; {template!r} is a backup, and restoring from a backup is not supported")
    if not _TEMPLATE_VOLUME.fullmatch(template):
        raise ConfigError(f"{expected}, got {template!r}")


# --- blocks ----------------------------------------------------------------------------


def _validate_features(data: Mapping[str, Any]) -> None:
    block = single_block(data, "features", _FEATURES_KEYS)
    if not block:
        return
    check_flags("features", block, _FEATURE_FLAGS)
    if "mount" in block:
        for fstype in check_str_list("features", "mount", block["mount"]):
            check_pattern("features", "mount entry", fstype, _FILESYSTEM_TYPE, "a file system type like nfs")


def _validate_cpu(data: Mapping[str, Any]) -> None:
    block = single_block(data, "cpu", _CPU_KEYS)
    if not block:
        return
    if "cores" in block:
        check_int("cpu", "cores", block["cores"], minimum=_MIN_CORES, maximum=_MAX_CORES)
    if "limit" in block:
        check_number("cpu", "limit", block["limit"], minimum=0, maximum=_MAX_CPU_LIMIT)
    if "units" in block:
        check_int("cpu", "units", block["units"], minimum=0, maximum=_MAX_CPU_UNITS)


def _validate_memory(data: Mapping[str, Any]) -> None:
    block = single_block(data, "memory", _MEMORY_KEYS)
    if not block:
        return
    if "dedicated" in block:
        check_int("memory", "dedicated", block["dedicated"], minimum=_MIN_MEMORY)
    if "swap" in block:
        check_int("memory", "swap", block["swap"], minimum=0)


def _validate_startup(data: Mapping[str, Any]) -> None:
    block = single_block(data, "startup", _STARTUP_KEYS)
    for key in _STARTUP_KEYS:
        if block and key in block:
            check_int("startup", key, block[key], minimum=0)


def _validate_rootfs(data: Mapping[str, Any]) -> None:
    block = single_block(data, "rootfs", _ROOTFS_KEYS)
    if block is not None:
        _validate_volume("rootfs", block)


def _validate_mount_points(data: Mapping[str, Any]) -> None:
    for path, block in labeled_blocks(data, "mount_point").items():
        where = f'mount_point "{path}"'
        if path == "/" or not is_clean_absolute_path(path):
            raise ConfigError(
                f"mount_point: label must be an absolute path such as /srv "
                f"(no '..', empty parts, trailing '/', spaces or commas), got {path!r}"
            )
        check_keys(where, block, _MOUNT_POINT_KEYS)
        _validate_volume(where, block)
        check_flags(where, block, ("backup", "keepattrs"))


def _validate_volume(where: str, volume: Mapping[str, Any]) -> None:
    """Check a rootfs or mount point.

    ``storage`` and ``size`` (allocate a new volume) or ``volume`` (use an existing volume or
    bind-mount a host directory). That one of them is given is only needed when a volume is
    created, so it is checked when planning, not here.
    """
    if "volume" in volume:
        if "storage" in volume:
            raise ConfigError(
                f"{where}: volume cannot be combined with storage; use storage and size to "
                f"create a new volume, or volume to use an existing one"
            )
        _validate_volume_reference(where, volume["volume"])
    elif "storage" in volume:
        check_storage_id(where, volume["storage"])

    if "size" in volume:
        check_size(where, volume["size"])

    check_flags(where, volume, _VOLUME_FLAGS)
    if "idmap" in volume:
        check_pattern(
            where,
            "idmap",
            volume["idmap"],
            _IDMAP,
            "passthrough or type:container:disk:range-size entries separated by ';' (like u:1000:100000:1)",
        )
    if "mount_options" in volume:
        _validate_mount_options(where, volume["mount_options"])


def _validate_volume_reference(where: str, value: Any) -> None:
    text = check_str(where, "volume", value)
    is_volume = VOLUME_ID.fullmatch(text)
    is_host_path = text.startswith("/") and PATH_CHARS.fullmatch(text)
    if _BAD_PATH_SEQUENCE.search(text) or not (is_volume or is_host_path):
        raise ConfigError(
            f"{where}: volume must be a volume ID like local-lvm:subvol-100-disk-0 or an "
            f"absolute host path (no '..' parts), got {text!r}"
        )


def _validate_mount_options(where: str, value: Any) -> None:
    if not isinstance(value, list) or not all(isinstance(option, str) for option in value):
        raise ConfigError(f"{where}: mount_options must be a list of strings, got {value!r}")
    for option in value:
        check_choice(where, "mount_options entry", option, MOUNT_OPTIONS)
    if len(set(value)) != len(value):
        raise ConfigError(f"{where}: mount_options must not contain duplicates, got {value!r}")


def _validate_devices(data: Mapping[str, Any]) -> None:
    """Check the ``devices`` list and the ``device "<path>" { ... }`` blocks."""
    paths: list[str] = []
    if "devices" in data:
        devices = data["devices"]
        if not isinstance(devices, list):
            raise ConfigError(f"devices must be a list of /dev/... paths, got {devices!r}")
        for device in devices:
            if not _is_device_path(device):
                raise ConfigError(f"devices: expected a path like /dev/net/tun, got {device!r}")
        if len(set(devices)) != len(devices):
            raise ConfigError(f"devices must not contain duplicates, got {devices!r}")
        paths.extend(devices)

    for path, block in labeled_blocks(data, "device").items():
        where = f'device "{path}"'
        if not _is_device_path(path):
            raise ConfigError(f"device: label must be a path like /dev/net/tun, got {path!r}")
        if path in paths:
            raise ConfigError(f"{where}: already listed in devices")
        check_keys(where, block, _DEVICE_KEYS)
        check_flags(where, block, ("deny_write",))
        for key in ("gid", "uid"):
            if key in block:
                check_int(where, key, block[key], minimum=0)
        if "mode" in block:
            check_pattern(where, "mode", block["mode"], _DEVICE_MODE, "an octal mode like 0660")
        paths.append(path)

    if len(paths) > _MAX_DEVICES:
        raise ConfigError(f"at most {_MAX_DEVICES} devices can be passed through, got {len(paths)}")


def _is_device_path(value: Any) -> bool:
    # devices are written into the CT's config file over SSH, so the path must be one it accepts
    return (
        isinstance(value, str)
        and value.startswith("/dev/")
        and is_clean_absolute_path(value)
        and is_device_entry(value)
    )


# --- lxc -------------------------------------------------------------------------------


def _validate_lxc(data: Mapping[str, Any]) -> None:
    """Raw LXC options, i.e. the ``lxc.*`` lines of the container's config file on the node."""
    block = single_block(data, "lxc", _LXC_KEYS)
    if block is None:
        return
    cgroup2 = single_block(block, "cgroup2", _CGROUP2_KEYS)
    if cgroup2 is None:
        return
    for key in _CGROUP2_KEYS:
        if key in cgroup2:
            for rule in check_str_list("lxc.cgroup2", key, cgroup2[key]):
                _check_cgroup_device_rule(f"lxc.cgroup2: {key}", rule)


def variable_text(value: Any) -> str:
    """A bootstrap variable's value as the text that replaces its placeholder (true / false for booleans)."""
    return ("true" if value else "false") if isinstance(value, bool) else str(value)


def check_variables(value: Any) -> dict[str, str]:
    """The ``bootstrap { variables }`` map (names to strings, numbers or booleans) as names to text."""
    if not isinstance(value, dict):
        raise ConfigError(f'bootstrap: variables must be a map like {{ NAME = "value" }}, got {value!r}')
    variables = {}
    for name, item in value.items():
        if not isinstance(name, str) or not VARIABLE_NAME.fullmatch(name):
            raise ConfigError(
                f"bootstrap: variable name must be letters, digits and _ (not starting with a digit), got {name!r}"
            )
        if not isinstance(item, str | int | bool) or (isinstance(item, str) and "\0" in item):
            raise ConfigError(f"bootstrap: variable {name} must be a string, number or boolean, got {item!r}")
        variables[name] = variable_text(item)
    return variables


def render_script(script: str, variables: Mapping[str, str], what: str) -> str:
    """``script`` with every ``{{ NAME }}`` replaced by the variable's value (``\\{{ NAME }}`` stays literal).

    An operator after the name reads the value in a YAML multiline style first: ``{{ NAME > }}``, ``{{ NAME |- }}``,
    ``{{ NAME plain }}``, ... (see ``scalars``). Otherwise the values are inserted as they are: quote them in the
    script where the shell needs it. Raises ConfigError for a placeholder without a variable or a bad operator.
    """

    def replace(match: re.Match[str]) -> str:
        if match.group(1):
            return match.group(0)[1:]
        name = match.group(2)
        if name not in variables:
            known = ", ".join(sorted(variables)) or "none"
            raise ConfigError(f"bootstrap: {what} uses {{{{ {name} }}}}, which is not in variables (defined: {known})")
        operator = match.group(3) or match.group(4)
        if operator is None:
            return variables[name]
        return apply_operator(variables[name], operator, f"bootstrap: {what}, {{{{ {name} {operator} }}}}")

    return PLACEHOLDER.sub(replace, script)


def _validate_bootstrap(data: Mapping[str, Any]) -> None:
    """Shell scripts that run once when the CT is created (see ``proxmox.bootstrap``)."""
    block = single_block(data, "bootstrap", _BOOTSTRAP_KEYS)
    if block is None:
        return
    for key in _BOOTSTRAP_SCRIPT_KEYS:
        if key in block:
            for position, script in enumerate(check_str_list("bootstrap", key, block[key], unique=False), start=1):
                if not script.strip():
                    raise ConfigError(f"bootstrap: {key} #{position} is empty")
    variables = check_variables(block["variables"]) if "variables" in block else {}
    for key in _BOOTSTRAP_SCRIPT_KEYS:
        for position, script in enumerate(block.get(key, []), start=1):
            render_script(script, variables, f"{key} #{position}")
    if "timeout" in block:
        check_int("bootstrap", "timeout", block["timeout"], minimum=1, maximum=MAX_SCRIPT_TIMEOUT)
    internet = single_block(block, "internet", _INTERNET_KEYS)
    if internet is None:
        return
    where = "bootstrap.internet"
    if "check" in internet:
        check_bool(where, "check", internet["check"])
    if "host" in internet:
        check_pattern(where, "host", internet["host"], PING_HOST, "a host name or address")
    if "timeout" in internet:
        check_int(where, "timeout", internet["timeout"], minimum=0, maximum=_MAX_INTERNET_TIMEOUT)


def is_cgroup_device_rule(rule: Any) -> bool:
    """True for a device cgroup rule LXC accepts, e.g. ``a`` or ``c 10:200 rwm``."""
    if not isinstance(rule, str) or not _CGROUP_DEVICE_RULE.fullmatch(rule):
        return False
    access = rule.rpartition(" ")[2]
    return rule == "a" or len(set(access)) == len(access)


def _check_cgroup_device_rule(where: str, rule: str) -> None:
    if not is_cgroup_device_rule(rule):
        raise ConfigError(
            f'{where}: rule must be a device rule like "c 10:200 rwm" (type c or b, '
            f"major:minor or *, access from r, w, m), got {rule!r}"
        )


# --- dns -------------------------------------------------------------------------------


def _validate_dns(data: Mapping[str, Any]) -> None:
    block = single_block(data, "dns", _DNS_KEYS)
    if block is None:
        return
    _validate_dns_domain(block.get("domain"))
    _validate_dns_servers(block.get("servers"))


def _validate_dns_domain(value: Any) -> None:
    """``domain`` is None, a domain name, or a list of domain names (several search domains)."""
    if value is None:
        return
    if isinstance(value, list):
        for domain in check_str_list("dns", "domain", value):
            _check_dns_domain(domain)
        return
    if not isinstance(value, str):
        raise ConfigError(f"dns: domain must be a string, got {value!r}")
    _check_dns_domain(value)


def _check_dns_domain(value: str) -> None:
    labels = value.split(".")
    valid = (
        len(value) <= MAX_DOMAIN_LENGTH
        and len(labels) >= 2
        and all(DOMAIN_LABEL.fullmatch(label) for label in labels)
        and any(char.isalpha() for char in labels[-1])  # TLD, so not an IP-like string
    )
    if not valid:
        raise ConfigError(f"dns: domain must be a domain name like example.local, got {value!r}")


def _validate_dns_servers(value: Any) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        raise ConfigError(f"dns: servers must be a list of IP addresses, got {value!r}")

    for server in value:
        if not isinstance(server, str):
            raise ConfigError(f"dns: server must be an IP address string, got {server!r}")
        if not _is_nameserver(server):
            raise ConfigError(f"dns: invalid IPv4 or IPv6 address {server!r}")


def _is_nameserver(server: str) -> bool:
    """An IPv4/IPv6 address; link-local IPv6 addresses (fe80:...) may carry a ``%interface``."""
    address, percent, interface = server.partition("%")
    if percent and not (address.lower().startswith("fe80:") and _PVE_IFACE.fullmatch(interface)):
        return False
    try:
        ipaddress.ip_address(address)
    except ValueError:
        return False
    return True


# --- network ---------------------------------------------------------------------------


def _validate_networks(data: Mapping[str, Any]) -> frozenset[str]:
    """Validate all network blocks and return their labels."""
    seen_names: dict[str, str] = {}
    seen_macs: dict[str, str] = {}
    networks = labeled_blocks(data, "network")

    for label, block in networks.items():
        where = f'network "{label}"'
        match = _NETWORK_LABEL.fullmatch(label)
        if not match or int(match.group(1)) >= _MAX_NETWORKS:
            raise ConfigError(f"network: label must be net0 to net{_MAX_NETWORKS - 1}, got {label!r}")
        check_keys(where, block, _NETWORK_KEYS)
        require(where, block, "name", "bridge")

        name = check_interface_name(where, "name", block["name"], "an interface name")
        if name in seen_names:
            raise ConfigError(f'{where}: name {name!r} is already used by network "{seen_names[name]}"')
        seen_names[name] = label

        check_interface_name(where, "bridge", block["bridge"], "a bridge name like vmbr0")
        check_flags(where, block, _NETWORK_FLAGS)
        if "type" in block:
            check_choice(where, "type", block["type"], NETWORK_TYPES)
        if block.get("mac_address") is not None:
            mac = check_mac_address(where, block["mac_address"]).lower()
            if mac in seen_macs:
                raise ConfigError(
                    f'{where}: mac_address {block["mac_address"]!r} is already used by network "{seen_macs[mac]}"'
                )
            seen_macs[mac] = label
        check_network_addressing(where, block)
        check_network_limits(where, block)

    return frozenset(networks)


# --- firewall --------------------------------------------------------------------------
