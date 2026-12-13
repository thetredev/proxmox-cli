"""Configuring the inside of a CT with pyinfra (``proxmox ct configure``).

This module only works out *which* CT is meant and *how* to reach it, waits until the CT is
running and online, and then runs the pyinfra CLI on the user's infra directory. pyinfra runs as
a subprocess and is never imported here: ``pyinfra_cli`` monkey-patches sockets and threads with
gevent on import, which would affect proxmoxer, requests and paramiko in this process.
"""

import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

lazy from proxmoxer import ResourceException

from proxmox.config import ConfigError
from proxmox.ct import load_ct_config
from proxmox.ct_model import canonicalize
from proxmox.ct_state import KIND_CT, Guest, GuestKind, GuestStatus, PveReader, does_not_exist
from proxmox.plan import PlanError
from proxmox.snapshot import Snapshots, guarded
from proxmox.ssh import ShellError
from proxmox.tasks import DEFAULT_TIMING, Timing

DEPLOY_FILE = "deploy.py"
INVENTORY_FILE = Path("inventories") / "host.py"
CT_FILE = "ct.hcl"
DATA_FLAG = "--data"  # pyinfra 3.11.3: `--data KEY=VALUE`, may be repeated
# The PVE API login never reaches pyinfra. Variables are stripped by name, not allowed by name:
# a deploy may read variables of its own from the environment.
STRIPPED_ENV = (
    "PROXMOX_TOKEN_VALUE",
    "PROXMOX_TOKEN_NAME",
    "PROXMOX_USER",
    "PROXMOX_CA_BUNDLE",
    "PROXMOX_SSL_FINGERPRINT",
)

WAIT_INTERVAL = 2.0
DEFAULT_WAIT_TIMEOUT = 10  # seconds: for the CT to be online, and for an SSH address to answer (see find_ssh_address)


# How pyinfra reaches the CT with the generated inventory: over SSH to the CT, with `pct exec`
# through SSH to its node (the `@pve_lxc` connector, see `proxmox.pyinfra_connector`), or SSH
# if an SSH server answers in the CT and `pct exec` if not.
class Via(StrEnum):
    """How ``ct configure`` and ``ct exec`` reach a CT: pick the best way, SSH, or ``pct exec`` through the node."""

    AUTO = "auto"
    SSH = "ssh"
    PCT = "pct"


VIA_AUTO, VIA_SSH, VIA_PCT = Via.AUTO, Via.SSH, Via.PCT
VIA_CHOICES = tuple(Via)
SSH_PROBE_TIMEOUT = 5.0  # seconds to connect to the CT's SSH port and to read its banner

# API status codes that mean "you may not read this" (or "not implemented"): waiting cannot help.
_FATAL_STATUS = (401, 403, 501)

# Run as `python -I -c INVENTORY_PROBE <path>` with the infra dir as cwd. Prints how many hosts
# the inventory file defines, counted like pyinfra does: a module-level list/tuple is a group of
# hosts, `(hosts, data)` is a group with data, a host is a `str` or `(str, dict)`; names starting
# with `_` and anything else are ignored. `-I` drops the cwd from sys.path, so it is added back
# (pyinfra does the same) to keep imports relative to the infra dir working.
INVENTORY_PROBE = """\
import os, runpy, sys
sys.path.insert(0, os.getcwd())
names = runpy.run_path(sys.argv[1], run_name="pyinfra_inventory")

def is_host(value):
    return isinstance(value, str) or (
        isinstance(value, tuple) and len(value) == 2
        and isinstance(value[0], str) and isinstance(value[1], dict)
    )

count = 0
for name, value in names.items():
    if name.startswith("_") or not isinstance(value, (list, tuple)):
        continue
    if (isinstance(value, tuple) and len(value) == 2
            and isinstance(value[0], (list, tuple)) and isinstance(value[1], dict)):
        value = value[0]
    count += sum(1 for item in value if is_host(item))
print(count)
"""

INTERNET_HOST = "google.com"  # the default of --ping
PING_COUNT = 3
PING_TIMEOUT = 30  # seconds before a hanging ping (a DNS lookup that never answers) is killed
EXIT_TIMED_OUT = 124  # the exit status of `timeout` when it had to kill the command

Runner = Callable[[list[str], Path, Mapping[str, str]], int]  # argv, cwd, env -> exit status
Progress = Callable[[str], None]


def run_pyinfra(argv: list[str], cwd: Path, env: Mapping[str, str]) -> int:
    """Run pyinfra with inherited stdin/stdout/stderr and return its exit status."""
    return subprocess.run(argv, cwd=cwd, env=dict(env), check=False).returncode


@dataclass(frozen=True, slots=True)
class NodeLogin:
    """How pyinfra logs in to the PVE node over SSH for ``pct exec`` (must be root)."""

    host: str
    user: str = "root"
    port: int = 22
    public_key: Path | None = None  # the public key file of the SSH agent key (for a local `ssh -i`)


@dataclass(frozen=True, slots=True)
class Target:
    """The CT that is meant and how to reach it.

    ``address`` is None when the user's inventory is used or with ``pct exec``; ``node_login`` is
    set only with ``via == "pct"``.
    """

    guest: Guest
    address: str | None
    via: str = VIA_SSH
    node_login: NodeLogin | None = None


@dataclass(frozen=True, slots=True)
class Online:
    """The result of waiting until a CT is running and online."""

    guest: Guest
    interfaces: list[Mapping[str, Any]]  # the CT's interfaces as the API returned them
    waited_for: list[str]  # live interfaces (inside the CT) with a usable address, natural order


# --- the infra directory ----------------------------------------------------------------


def check_infra_dir(path: Path) -> Path:
    """The infra directory as an absolute path; it must exist and contain ``deploy.py``."""
    resolved = path.expanduser().resolve()
    if not resolved.is_dir():
        raise ConfigError(f"{path} is not a directory")
    if not (resolved / DEPLOY_FILE).is_file():
        raise ConfigError(f"no {DEPLOY_FILE} in {resolved}")
    return resolved


def _load_hcl(infra: Path) -> dict[str, Any]:
    """The canonical form of ``<infra>/ct.hcl``, or ``{}`` if there is none."""
    path = infra / CT_FILE
    if not path.is_file():
        return {}
    return canonicalize(load_ct_config(path))


def _identity(hcl: Mapping[str, Any]) -> tuple[int | None, str | None]:
    return hcl.get("vmid"), hcl.get("hostname")


def _resolve_identity(
    vmid: int | None, hostname: str | None, hcl: Mapping[str, Any], infra: Path
) -> tuple[int | None, str | None]:
    """The command line's ``(vmid, hostname)``, else ct.hcl's vmid, else its hostname."""
    if vmid is not None or hostname is not None:
        return vmid, hostname
    vmid, hostname = _identity(hcl)
    if vmid is not None:
        return vmid, None
    if hostname is not None:
        return None, hostname
    raise PlanError(
        f"nothing says which CT is meant: set vmid or hostname in the configuration file, or in {infra / CT_FILE}"
    )


def identity_from_hcl(infra: Path) -> tuple[int | None, str | None]:
    """``(vmid, hostname)`` from ``<infra>/ct.hcl``, or ``(None, None)`` if there is no such file."""
    return _identity(_load_hcl(infra))


# --- which CT is meant ------------------------------------------------------------------


def find_ct(
    reader: PveReader,
    *,
    vmid: int | None,
    hostname: str | None,
    node: str | None,
    hcl_path: Path | None = None,
    kind: str = KIND_CT,
) -> Guest:
    """The guest of ``kind`` (a CT) with ID ``vmid`` (else the one named ``hostname``); its state is not checked.

    ``node`` (from ``hcl_path``) must match the guest's node if it is given.
    """
    noun = GuestKind(kind).noun
    if vmid is not None:
        match = reader.find_guest(vmid)
        if match is None:
            raise PlanError(f"{noun} {vmid} does not exist")
        if match.kind != kind:
            raise PlanError(f"ID {vmid} belongs to {GuestKind(match.kind).description} ({match.name}), not a {noun}")
    elif hostname is not None:
        named = [guest for guest in reader.guests() if guest.kind == kind and guest.name == hostname]
        if not named:
            raise PlanError(f"no {noun} is named {hostname!r}")
        if len(named) > 1:
            ids = ", ".join(str(guest.vmid) for guest in named)
            raise PlanError(f"several {noun}s are named {hostname!r} (IDs {ids}); use --id")
        match = named[0]
    else:
        raise ValueError("find_ct needs vmid or hostname")

    if node is not None and match.node != node:
        source = hcl_path if hcl_path is not None else CT_FILE
        raise PlanError(f"{noun} {match.vmid} is on node {match.node!r}, but {source} says {node!r}")
    return match


# --- addresses --------------------------------------------------------------------------


_LOOPBACK_NAMES = ("lo",)


def _raw_addresses(entry: Mapping[str, Any]) -> Iterator[str]:
    """Every address text of an interface entry, in any format PVE has used.

    - ``inet`` / ``inet6``: ``"192.0.2.10/24"``, a list of those, or several in one string;
    - ``ip-addresses`` (the QEMU guest agent's format): ``[{"ip-address": ..., "prefix": ...}]``.
    """
    for key in ("inet", "inet6"):
        values = entry.get(key)
        if isinstance(values, str):
            yield from values.replace(",", " ").split()
        elif isinstance(values, list):
            yield from (str(value) for value in values)
    for key in ("ip-addresses", "ip_addresses"):
        for item in entry.get(key) or []:
            if isinstance(item, Mapping) and item.get("ip-address"):
                yield str(item["ip-address"])


def _addresses(entry: Mapping[str, Any]) -> Iterator[str]:
    """The usable addresses of an interface entry: IPv4 first, then IPv6, without prefix.

    Link-local, loopback and unspecified addresses, and malformed ones, are skipped.
    """
    usable = []
    for text in _raw_addresses(entry):
        try:
            address = ipaddress.ip_interface(text.strip()).ip
        except ValueError:
            continue
        if not (address.is_link_local or address.is_loopback or address.is_unspecified):
            usable.append(address)
    for address in sorted(usable, key=lambda item: item.version):  # stable: keeps the order
        yield str(address)


def has_global_address(entry: Mapping[str, Any]) -> bool:
    """Whether an interface entry has a usable (not link-local, not loopback) address."""
    return next(_addresses(entry), None) is not None


def _natural_key(name: str) -> list[Any]:
    return [int(part) if part.isdecimal() else part for part in re.split(r"([0-9]+)", name)]


def network_interfaces(interfaces: Sequence[Mapping[str, Any]]) -> list[str]:
    """Names of the CT's live network interfaces (not loopback), in natural order (eth2 < eth10)."""
    names = {str(entry["name"]) for entry in interfaces if entry.get("name") and entry["name"] not in _LOOPBACK_NAMES}
    return sorted(names, key=_natural_key)


def candidate_addresses(interfaces: Sequence[Mapping[str, Any]], order: Sequence[str]) -> list[str]:
    """Every usable address of the interfaces named in ``order``: that order, IPv4 first, no repeats."""
    found: list[str] = []
    for name in order:
        for entry in interfaces:
            if entry.get("name") == name:
                found += [address for address in _addresses(entry) if address not in found]
    return found


# Addresses that are not on the internet: RFC 1918 (IPv4) and unique local addresses (IPv6, fc00::/7).
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(text) for text in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def is_internal(address: str) -> bool:
    """Whether ``address`` is an RFC 1918 or a ULA address (the ones SSH should prefer)."""
    ip = ipaddress.ip_address(address)
    return any(ip in network for network in _INTERNAL_NETWORKS if network.version == ip.version)


def interface_addresses(interfaces: Sequence[Mapping[str, Any]], order: Sequence[str]) -> dict[str, list[str]]:
    """The usable addresses of each interface named in ``order`` (IPv4 first); interfaces without one are left out."""
    found = {name: candidate_addresses(interfaces, [name]) for name in order}
    return {name: addresses for name, addresses in found.items() if addresses}


def configured_addresses(reader: PveReader, guest: Guest) -> list[str]:
    """The static addresses the CT's configuration gives it (``ip=`` and ``ip6=`` of its ``netN`` lines), in order.

    What the CT reports about its own interfaces can differ from this (a root in the CT can add addresses), so
    these are the addresses the CT was meant to have. ``dhcp`` and ``auto`` give none.
    """
    config = _read_network(reader, guest, guest.path("config"))
    if not isinstance(config, Mapping):
        return []
    found: list[str] = []
    for key in sorted((key for key in config if re.fullmatch(r"net\d+", str(key))), key=_natural_key):
        value = config[key]
        for part in str(value).split(",") if isinstance(value, str) else []:
            name, _, text = part.partition("=")
            if name not in ("ip", "ip6") or text in ("", "dhcp", "auto", "manual"):
                continue
            try:
                address = ipaddress.ip_interface(text).ip
            except ValueError:
                continue
            text_address = str(address)
            if (
                not (address.is_link_local or address.is_loopback or address.is_unspecified)
                and text_address not in found
            ):
                found.append(text_address)
    return found


def find_ssh_address(
    reader: PveReader,
    online: Online,
    *,
    port: int,
    timeout: float,
    progress: Progress,
    timing: Timing = DEFAULT_TIMING,
    ssh_probe: Callable[[str, int], bool] | None = None,
    configured: Sequence[str] = (),
) -> str | None:
    """The address of the CT on which an SSH server answers; internal addresses first. None: there is none.

    0. The static addresses of its configuration (``configured``, see ``configured_addresses``) are probed
       first: an address the CT was given wins over one it reports itself.
    1. RFC 1918 and ULA addresses (of the interfaces in natural order, IPv4 first) are probed, again
       and again (the CT's addresses are read anew each time) until one answers or ``timeout`` seconds
       are over (``0``: once).
    2. If none answered, and exactly one interface has a public address, that lookup is cancelled and
       the public address(es) of that interface get another ``timeout`` seconds. With several public
       interfaces nothing says which one is meant, so none is tried.
    """
    probe = ssh_probe or ssh_responds

    def attempt(current: Online, *, public: bool) -> str | None:
        """Probe the internal (or the public) addresses once: the configured ones, then interface by interface."""
        if not public:
            for address in configured:
                if probe(address, port):
                    return address
        for addresses in interface_addresses(current.interfaces, current.waited_for).values():
            for address in addresses:
                if is_internal(address) != public and probe(address, port):
                    return address
        return None

    def keep_trying(current: Online, *, public: bool) -> str | None:
        deadline = timing.monotonic() + timeout
        while True:
            address = attempt(current, public=public)
            remaining = deadline - timing.monotonic()
            if address is not None or remaining <= 0:
                return address
            timing.sleep(min(WAIT_INTERVAL, remaining))
            refreshed = _poll(reader, current.guest)
            current = refreshed if isinstance(refreshed, Online) else current

    address = keep_trying(online, public=False)
    if address is not None:
        return address

    # no internal address answered: look at the CT as it is now, and at its public addresses
    latest = _poll(reader, online.guest)
    latest = latest if isinstance(latest, Online) else online
    public = {
        name: [address for address in addresses if not is_internal(address)]
        for name, addresses in interface_addresses(latest.interfaces, latest.waited_for).items()
    }
    public = {name: addresses for name, addresses in public.items() if addresses}
    if len(public) != 1:
        if public:
            progress(f"No internal address answers SSH, and {len(public)} interfaces have a public one: not guessing")
        return None
    name = next(iter(public))
    progress(f"No internal address answers SSH; {name} is the only interface with a public address: trying it")
    return keep_trying(latest, public=True)


def pick_address(interfaces: Sequence[Mapping[str, Any]], order: Sequence[str]) -> str | None:
    """The first usable address of the interfaces named in ``order``, in that order."""
    for name in order:
        for entry in interfaces:
            if entry.get("name") == name:
                address = next(_addresses(entry), None)
                if address is not None:
                    return address
    return None


# --- waiting until the CT is running and online -----------------------------------------


def _label(guest: Guest) -> str:
    return f"CT {guest.vmid} - {guest.name}"


def _read_network(reader: PveReader, guest: Guest, path: str) -> Any:
    """``GET`` a network-related path; refusals are fatal, other API errors are returned."""
    try:
        return reader.get(path)
    except ResourceException as exc:
        if exc.status_code in _FATAL_STATUS:
            raise PlanError(f"cannot read the network of CT {guest.vmid}: {exc} (needs VM.Audit)") from exc
        return exc


def _poll(reader: PveReader, guest: Guest) -> Online | str:
    """One look at the CT: ``Online`` or the reason why it is not online yet.

    Only live data counts: the addresses the CT has right now, as PVE reports them. The CT's
    configuration is not read (a static or DHCP address in it says nothing about the CT's state).
    """
    try:
        state = reader.current(guest)
    except ResourceException as exc:
        if does_not_exist(exc):
            raise PlanError(f"CT {guest.vmid} no longer exists") from exc
        if exc.status_code in _FATAL_STATUS:
            raise PlanError(f"cannot read the state of CT {guest.vmid}: {exc} (needs VM.Audit)") from exc
        return str(exc)
    current = replace(guest, name=state.get("name", guest.name), status=state.get("status"))
    if current.status != GuestStatus.RUNNING:
        return f"CT is {current.status}"

    interfaces = _read_network(reader, current, current.path("interfaces"))
    if isinstance(interfaces, ResourceException):
        return str(interfaces)
    if interfaces is None:
        interfaces = []
    if not isinstance(interfaces, list):
        return f"unexpected answer for the CT's interfaces: {interfaces!r}"
    entries = [entry for entry in interfaces if isinstance(entry, Mapping)]
    names = network_interfaces(entries)
    if not names:
        return Online(current, entries, [])  # nothing to wait for (pct exec needs no network)
    with_address = [
        name for name in names if any(entry.get("name") == name and has_global_address(entry) for entry in entries)
    ]
    if not with_address:
        return f"no interface has an address yet ({', '.join(names)})"
    return Online(current, entries, with_address)


def ping_command(guest: Guest, host: str = INTERNET_HOST) -> list[str]:
    """``ping`` inside the CT (through ``pct exec`` on the node), killed if it hangs."""
    return [
        "timeout",
        str(PING_TIMEOUT),
        "pct",
        "exec",
        str(guest.vmid),
        "--",
        "ping",
        "-c",
        str(PING_COUNT),
        host,
    ]


def check_internet(
    run: Callable[[list[str]], tuple[str, str, int]], guest: Guest, host: str = INTERNET_HOST
) -> str | None:
    """None if the CT can reach the internet, else why not.

    An address says nothing about that (no route, no DNS, a firewall, ...), so the CT pings
    ``host`` three times. ``run`` runs a command on the node and returns
    ``(stdout, stderr, exit status)``; it raises ShellError if the node cannot be reached.
    """
    try:
        stdout, stderr, status = run(ping_command(guest, host))
    except ShellError as exc:
        return f"cannot check the internet access: {exc}"
    if status == 0:
        return None
    if status == EXIT_TIMED_OUT:
        return f"no internet access yet: ping {host} hung for {PING_TIMEOUT} seconds"
    lines = (stderr.strip() or stdout.strip()).splitlines()
    detail = lines[-1] if lines else f"exit status {status}"
    return f"no internet access yet: ping {host} failed ({detail})"


def _online_message(online: Online) -> str:
    parts = [f"{name} {pick_address(online.interfaces, [name])}" for name in online.waited_for]
    details = ", ".join(parts) if parts else "no network interfaces"
    return f"{_label(online.guest)} is running and online ({details})"


def wait_until_online(
    reader: PveReader,
    guest: Guest,
    *,
    timeout: float,
    progress: Progress,
    timing: Timing = DEFAULT_TIMING,
    internet: Callable[[Guest], str | None] | None = None,
    internet_host: str = INTERNET_HOST,
) -> Online:
    """Wait until the CT runs and has a usable address (or no network interface at all).

    The addresses are the live ones PVE reports for the CT (``GET .../interfaces``, any format).

    Polls every ``WAIT_INTERVAL`` seconds for at most ``timeout`` seconds (``0``: look once).
    Never starts the CT. Raises PlanError on timeout, if the CT disappears, or if the API
    refuses to show its network.

    ``internet`` (if given; ``internet_host`` is only named in the output) runs once an address is
    there, for a CT with a network: it returns None if the CT has internet access, else the reason,
    and the wait goes on until it does.
    """
    deadline = timing.monotonic() + timeout if timeout > 0 else None  # 0: the clock is not needed
    last_reason: str | None = None
    while True:
        result = _poll(reader, guest)
        if isinstance(result, Online) and internet is not None and result.waited_for:
            problem = internet(result.guest)
            if problem is None:
                progress(f"{_label(result.guest)} can reach {internet_host}")
            else:
                result = problem
        if isinstance(result, Online):
            progress(_online_message(result))
            return result
        if result != last_reason:
            progress(f"Waiting for {_label(guest)}: {result}")
            last_reason = result
        remaining = deadline - timing.monotonic() if deadline is not None else 0
        if remaining <= 0:
            raise PlanError(
                f"{_label(guest)} is not running and online after {timeout:g} seconds: "
                f"{last_reason} (configure waits for a CT but never starts it)"
            )
        timing.sleep(min(WAIT_INTERVAL, remaining))


# --- inventory ---------------------------------------------------------------------------


INVENTORY_TIMEOUT = 60  # seconds the probe may take to read the inventory (a file that hangs is an error)


def inventory_has_hosts(infra: Path, *, run: Callable[..., Any] = subprocess.run) -> bool:
    """Whether ``<infra>/inventories/host.py`` exists and defines at least one host.

    The file is read by a separate, isolated Python process (it is arbitrary code, and pyinfra
    must not be imported here). A broken file is an error, not a reason to fall back.
    """
    path = infra / INVENTORY_FILE
    if not path.is_file():
        return False
    try:
        result = run(
            [sys.executable, "-I", "-c", INVENTORY_PROBE, str(path.resolve())],
            cwd=infra,
            capture_output=True,
            text=True,
            check=False,
            timeout=INVENTORY_TIMEOUT,
        )
    except subprocess.TimeoutExpired as exc:
        raise ConfigError(f"the inventory {path} did not finish reading within {INVENTORY_TIMEOUT:g} seconds") from exc
    if result.returncode != 0:
        lines = (result.stderr or "").strip().splitlines()
        reason = lines[-1] if lines else f"exit status {result.returncode}"
        raise ConfigError(f"cannot read the inventory {path}: {reason}")
    try:
        return int(result.stdout.strip()) > 0
    except ValueError as exc:
        raise ConfigError(f"cannot read the inventory {path}: unexpected probe output {result.stdout!r}") from exc


def ssh_responds(
    address: str,
    port: int,
    *,
    timeout: float = SSH_PROBE_TIMEOUT,
    connect: Callable[..., Any] | None = None,
) -> bool:
    """Whether an SSH server answers on ``address:port`` (it sends a ``SSH-`` banner first).

    Refused, unreachable, silent (timeout) or not SSH: False. Nothing is sent, no login is tried.
    """
    connect = connect or socket.create_connection  # looked up per call (tests replace it)
    try:
        with connect((address, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            return connection.recv(4).startswith(b"SSH-")
    except OSError:  # includes refused, unreachable and timeouts
        return False


def pct_inventory_name(guest: Guest) -> str:
    """The ``@pve_lxc`` host name of a CT: pyinfra runs commands with ``pct exec`` on its node."""
    return f"@pve_lxc/{guest.node}/{guest.vmid}"


def inventory_name(guest: Guest) -> str:
    """The host name of the generated inventory: the CT's hostname, else ``ct-<id>``."""
    name = guest.name or ""
    if not name or "@" in name or "," in name:
        return f"ct-{guest.vmid}"
    return name


# --- the pyinfra command ----------------------------------------------------------------


# pyinfra's own JSON false (`--data` values are parsed as JSON): no private key files of the user are offered to
# the CT or the node; the SSH agent still is (`ssh_allow_agent`, pyinfra's default)
LOOK_FOR_KEYS = ("ssh_look_for_keys", "false")

# Values that are text. pyinfra reads every `--data` value as JSON when it can (a hostname such as `123` or `true`
# would arrive as a number or a boolean), so these are passed JSON-encoded: they arrive as the same text.
TEXT_DATA = frozenset(
    {"pve_node", "pve_hostname", "pve_address", "ssh_hostname", "ssh_user", "ssh_strict_host_key_checking"}
)


def build_argv(
    *,
    infra: Path,
    target: Target,
    user_inventory: bool,
    ssh_user: str,
    ssh_port: int,
    extra: Sequence[str],
    accept_new_host_key: bool = False,
) -> list[str]:
    """The pyinfra command line (run with cwd = ``infra``); ``extra`` is appended verbatim.

    Over SSH to the CT, the host key must already be known (``ssh_strict_host_key_checking=yes``, as pyinfra's
    default would not require it), unless ``accept_new_host_key`` (a CT that was just created) accepts a new key.
    """
    guest = target.guest
    data = [
        ("pve_vmid", str(guest.vmid)),
        ("pve_node", guest.node),
        ("pve_hostname", guest.name or ""),
        ("pve_address", target.address or ""),
    ]
    if user_inventory:
        inventory = INVENTORY_FILE.as_posix()
    elif target.via == VIA_PCT:
        if target.node_login is None:
            raise ValueError(f"pct exec for {infra} needs a login to the node")
        inventory = pct_inventory_name(guest)
        data += [
            ("ssh_hostname", target.node_login.host),
            ("ssh_user", target.node_login.user),
            ("ssh_port", str(target.node_login.port)),
            # like `proxmox ct`: the node's host key must be known already
            ("ssh_strict_host_key_checking", "yes"),
            LOOK_FOR_KEYS,
        ]
    else:
        if target.address is None:
            raise ValueError(f"the generated inventory for {infra} needs an address")
        inventory = inventory_name(guest)
        data += [
            ("ssh_hostname", target.address),
            ("ssh_user", ssh_user),
            ("ssh_port", str(ssh_port)),
            ("ssh_strict_host_key_checking", "accept-new" if accept_new_host_key else "yes"),
            LOOK_FOR_KEYS,
        ]
    argv = [sys.executable, "-m", "pyinfra", inventory, DEPLOY_FILE]
    for key, value in data:
        argv += [DATA_FLAG, f"{key}={json.dumps(value) if key in TEXT_DATA else value}"]
    return [*argv, *extra]


def clean_env(environ: Mapping[str, str]) -> dict[str, str]:
    """A copy of ``environ`` without the PVE API credentials (and anything named like a PVE token)."""
    return {key: value for key, value in environ.items() if not _is_pve_credential(key)}


def _is_pve_credential(key: str) -> bool:
    upper = key.upper()
    return upper in STRIPPED_ENV or upper.startswith("PROXMOX_TOKEN") or upper.endswith("_TOKEN_VALUE")


def choose_connection(
    guest: Guest,
    *,
    via: str,
    addresses: Sequence[str],
    ssh_port: int,
    node_login: NodeLogin | None,
    progress: Progress,
    ssh_probe: Callable[[str, int], bool] | None = None,
    check_node: Callable[[str], None] | None = None,
) -> Target:
    """How the generated inventory reaches the CT.

    ``addresses`` are the candidates, best first (see ``candidate_addresses``). ``ssh``: SSH to
    the first one. ``pct``: ``pct exec`` through SSH to the node. ``auto``: SSH to the first
    address on which an SSH server answers on ``ssh_port``; if none does (or there is none),
    ``pct exec`` as the last resort. ``check_node`` (the SSH login's node check) runs before a ``pct`` login.
    """
    if via not in VIA_CHOICES:
        raise ValueError(f"unknown connection {via!r}")
    if via == VIA_AUTO:
        if not addresses:
            progress(f"{_label(guest)} has no address to connect to; falling back to pct exec")
            via = VIA_PCT
        else:
            for index, candidate in enumerate(addresses):
                if (ssh_probe or ssh_responds)(candidate, ssh_port):
                    return Target(guest, candidate)
                where = _host_port(candidate, ssh_port)
                if index < len(addresses) - 1:
                    progress(f"No SSH server answers on {where}; trying the next address")
                else:
                    progress(f"No SSH server answers on {where}; falling back to pct exec")
            via = VIA_PCT

    if via == VIA_SSH:
        if not addresses:
            raise PlanError(
                f"CT {guest.vmid} has no network interface, so there is no address to connect to "
                "(use --address or an inventory file)"
            )
        return Target(guest, addresses[0])
    if node_login is None:
        raise ConfigError(
            "pct exec needs an SSH login (as root) to the PVE node: set PROXMOX_SSH_PUBKEY (and "
            "PROXMOX_SSH_USER / PROXMOX_SSH_PORT if they are not root / 22)"
        )
    if check_node is not None:
        check_node(guest.node)  # the login reaches the node the CT is on, or pct cannot do anything
    return Target(guest, None, VIA_PCT, node_login)


def choose_target(
    reader: PveReader,
    online: Online,
    *,
    address: str | None,
    via: str,
    ssh_port: int,
    wait_timeout: float,
    node_login: NodeLogin | None,
    progress: Progress,
    timing: Timing = DEFAULT_TIMING,
    ssh_probe: Callable[[str, int], bool] | None = None,
    check_node: Callable[[str], None] | None = None,
) -> Target:
    """How to reach the (online) CT: the given ``address`` or ``pct exec``, else the address of the CT on which
    an SSH server answers (``find_ssh_address``); ``pct exec`` if none does, unless ``via`` is ``ssh``."""
    guest = online.guest
    if address or via == VIA_PCT:
        return choose_connection(
            guest,
            via=via,
            addresses=[address] if address else [],
            ssh_port=ssh_port,
            node_login=node_login,
            progress=progress,
            ssh_probe=ssh_probe,
            check_node=check_node,
        )
    found = find_ssh_address(
        reader,
        online,
        port=ssh_port,
        timeout=wait_timeout,
        progress=progress,
        timing=timing,
        ssh_probe=ssh_probe,
        configured=configured_addresses(reader, guest),
    )
    if found is not None:
        return Target(guest, found)
    if via == VIA_SSH:
        raise PlanError(_no_ssh_address(guest, online, wait_timeout, ssh_port))
    progress(f"No SSH server answers in {_label(guest)}; falling back to pct exec")
    return choose_connection(
        guest,
        via=VIA_PCT,
        addresses=[],
        ssh_port=ssh_port,
        node_login=node_login,
        progress=progress,
        check_node=check_node,
    )


def _no_ssh_address(guest: Guest, online: Online, timeout: float, port: int) -> str:
    if not online.waited_for:
        return (
            f"CT {guest.vmid} has no network interface, so there is no address to connect to "
            "(use --address or an inventory file)"
        )
    return (
        f"no SSH server answers on port {port} of CT {guest.vmid} after {timeout:g} seconds (RFC 1918 / ULA "
        "addresses first, then the only interface with a public address); use --address, --via pct, "
        "--wait-timeout or an inventory file"
    )


def describe_connection(target: Target) -> str:
    """How pyinfra reaches the CT, for the progress output (never a secret)."""
    login = target.node_login
    if login is not None:
        return f"pct exec through {login.user}@{_host_port(login.host, login.port)}"
    return target.address or INVENTORY_FILE.as_posix()


def _host_port(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def configure(
    *,
    infra: Path,
    reader: PveReader,
    vmid: int | None,
    hostname: str | None,
    address: str | None,
    ssh_user: str,
    ssh_port: int,
    extra: Sequence[str],
    wait_timeout: float,
    progress: Progress,
    runner: Runner = run_pyinfra,
    probe: Callable[..., Any] = subprocess.run,
    timing: Timing = DEFAULT_TIMING,
    via: str = VIA_AUTO,
    node_login: NodeLogin | None = None,
    ssh_probe: Callable[[str, int], bool] | None = None,
    start: Callable[[Guest], None] | None = None,
    internet: Callable[[Guest], str | None] | None = None,
    internet_host: str = INTERNET_HOST,
    snapshots: Snapshots | None = None,
    accept_new_host_key: bool = False,
    check_node: Callable[[str], None] | None = None,
) -> int:
    """Find the CT, wait until it is online, then run pyinfra on ``infra``; pyinfra's exit status.

    ``start`` is called with a CT that is stopped (it asks the user and starts it, or raises);
    without it a stopped CT is just waited for. This module never starts a CT itself. The pyinfra run
    is one change: ``snapshots`` (if given) takes a snapshot before it.
    """
    infra = check_infra_dir(infra)
    hcl = _load_hcl(infra)
    vmid, hostname = _resolve_identity(vmid, hostname, hcl, infra)
    guest = find_ct(reader, vmid=vmid, hostname=hostname, node=hcl.get("node"), hcl_path=infra / CT_FILE)

    guest = reader.with_current_status(guest)  # the cluster list lags: it may not show a new CT's state yet
    if start is not None and guest.status == GuestStatus.STOPPED:
        start(guest)

    online = wait_until_online(
        reader,
        guest,
        timeout=wait_timeout,
        progress=progress,
        timing=timing,
        internet=internet,
        internet_host=internet_host,
    )
    guest = online.guest

    user_inventory = inventory_has_hosts(infra, run=probe)
    if user_inventory:
        target = Target(guest, None)
    else:
        target = choose_target(
            reader,
            online,
            address=address,
            via=via,
            ssh_port=ssh_port,
            wait_timeout=wait_timeout,
            node_login=node_login,
            progress=progress,
            timing=timing,
            ssh_probe=ssh_probe,
            check_node=check_node,
        )

    progress(f"Configuring {_label(guest)} on node {guest.node} via {describe_connection(target)}")
    argv = build_argv(
        infra=infra,
        target=target,
        user_inventory=user_inventory,
        ssh_user=ssh_user,
        ssh_port=ssh_port,
        extra=extra,
        accept_new_host_key=accept_new_host_key,
    )
    if snapshots is not None:
        snapshots.bind(guest.node, guest.vmid)
    with guarded(snapshots, "configuring the inside with pyinfra") as attempt:
        try:
            status = runner(argv, infra, clean_env(os.environ))
        except OSError as exc:
            raise ConfigError(f"cannot run pyinfra: {exc}") from exc
        if status != 0:
            attempt.failed()
    return status
