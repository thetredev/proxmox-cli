"""Storing and loading a plan as a compact binary file.

Layout: ``MAGIC`` (8 bytes) | format version (u16, big endian) | SHA-256 of the payload (32 bytes)
| HMAC-SHA256 of the payload (32 bytes) | payload (MessagePack).

The payload carries ``format``, a digest of what the payload is built from (``format_tag``): the plan format,
the kinds of guest, the fields of a plan and the option tables of both kinds. A diff file whose tag differs was
made by a tool that reads other options, so it is refused as made by another version, not as damaged.

Policy: a diff file is applied by the version of this tool that made it. There is no migration: a diff file is
a short-lived artifact, and a file of another version is made again with ``ct plan`` / ``vm plan``. A version
bump says so in the header (``PLAN_VERSION``, the header's version is checked before anything else); a newer
file asks for an upgrade of this tool, an older one for a new plan. A diff file older than ``MAX_PLAN_AGE`` is
asked about before it is applied.

A diff file is executable data: applying it changes the node and can run bootstrap scripts as
root on it. So it is signed. The key is 32 random bytes in ``plan_key_path()``
(``~/.config/proxmox/plan.key``), made on the first ``--output``, readable by its owner only; nobody
types a password. A plan is only applied if it was signed with this machine's key: to apply it on
another machine (or in CI), copy the key there. ``trust=True`` (``--trust-plan``) skips that check.
The SHA-256 tells a damaged file from a forged one.

Whatever the signature says, a loaded plan is checked again (``check_plan``): it must be about the
kind of guest of the command that reads it (``kind``: a ``ct`` command reads plans of CTs), and its
configuration must be valid for that kind and must be what its desired state was made from; at apply
time the steps are checked as well (``apply._validate_steps``).

The file can contain secrets (a root password in the steps), so it is created readable by the
owner only.
"""

import contextlib
import copy
import dataclasses
import functools
import hashlib
import hmac
import os
import secrets
import struct
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO

lazy import msgpack

from proxmox import schema, vm_schema
from proxmox.config import ConfigError
from proxmox.ct_state import KIND_CT, GuestKind
from proxmox.guest_types import UnmanagedKindError, guest_type
from proxmox.plan_model import GUEST_KINDS, PLAN_VERSION, SECRET_FROM_ENV, SECRET_FROM_FILE, Plan
from proxmox.validation_common import DOMAIN_LABEL

MAGIC = b"PVEPLAN\x00"
_HEADER = struct.Struct(">H32s32s")
MAX_PLAN_SIZE = 8 * 1024 * 1024  # bytes; a real plan is a few KiB, so anything bigger is the wrong file
MAX_PLAN_AGE = timedelta(hours=24)  # an older diff file is asked about before it is applied (PF6)
KEY_SIZE = 32


class PlanFileError(Exception):
    """The file is not a plan, is damaged, is not signed with this machine's key, or was made by
    an incompatible version."""


# --- the key ---------------------------------------------------------------------------------


def plan_key_path() -> Path:
    """Where this machine's plan key is: ``$XDG_CONFIG_HOME/proxmox/plan.key`` (``~/.config``)."""
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "proxmox" / "plan.key"


def load_key(path: Path | None = None) -> bytes | None:
    """This machine's plan key, or None if there is none yet."""
    path = path or plan_key_path()
    try:
        status = path.stat()
        mode, owner = status.st_mode, status.st_uid
        key = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PlanFileError(f"cannot read the plan key {path}: {exc.strerror or exc}") from exc
    if owner != os.geteuid():
        raise PlanFileError(f"the plan key {path} belongs to another user; a key is only trusted if it is yours")
    if mode & 0o077:
        raise PlanFileError(f"the plan key {path} can be read by other users; chmod 600 {path}")
    if len(key) != KEY_SIZE:
        raise PlanFileError(
            f"the plan key {path} is damaged (it must be {KEY_SIZE} bytes); remove it to make a new one"
        )
    return key


def load_or_create_key(path: Path | None = None) -> bytes:
    """This machine's plan key; made (32 random bytes, mode 0600) if there is none yet.

    The key is written to a temporary file first and linked into place, so another process sees no key or
    the whole key, never half of it. A symbolic link at ``path`` that leads nowhere is an error, not a place to
    write to.
    """
    path = path or plan_key_path()
    for _ in range(2):  # the second round: another process made the key just now
        key = load_key(path)
        if key is not None:
            return key
        key = secrets.token_bytes(KEY_SIZE)
        if _made_key_file(path, key):
            return key
    raise PlanFileError(f"cannot create the plan key {path}: it exists but cannot be used (a link that leads nowhere?)")


def _made_key_file(path: Path, key: bytes) -> bool:
    """Put ``key`` at ``path`` if nothing is there (``os.link`` never replaces); False if something is."""
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    except OSError as exc:
        raise PlanFileError(f"cannot create the plan key {path}: {exc.strerror or exc}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:  # mkstemp: mode 0600
            handle.write(key)
        os.link(temporary, path)
    except FileExistsError:
        return False
    except OSError as exc:
        raise PlanFileError(f"cannot create the plan key {path}: {exc.strerror or exc}") from exc
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
    return True


def _signature(key: bytes, payload: bytes | memoryview) -> bytes:
    return hmac.new(key, payload, hashlib.sha256).digest()


# --- the file --------------------------------------------------------------------------------


@functools.cache
def format_tag() -> str:
    """A digest of the format of a diff file: the plan version, the guest kinds, the fields of a plan and every
    option of both kinds of guest (name, API name, kind, default, reset, flags).

    Any of these changing makes older diff files unreadable on purpose: their checks and steps were made from other
    options. The digest is stable across processes (the sentinels are named, not printed by ``repr``).
    """
    lines = [
        f"plan version {PLAN_VERSION}",
        f"kinds {GUEST_KINDS}",
        "plan fields " + " ".join(field.name for field in dataclasses.fields(Plan)),
    ]
    for module in (schema, vm_schema):
        lines.extend(_option_lines(module.__name__, vars(module)))
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def _option_lines(where: str, value: Any) -> list[str]:
    """One line per option found in ``value`` (an option, or tables, lists and dicts of them), in a fixed order."""
    if isinstance(value, schema.Option):
        fields = [f"{field.name}={_rendered(getattr(value, field.name))}" for field in dataclasses.fields(value)]
        return [f"{where}: " + " ".join(fields)]
    if isinstance(value, dict):
        return [line for key in sorted(value) for line in _option_lines(f"{where}[{key}]", value[key])]
    if isinstance(value, list | tuple):
        return [line for index, item in enumerate(value) for line in _option_lines(f"{where}[{index}]", item)]
    return []


def _rendered(value: Any) -> str:
    """A value of an option as text that does not change between processes."""
    for name in ("MISSING", "SAME", "NEVER"):
        if value is getattr(schema, name):
            return name
    return repr(value)


def plan_age(plan: Plan, now: datetime) -> timedelta:
    """How long ago the plan was made (``created`` is UTC, ISO 8601 with a ``Z``)."""
    return now - datetime.strptime(plan.created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def dumps(plan: Plan, key: bytes) -> bytes:
    """Serialise and sign ``plan`` with ``key``."""
    try:
        payload = msgpack.packb(plan.to_payload() | {"format": format_tag()}, use_bin_type=True)
    except (OverflowError, TypeError, ValueError) as exc:
        # a number msgpack cannot store (too large, or not an int/float): the plan cannot be written
        raise PlanFileError(f"the diff file cannot be written: {exc}") from exc
    header = _HEADER.pack(plan.version, hashlib.sha256(payload).digest(), _signature(key, payload))
    return MAGIC + header + payload


def loads(data: bytes, key: bytes | None, *, trust: bool = False, kind: str = KIND_CT) -> Plan:
    """The plan in ``data``, if it is intact, signed with ``key`` (unless ``trust``), about a guest of ``kind``
    and sound."""
    offset = len(MAGIC) + _HEADER.size
    if len(data) > MAX_PLAN_SIZE:
        raise PlanFileError(f"not a diff file: larger than {MAX_PLAN_SIZE // (1024 * 1024)} MiB")
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + struct.calcsize(">H"):
        raise PlanFileError("not a diff file")
    (version,) = struct.unpack_from(">H", data, len(MAGIC))
    if version > PLAN_VERSION:
        raise PlanFileError(
            f"the diff file is version {version}, made by a newer proxmox-cli (this one reads version "
            f"{PLAN_VERSION}): upgrade this tool to apply it"
        )
    if version < PLAN_VERSION:
        raise PlanFileError(
            f"the diff file is version {version}, made by an older proxmox-cli (this one reads version "
            f"{PLAN_VERSION}): make the plan again"
        )
    if len(data) < offset:
        raise PlanFileError("the diff file is damaged (truncated)")
    _, digest, signature = _HEADER.unpack_from(data, len(MAGIC))
    payload = memoryview(data)[offset:]
    if hashlib.sha256(payload).digest() != digest:
        raise PlanFileError("the diff file is damaged (checksum mismatch)")
    if not trust:
        _verify(payload, signature, key)
    try:
        fields = msgpack.unpackb(payload, raw=False, strict_map_key=True)
    except msgpack.UnpackException as exc:
        raise PlanFileError(f"the diff file is damaged: {exc}") from exc
    if not isinstance(fields, dict):
        raise PlanFileError("the diff file is damaged: its payload is not a mapping")
    if fields.get("format") != format_tag():
        raise PlanFileError(
            "the diff file was made by another version of proxmox-cli (its plan format or configuration options "
            "differ from this one): make the plan again"
        )
    try:
        plan = Plan.from_payload(fields)
    except (KeyError, TypeError, ValueError) as exc:
        raise PlanFileError(f"the diff file is damaged: {exc}") from exc
    if plan.kind != kind:
        wanted = GuestKind(kind).noun
        raise PlanFileError(f"the diff file is about a {GuestKind(plan.kind).noun}, not a {wanted}")
    if plan.version != version:  # the header is not signed: the payload's own version must agree with it
        raise PlanFileError(f"the diff file is damaged (version {version} in the header, {plan.version} inside)")
    check_plan(plan)
    return plan


def _verify(payload: memoryview, signature: bytes, key: bytes | None) -> None:
    where = plan_key_path()
    if key is None:
        raise PlanFileError(
            f"this machine has no plan key ({where}), so it cannot tell whether the diff file is "
            f"genuine. A plan is signed with the key of the machine that stored it: copy that "
            f"key here (mode 600), or pass --trust-plan if you trust this file"
        )
    if not hmac.compare_digest(_signature(key, payload), signature):
        raise PlanFileError(
            f"the diff file is not signed with this machine's plan key ({where}): it was changed "
            f"after it was stored, or stored on another machine (copy that machine's key here). "
            f"--trust-plan applies it anyway"
        )


def check_plan(plan: Plan) -> None:
    """What a diff file must be, signed or not: a valid configuration and what came of it.

    The desired state (from which ``--replan`` plans again and ``bootstrap`` scripts are run)
    must be exactly what the stored, valid configuration gives; the node must be a node name, as
    it ends up in API paths and file names; a secret may only be read from where the
    configuration says.
    """
    if plan.node is not None and not DOMAIN_LABEL.fullmatch(plan.node):
        raise PlanFileError(f"the diff file names an invalid node {plan.node!r}")
    try:
        guest = guest_type(plan.kind)
    except UnmanagedKindError as exc:
        raise PlanFileError(f"the diff file cannot be used: {exc}") from exc
    try:
        guest.validate(copy.deepcopy(plan.config))
    except ConfigError as exc:
        raise PlanFileError(f"the configuration in the diff file is not valid: {exc}") from exc
    if guest.canonicalize(plan.config) != plan.desired:
        raise PlanFileError("the diff file's desired state is not what its configuration gives")
    allowed = [
        {kind: plan.desired[key]}
        for kind, key in ((SECRET_FROM_ENV, "password_env"), (SECRET_FROM_FILE, "password_file"))
        if key in plan.desired
    ]
    for step in plan.steps:
        for name, value in step.params.items():
            if isinstance(value, dict) and value not in allowed:
                raise PlanFileError(f"the diff file reads a secret ({name}) that its configuration does not name")


def write_plan(plan: Plan, path: Path, key: bytes) -> None:
    """Write the plan atomically; the file is readable by its owner only."""
    data = dumps(plan, key)
    try:
        fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    except OSError as exc:
        raise PlanFileError(f"cannot write diff file {path}: {exc.strerror or exc}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(temporary, path)
    except OSError as exc:
        _remove_quietly(temporary)  # the plan is in it: it does not stay, and this error is the one shown
        raise PlanFileError(f"cannot write diff file {path}: {exc.strerror or exc}") from exc
    except BaseException:  # an interrupt (Ctrl-C, SIGTERM) must not leave the plan behind either
        _remove_quietly(temporary)
        raise


def _remove_quietly(path: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(path)


def read_plan(path: Path, key: bytes | None, *, trust: bool = False, kind: str = KIND_CT) -> Plan:
    """Read a diff file, check its signature (unless ``trust``) and that it is a plan of ``kind``."""
    try:
        with path.open("rb") as handle:
            return read_plan_stream(handle, key, trust=trust, kind=kind)
    except OSError as exc:
        raise PlanFileError(f"cannot read diff file {path}: {exc.strerror or exc}") from exc


def read_plan_stream(stream: BinaryIO, key: bytes | None, *, trust: bool = False, kind: str = KIND_CT) -> Plan:
    """A plan from a stream (standard input); more than ``MAX_PLAN_SIZE`` bytes is refused."""
    return loads(stream.read(MAX_PLAN_SIZE + 1), key, trust=trust, kind=kind)
