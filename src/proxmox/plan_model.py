"""Data model of a plan: what has to change, what was checked, and how to apply it."""

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, NamedTuple

# 5: the payload carries a format tag (`planfile.format_tag`): a diff file made with other options or another
# plan format is refused as such; 4: the plan says which kind of guest it is about (`kind`); 3: bootstrap
# scripts are `chroot` and `boot`; 2: signed, validated configuration in the plan
PLAN_VERSION = 5
GUEST_KINDS = ("lxc", "qemu")  # the values of ct_state.GuestKind (this module imports no other of the tool)

# The kinds are StrEnums: their members are strings, so diff files (MessagePack) and comparisons
# with plain strings work as before. The ACTION_*/OP_*/CHECK_*/METHOD_* names are the members.


class Action(StrEnum):
    """What a plan does to the CT."""

    CREATE = "create"
    UPDATE = "update"
    NONE = "none"


class Op(StrEnum):
    """What a change does to an option."""

    ADD = "add"
    CHANGE = "change"
    REMOVE = "remove"


class CheckStatus(StrEnum):
    """The result of a check: ok, failed, unchecked or hint."""

    OK = "ok"
    FAILED = "failed"  # blocks the apply
    UNCHECKED = "unchecked"  # could not be verified: always reported, never treated as fine
    HINT = "hint"  # not an error and not a block: a remark for the user (`proxmox check`, e.g. no KVM)


class Method(StrEnum):
    """What a step does: an API call, or (``SSH``, ``DESTROY``) one of this tool's own steps."""

    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    # an edit of the raw lxc.* (and devN) lines of the CT's config file over SSH; its params map
    # raw keys to the list of their values
    SSH = "SSH"
    # destroying the disk a removed mount point used. Proxmox keeps it as an unused disk
    # (``unusedN``) of the CT; the number is only known when applying, so the step names the
    # volume and apply looks for exactly that one. Its params: ``{"volume": "<storage>:<volume>"}``.
    DESTROY = "DESTROY"


ACTION_CREATE, ACTION_UPDATE, ACTION_NONE = Action.CREATE, Action.UPDATE, Action.NONE
OP_ADD, OP_CHANGE, OP_REMOVE = Op.ADD, Op.CHANGE, Op.REMOVE
CHECK_OK, CHECK_FAILED, CHECK_UNCHECKED = CheckStatus.OK, CheckStatus.FAILED, CheckStatus.UNCHECKED
CHECK_HINT = CheckStatus.HINT
METHOD_SSH, METHOD_DESTROY = Method.SSH, Method.DESTROY

# Placeholder for a container ID that is only known when the plan is applied (a new CT).
VMID_PLACEHOLDER = "{vmid}"
# A step parameter whose value is a secret that is only read when the plan is applied:
# {SECRET_FROM_ENV: "NAME"} or {SECRET_FROM_FILE: "/path"}. Only the reference is in the plan.
SECRET_FROM_ENV = "env"  # noqa: S105 - a kind of reference, not a secret
SECRET_FROM_FILE = "file"  # noqa: S105 - likewise


@dataclass(frozen=True, slots=True)
class Change:
    """One difference between the configuration and the current state."""

    path: str  # e.g. "memory.dedicated", "network[net0]", "firewall.rule[2]"
    op: str  # OP_ADD, OP_CHANGE or OP_REMOVE
    before: Any = None
    after: Any = None
    note: str = ""


@dataclass(frozen=True, slots=True)
class Check:
    """The result of checking one option against the node."""

    subject: str  # the option checked, e.g. "ostemplate" or "network[net0].bridge"
    status: str  # CHECK_OK, CHECK_FAILED, CHECK_UNCHECKED or CHECK_HINT
    detail: str


_CHANGE_PATH = re.compile(r"(?P<name>[a-z_]+)\[(?P<label>.+?)\](?:\.(?P<key>[a-z_0-9]+))?")


class ChangePath(NamedTuple):
    """A change path of a collection item: ``network[net0].ip`` is ``("network", "net0", "ip")``."""

    name: str
    label: str
    key: str | None  # None: the item as a whole


def parse_change_path(path: str) -> ChangePath | None:
    """The parts of an item's change path; None for a path that is not about an item (``memory.swap``)."""
    match = _CHANGE_PATH.fullmatch(path)
    return ChangePath(match["name"], match["label"], match["key"]) if match else None


@dataclass(frozen=True, slots=True)
class Step:
    """One Proxmox API call (or, with ``METHOD_SSH``, one edit over SSH) needed to apply the plan."""

    method: str  # "POST", "PUT" or "DELETE"; or METHOD_SSH
    path: str  # relative to /api2/json, e.g. "nodes/pve/lxc/100/config"
    params: dict[str, Any]
    description: str


@dataclass(slots=True)
class Plan:
    """A plan: what to change on a guest, the checks, the steps and the state it was made from."""

    kind: str  # the kind of guest (ct_state.GuestKind): "lxc" for a CT
    action: str  # ACTION_CREATE, ACTION_UPDATE or ACTION_NONE
    hostname: str
    node: str | None
    vmid: int | None  # None: a new CT whose ID is chosen when the plan is applied
    config_file: str
    config_sha256: str
    created: str  # UTC, ISO 8601
    desired: dict[str, Any]  # the configuration in canonical form
    prior: dict[str, Any] | None  # the current state in canonical form (None for a new CT)
    prior_digest: str | None  # digest of `prior`, compared with the live state before applying
    api_digest: str | None  # Proxmox's own digest of the CT config, for optimistic locking
    changes: list[Change] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # The validated configuration (as ``load_ct_config`` returns it) that ``desired`` was made from;
    # empty for a plan that was made from ``desired`` alone. A diff file is checked against it.
    config: dict[str, Any] = field(default_factory=dict)
    # The changes ``--hcl`` left out of this plan (``selection``). Never stored in a diff file: a plan made
    # with a selection only exists while it is applied.
    deselected: list[Change] = field(default_factory=list)
    version: int = PLAN_VERSION

    @property
    def ok(self) -> bool:
        """True if no check failed, so the plan could be applied."""
        return not self.failed_checks

    @property
    def failed_checks(self) -> list[Check]:
        """The checks that failed (they block an apply)."""
        return [check for check in self.checks if check.status == CHECK_FAILED]

    @property
    def has_changes(self) -> bool:
        """Whether the plan changes anything."""
        return bool(self.changes)

    def to_payload(self) -> dict[str, Any]:
        """The plan as plain dicts, lists and scalars (for serialisation)."""
        return {
            "version": self.version,
            "kind": self.kind,
            "action": self.action,
            "hostname": self.hostname,
            "node": self.node,
            "vmid": self.vmid,
            "config_file": self.config_file,
            "config_sha256": self.config_sha256,
            "created": self.created,
            "desired": self.desired,
            "prior": self.prior,
            "prior_digest": self.prior_digest,
            "api_digest": self.api_digest,
            "changes": [[c.path, c.op, c.before, c.after, c.note] for c in self.changes],
            "checks": [[c.subject, c.status, c.detail] for c in self.checks],
            "steps": [[s.method, s.path, s.params, s.description] for s in self.steps],
            "warnings": self.warnings,
            "config": self.config,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> Plan:
        """The plan from ``to_payload``'s data; TypeError/ValueError if anything has the wrong shape."""
        if not isinstance(payload, dict):
            raise TypeError("the plan is not a mapping")
        text = (str,)
        optional_text = (str, type(None))
        _expect(payload, "version", (int,))
        _expect(payload, "kind", text)
        if payload["kind"] not in GUEST_KINDS:
            raise ValueError(f"unknown kind of guest {payload['kind']!r}")
        _expect(payload, "action", text)
        if payload["action"] not in (ACTION_CREATE, ACTION_UPDATE, ACTION_NONE):
            raise ValueError(f"unknown action {payload['action']!r}")
        for key in ("hostname", "config_file", "config_sha256", "created"):
            _expect(payload, key, text)
        for key in ("node", "prior_digest", "api_digest"):
            _expect(payload, key, optional_text)
        _expect(payload, "vmid", (int, type(None)))
        if isinstance(payload["vmid"], bool):
            raise TypeError("vmid must be a number")
        _expect(payload, "desired", (dict,))
        _expect(payload, "prior", (dict, type(None)))
        _expect(payload, "config", (dict,))
        for key in ("changes", "checks", "steps", "warnings"):
            _expect(payload, key, (list,))
        steps = []
        for method, path, params, description in payload["steps"]:
            if not (isinstance(method, str) and isinstance(path, str) and isinstance(description, str)):
                raise TypeError("a step's method, path and description must be text")
            if not isinstance(params, dict) or not all(isinstance(key, str) for key in params):
                raise TypeError("a step's parameters must be a mapping of names")
            steps.append(Step(method, path, params, description))
        checks = [Check(str(subject), str(status), str(detail)) for subject, status, detail in payload["checks"]]
        return cls(
            version=payload["version"],
            kind=payload["kind"],
            action=payload["action"],
            hostname=payload["hostname"],
            node=payload["node"],
            vmid=payload["vmid"],
            config_file=payload["config_file"],
            config_sha256=payload["config_sha256"],
            created=payload["created"],
            desired=payload["desired"],
            prior=payload["prior"],
            prior_digest=payload["prior_digest"],
            api_digest=payload["api_digest"],
            # unpacked strictly: an entry with a missing or extra field is an error
            changes=[
                Change(str(path), str(op), before, after, str(note))
                for path, op, before, after, note in payload["changes"]
            ],
            checks=checks,
            steps=steps,
            warnings=[str(warning) for warning in payload["warnings"]],
            config=payload["config"],
        )


def _expect(payload: dict[str, Any], key: str, types: tuple[type, ...]) -> None:
    if key not in payload:
        raise KeyError(key)
    if not isinstance(payload[key], types):
        raise TypeError(f"{key} has the wrong type ({type(payload[key]).__name__})")


def state_digest(state: Any) -> str:
    """A stable digest of a canonical state, to detect that the live state has changed."""
    text = json.dumps(state, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
