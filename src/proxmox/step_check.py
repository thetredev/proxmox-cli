"""What a step of a plan may be: the check every kind of guest's ``step_problem`` is built on.

A plan file is untrusted data (security finding 1): ``apply`` runs the steps it holds, so each one is checked
before it is sent: the path must be the guest's (or the node's, to create it), the method and the path must be
one of the calls the kind makes, the parameters must be ones that call sets, and their values plain text or
numbers. The kinds differ only in their ``StepSpec``. Path segments are checked after percent-decoding, so a
``%2e%2e`` is a ``..`` too (the server may decode it, and an HTTP client may normalise it).
"""

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

from proxmox.ct_state import GuestKind, guest_path
from proxmox.plan_model import SECRET_FROM_ENV, SECRET_FROM_FILE, Step

# (method, path below the guest, allowed parameters)
Shape = tuple[str, re.Pattern[str], frozenset[str]]


@dataclass(frozen=True)
class StepSpec:
    """What one kind of guest's calls look like."""

    kind: GuestKind
    shapes: tuple[Shape, ...]  # every call the kind makes, its method and path and its parameters
    numbered: re.Pattern[str]  # the keys of numbered options (net0, scsi1, ...) that the config calls may set
    disk: re.Pattern[str]  # the disks a resize may name
    secret_password: bool = False  # the root password of a new guest may be a reference to a secret


def check_step(step: Step, node: str, vmid: int, spec: StepSpec) -> str | None:
    """Why ``step`` is not a call the kind of ``spec`` makes on guest ``vmid`` (None: it is one)."""
    base = guest_path(node, spec.kind)
    if step.path == base:
        below = ""
    elif step.path.startswith(f"{base}/{vmid}/"):
        below = step.path[len(f"{base}/{vmid}/") :]
    else:
        return f"unexpected API path {step.path!r}"
    if below and not plain_segments(below):
        return f"unexpected API path {step.path!r}"
    allowed = next(
        (keys for method, path, keys in spec.shapes if method == step.method and path.fullmatch(below)), None
    )
    if allowed is None:
        return f"unexpected API path {step.path!r} for {step.method}"
    numbered = below in ("", "config")
    for key, value in step.params.items():
        if key not in allowed and not (numbered and spec.numbered.fullmatch(key)):
            return f"unexpected parameter {key!r} for {step.method} {step.path}"
        if key == "password" and below == "" and spec.secret_password and _is_secret_reference(value):
            continue
        if isinstance(value, bool) or not isinstance(value, str | int | float):
            return f"parameter {key!r} for {step.method} {step.path} must be text or a number"
    for name in str(step.params.get("delete", "")).split(",") if "delete" in step.params else ():
        if name in ("delete", "digest") or (name not in allowed and not (numbered and spec.numbered.fullmatch(name))):
            return f"unexpected option {name!r} to delete for {step.method} {step.path}"
    if below == "resize" and not spec.disk.fullmatch(str(step.params.get("disk"))):
        return f"unexpected disk {step.params.get('disk')!r} to resize"
    return None


def plain_segments(below: str) -> bool:
    """Whether no segment of ``below`` (a path under a guest) is a dot segment, empty, or can carry a slash.

    Each segment is decoded first: ``%2e%2e``, ``%2E%2E`` and ``.%2e`` are ``..`` once decoded, and ``%2f`` is a slash.
    """
    for segment in below.split("/"):
        decoded = unquote(segment)
        if decoded in ("", ".", "..") or "/" in decoded or "\\" in decoded:
            return False
    return True


def _is_secret_reference(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and len(value) == 1
        and next(iter(value)) in (SECRET_FROM_ENV, SECRET_FROM_FILE)
        and isinstance(next(iter(value.values())), str)
    )
