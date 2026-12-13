"""Snapshots of a CT: ``proxmox ct snapshot`` / ``ct rollback``, and the safety net of every change.

Every command that changes a CT (apply, bootstrap, boot, configure, the power commands) takes a
snapshot first, through the same routine ``ct snapshot`` uses (``Snapshots.create``). Each change
("thing") is wrapped in ``Snapshots.around``:

- default: snapshot, do the thing, remove the snapshot, snapshot, do the next thing, ... At most
  one snapshot of this tool exists at a time, so they are never nested.
- ``nested`` (only ever by the user's explicit ``--snapshots nested``): snapshot, thing, snapshot, thing, ...
  and all of them are removed together once everything succeeded.

If a thing fails, its snapshot (and, nested, the earlier ones) is kept and named, so the user can go
back with ``proxmox ct rollback`` (``proxmox vm rollback`` for a VM). Only snapshots this run made
are ever removed, never one that was there before. Proxmox always chains snapshots, so a CT that
already has snapshots of its own gets ours on top of them; "nested" only describes the snapshots of this tool.
"""

import argparse
import logging
import re
import secrets
import time
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass, replace
from typing import Any

from proxmox.ct_state import KIND_CT, KIND_VM, GuestKind, guest_path
from proxmox.destroy import referenced_disks
from proxmox.pve import Api
from proxmox.report import Progress, sanitize
from proxmox.tasks import DEFAULT_TIMING, ApplyError, TaskUnfinished, Timing, api_errors, run_task

SNAPSHOT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")  # what Proxmox accepts
NAME_PREFIX = "proxmox"
CURRENT = "current"  # the pseudo entry of the snapshot list that is the CT's present state

logger = logging.getLogger(__name__)

# Storage types whose volumes can always be snapshotted, and the ones that never can; a file based storage
# (directory, NFS, CIFS, ...) can for a VM disk in the qcow2 format only. Any other type is assumed to work:
# if it does not, the snapshot fails and says why.
SNAPSHOT_TYPES = frozenset({"zfspool", "lvmthin", "rbd", "btrfs"})
NO_SNAPSHOT_TYPES = frozenset({"lvm", "iscsi", "iscsidirect", "pbs", "zfs"})
FILE_TYPES = frozenset({"dir", "nfs", "cifs", "glusterfs", "cephfs"})


def unsnapshottable(api: Api, node: str, kind: str, vmid: int) -> list[str]:
    """What keeps the guest from being snapshotted: ``key: volume (reason)`` for each disk on a storage that cannot.

    Empty if every disk can be, or if that cannot be told (the config or the storages cannot be read, a storage
    of a type this does not know): then the snapshot is simply tried.
    """
    try:
        config = api(guest_path(node, kind, vmid, "config")).get() or {}
        storages = {item.get("storage"): item.get("type") for item in api(f"nodes/{node}/storage").get() or []}
    except api_errors():
        return []
    found = []
    for key, volume in referenced_disks(config, kind):
        storage, _, name = volume.partition(":")
        type_ = storages.get(storage)
        if type_ in NO_SNAPSHOT_TYPES:
            found.append(f"{key}: {volume} (a {type_} storage has no snapshots)")
        elif type_ in FILE_TYPES and not (kind == KIND_VM and name.endswith(".qcow2")):
            reason = "only qcow2 disks" if kind == KIND_VM else "no volumes of a CT"
            found.append(f"{key}: {volume} (a {type_} storage can snapshot {reason})")
    return found


def oldest_first(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Snapshots (without ``current``) oldest first: by ``snaptime``, which has a resolution of one second, so two
    snapshots taken within the same second are told apart by the chain: a snapshot comes after its ``parent``."""
    by_name = {entry.get("name"): entry for entry in entries}

    def depth(entry: dict[str, Any]) -> int:
        seen: set[Any] = set()
        parent = entry.get("parent")
        while parent in by_name and parent not in seen:
            seen.add(parent)
            parent = by_name[parent].get("parent")
        return len(seen)

    return sorted(entries, key=lambda entry: (entry.get("snaptime", 0), depth(entry)))


def snapshot_name(text: str) -> str:
    """An argparse ``type``: a snapshot name Proxmox accepts."""
    if not SNAPSHOT_NAME.fullmatch(text) or text == CURRENT:
        raise argparse.ArgumentTypeError(
            f"not a snapshot name: {text!r} (a letter, then letters, digits, - and _; at most 40 characters)"
        )
    return text


@dataclass(frozen=True, slots=True)
class SnapshotOptions:
    """What the command line says about snapshots (``--snapshots off|atomic|nested``)."""

    enabled: bool = True
    nested: bool = False  # never implied: only the user's --snapshots nested turns it on


class Attempt:
    """One guarded change: ``failed()`` marks a change that did not raise but did not succeed (an exit status)."""

    def __init__(self, name: str | None) -> None:
        """Remember the name of the snapshot taken before the change (None if none was)."""
        self.name = name  # the snapshot taken before the change (None: snapshots are off)
        self.ok = True

    def failed(self) -> None:
        """Mark the guarded change as failed."""
        self.ok = False


class Snapshots:
    """The snapshots of one CT (a guest of ``kind``), as far as this run is concerned."""

    def __init__(
        self,
        api: Api,
        *,
        options: SnapshotOptions = SnapshotOptions(),
        progress: Progress,
        timing: Timing = DEFAULT_TIMING,
        clock: Callable[[], float] = time.time,
        kind: str = KIND_CT,
    ) -> None:
        """Set up the snapshot routine for one guest."""
        self.api = api
        self.kind = kind
        self.noun = GuestKind(kind).noun
        self.options = options
        self.progress = progress
        self.timing = timing
        self.clock = clock
        self.node: str | None = None
        self.vmid: int | None = None
        self.kept: list[str] = []  # snapshots this run made and has not removed (oldest first)
        self._checked = False  # whether the guest's storages were asked about snapshots
        self._stamp: str | None = None
        self._count = 0

    # --- the CT --------------------------------------------------------------------

    def bind(self, node: str | None, vmid: int) -> None:
        """Say which CT the snapshots are of (a new CT only has an ID once the apply has chosen it)."""
        self.node, self.vmid = node, vmid
        self._checked = False

    def _path(self, *more: str) -> str:
        if self.node is None or self.vmid is None:
            raise ValueError("snapshots need to know the CT first")
        return guest_path(self.node, self.kind, self.vmid, "snapshot", *more)

    # --- the routine -----------------------------------------------------------------

    def entries(self) -> list[dict[str, Any]]:
        """The snapshots of the CT, oldest first, without the ``current`` entry."""
        try:
            entries = self.api(self._path()).get() or []
        except api_errors() as exc:
            raise ApplyError(f"cannot list the snapshots of {self.noun} {self.vmid}: {exc}") from exc
        found = [entry for entry in entries if entry.get("name") != CURRENT]
        return oldest_first(found)

    def create(self, description: str, name: str | None = None) -> str:
        """Take a snapshot (the routine behind ``ct snapshot`` and every change); its name."""
        if name is None:
            name = self._next_name()
        run_task(
            self.api,
            "POST",
            self._path(),
            {"snapname": name, "description": description},
            failure=f"cannot take snapshot {name} of {self.noun} {self.vmid}",
            timing=self.timing,
        )
        self.progress(f"--> snapshot: {name}, {description}")
        return name

    def delete(self, name: str) -> None:
        """Delete the snapshot ``name`` and wait for the task."""
        run_task(
            self.api,
            "DELETE",
            self._path(name),
            failure=f"cannot remove snapshot {name} of {self.noun} {self.vmid}",
            timing=self.timing,
        )

    def rollback(self, name: str) -> None:
        """Put the CT back to the state of snapshot ``name``."""
        run_task(
            self.api,
            "POST",
            self._path(name, "rollback"),
            failure=f"cannot roll {self.noun} {self.vmid} back to snapshot {name}",
            timing=self.timing,
        )

    def _next_name(self) -> str:
        if self._stamp is None:  # UTC, and a random part: two runs on one guest never pick the same name
            stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(self.clock()))
            self._stamp = f"{stamp}-{secrets.token_hex(3)}"
        self._count += 1
        return f"{NAME_PREFIX}-{self._stamp}-{self._count}"

    # --- around a change ---------------------------------------------------------------

    def around(self, what: str) -> AbstractContextManager[Attempt]:
        """Take a snapshot, then (on success, unless nested) remove it again. See the module text."""
        if not self.active():
            return nullcontext(Attempt(None))
        return self._around(what)

    def active(self) -> bool:
        """Whether changes are snapshotted: on unless ``--snapshots off`` or a disk's storage cannot snapshot."""
        if self.options.enabled and not self._checked:
            self._turn_off_if_unsupported()
        return self.options.enabled

    def _turn_off_if_unsupported(self) -> None:
        """Continue without snapshots (as with ``--snapshots off``) if a disk of the guest is on a storage without."""
        if self.node is None or self.vmid is None:
            return
        self._checked = True
        found = unsnapshottable(self.api, self.node, self.kind, self.vmid)
        if found:
            self.options = replace(self.options, enabled=False)
            logger.warning(
                "%s %s cannot be snapshotted, so this continues without snapshots, as if --snapshots off was given: %s",
                self.noun,
                self.vmid,
                "; ".join(found),
            )

    @contextmanager
    def _around(self, what: str) -> Generator[Attempt]:
        name = self._next_name()
        self.kept.append(name)  # named before it exists: an interrupt or a timeout while it is made must not lose it
        try:
            self.create(f"proxmox-cli: before {what}", name)
        except TaskUnfinished, KeyboardInterrupt:
            raise  # it may exist (or soon will): it stays in ``kept``, and is named
        except BaseException:
            self._forget_unless_present(name)
            raise
        attempt = Attempt(name)
        yield attempt  # an exception goes on to ``run``, which names the snapshots that were kept
        if attempt.ok and not self.options.nested:
            self._remove(name)

    def _forget_unless_present(self, name: str) -> None:
        """The snapshot was not made (the call failed): stop naming it, unless the list says it is there."""
        try:
            present = any(entry.get("name") == name for entry in self.entries())
        except ApplyError:
            present = True  # cannot tell: better to name a snapshot that is not there than to lose one that is
        if not present:
            self.kept.remove(name)

    def _remove(self, name: str, *, announce: bool = True) -> None:
        """Delete a snapshot of this run that did its job. A failure is a warning: the change itself worked.

        ``announce`` says so for this one snapshot (nested mode says it once, for all of them, in ``finish``).
        """
        try:
            self.delete(name)
        except ApplyError as exc:
            logger.warning("the snapshot %s of %s %s stays (remove it yourself): %s", name, self.noun, self.vmid, exc)
            return
        self.kept.remove(name)
        if announce:
            self.progress(f"Removed snapshot {name}.")

    def run(self, action: Callable[[], int]) -> int:
        """Run ``action`` (it returns an exit status); afterwards remove what nested left, or say what was kept.

        The snapshots are removed when the status is 0; after a failure (a status, or an exception) they
        stay and are named.
        """
        try:
            status = action()
        except BaseException:
            self.report_kept()
            raise
        if status == 0:
            self.finish()
        else:
            self.report_kept()
        return status

    def finish(self) -> None:
        """Remove the snapshots that ``nested`` kept (everything went well)."""
        for name in list(self.kept):
            self._remove(name, announce=False)
        if self.options.enabled and self.options.nested and not self.kept:
            self.progress("Removed the snapshots of this run.")

    def remove_earlier(self, names: tuple[str, ...]) -> None:
        """Remove snapshots of an earlier run that did their job (the user asked for it: a resumed bootstrap).

        A failure is a warning, as for the snapshots of this run.
        """
        for name in names:
            try:
                self.delete(name)
            except ApplyError as exc:
                logger.warning(
                    "the snapshot %s of %s %s stays (remove it yourself): %s", name, self.noun, self.vmid, exc
                )
            else:
                self.progress(f"Removed snapshot {name} of the earlier run.")

    def report_kept(self) -> None:
        """Name the snapshots that stay because a change failed, and how to go back."""
        if not self.kept:
            return
        names = ", ".join(self.kept)
        command = GuestKind(self.kind).command
        self.progress(
            f"Kept snapshot(s) of {self.noun} {self.vmid}: {names}. The last one is the state before the change that "
            f"failed: go back with `proxmox {command} rollback {self.vmid} --snapshot {self.kept[-1]}`."
        )


def guarded(snapshots: Snapshots | None, what: str) -> AbstractContextManager[Attempt]:
    """``snapshots.around(what)``, or nothing without snapshots."""
    return snapshots.around(what) if snapshots is not None else nullcontext(Attempt(None))


def describe(entry: dict[str, Any]) -> str:
    """One line for a snapshot of the list (the name and its description, safe for the terminal)."""
    text = sanitize(str(entry.get("description", "")).strip())
    return f"{entry['name']}" + (f" ({text})" if text else "")


RECENT_SECONDS = 60  # a snapshot this young may be another run's, still in use


def snapshot_detail(entry: dict[str, Any], now: float) -> str:
    """What a question says about a snapshot: its description and when it was made (``snaptime``, seconds)."""
    text = sanitize(str(entry.get("description", "")).strip())
    snaptime = entry.get("snaptime")
    parts = [f'"{text}"'] if text else []
    if not isinstance(snaptime, int | float):
        parts.append("made at an unknown time")
    elif now - snaptime < RECENT_SECONDS:
        parts.append("made less than a minute ago: another run may still be using it")
    else:
        parts.append(_ago(int(now - snaptime)))
    return ", ".join(parts)


def _ago(seconds: int) -> str:
    for unit, size in (("day", 86400), ("hour", 3600)):
        if seconds >= size:
            return _count(seconds // size, unit)
    return _count(seconds // 60, "minute")


def _count(count: int, unit: str) -> str:
    return f"{count} {unit}{'' if count == 1 else 's'} ago"
