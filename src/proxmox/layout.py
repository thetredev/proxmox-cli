"""The generic loops of a guest's configuration: diff it against the live guest, and complete it with resets.

Both kinds of guest (``ct_model``, ``vm_model``) have the same shape: top-level options, blocks (``network``-like
single sections), collections of labelled items (mount points, disks, networks ...) and the firewall. Each kind
describes its shape once as a ``Layout`` (built from its schema tables); the loops here do the work, and what a
kind has beyond that (a CT's raw ``lxc`` lines) is added by that kind after the generic part. D2 of FINDINGS.md.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from proxmox.firewall import complete_firewall, diff_firewall
from proxmox.model_common import MISSING, compare, compare_collection, compare_mapping, reset
from proxmox.plan_model import Change

# how a collection's items are compared: (changes, name, desired items, live items, defaults of an item)
ItemCompare = Callable[[list[Change], str, Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]], None]


@dataclass(frozen=True)
class Item:
    """One collection of labelled items in the canonical form: its key, the prefix of its changes (``disk[label]``),
    the defaults and resets of an item's options, and how it is compared (None: ``compare_collection``)."""

    key: str
    name: str
    defaults: Mapping[str, Any]
    resets: Mapping[str, Any]
    compare: ItemCompare | None = None


@dataclass(frozen=True)
class Layout:
    """The shape of a kind of guest's configuration, in the order its changes are listed.

    ``create_only`` options are compared only when the guest is created (the ones of ``scalars`` are compared
    always); ``block_resets`` also holds the blocks that are not compared as a whole (a CT's ``rootfs`` is one).
    """

    scalars: tuple[str, ...]
    create_only: tuple[str, ...]
    scalar_defaults: Mapping[str, Any]
    scalar_resets: Mapping[str, Any]
    blocks: tuple[str, ...]
    block_defaults: Mapping[str, Mapping[str, Any]]
    block_resets: Mapping[str, Mapping[str, Any]]
    items: tuple[Item, ...]


def diff_layout(
    changes: list[Change], desired: Mapping[str, Any], current: Mapping[str, Any], *, existing: bool, layout: Layout
) -> None:
    """Add the changes that bring ``current`` to ``desired``: scalars, blocks, collections, then the firewall.

    The defaults of an option that Proxmox sets are only assumed for a guest that exists (``existing``); a new guest
    is compared with nothing.
    """
    keys = layout.scalars if existing else (*layout.create_only, *layout.scalars)
    for key in keys:
        if key in desired:
            default = layout.scalar_defaults.get(key, MISSING) if existing else MISSING
            compare(changes, key, desired[key], current.get(key, default))
    for block in layout.blocks:
        if block in desired:
            defaults = layout.block_defaults.get(block, {}) if existing else {}
            compare_mapping(changes, block, desired[block], current.get(block, {}), defaults)
    for item in layout.items:
        if item.key in desired:
            defaults = item.defaults if existing else {}
            compare_items = item.compare or compare_collection
            compare_items(changes, item.name, desired[item.key], current.get(item.key, {}), defaults)
    if "firewall" in desired:
        diff_firewall(changes, desired["firewall"], current.get("firewall", {}), existing)


def complete_layout(out: dict[str, Any], current: Mapping[str, Any], layout: Layout) -> None:
    """Complete ``out`` (a copy of the desired configuration) with the resets of what it leaves out (see the callers).

    Only what ``current`` contains can be reset, so it must have been read. Everything is the whole truth: a block,
    an item or the firewall that the configuration leaves out is removed when the live guest has it.
    """
    reset(out, current, layout.scalar_resets)
    for block, resets in layout.block_resets.items():
        wanted = out.get(block, {})
        reset(wanted, current.get(block, {}), resets)
        if wanted:
            out[block] = wanted
    for item in layout.items:
        if item.key not in out and current.get(item.key):
            out[item.key] = {}  # none are wanted: all are removed
        for label, body in out.get(item.key, {}).items():
            reset(body, current.get(item.key, {}).get(label, {}), item.resets)
    live_firewall = current.get("firewall")
    if live_firewall is not None:
        firewall = complete_firewall(out.get("firewall"), live_firewall)
        if firewall:
            out["firewall"] = firewall
