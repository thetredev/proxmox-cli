"""Applying only parts of a configuration: ``proxmox ct apply DIFF_FILE --hcl network,rootfs.size``.

A selector names a part of the HCL configuration by its path, and every layer can be picked:

- ``memory`` (a block), ``memory.dedicated`` (one option), ``hostname`` (a top-level option);
- ``network`` (all of them), ``network.net0`` (one, by its label) or ``network.eth0`` (by its ``name``),
  ``network.net0.bridge`` (one option of it); the same for ``mount_point`` and ``device`` (their label is a
  path: ``mount_point[/srv].size``);
- ``firewall``, ``firewall.options`` or one option (``firewall.policy_in``), ``firewall.rule`` or
  ``firewall.rule[2]``, ``firewall.alias.lan`` / ``.cidr``, ``firewall.ipset.lan`` / ``.comment`` /
  ``.entry[10.0.0.0/24]``;
- ``lxc``, ``lxc.cgroup2``, ``lxc.cgroup2.devices_allow``.

A label that contains a dot goes into brackets (``network[eth0.100]``, ``firewall.ipset.lan.entry[10.0.0.0/24]``).
Several selectors are separated by commas (or repeat the option).

An *assignment* sets one option for this apply, ``path=value``: ``hostname=web``, ``network.net0.bridge='testbridge'``,
``tags=["a","b"]``. The value is typed by the option (text, true/false, a whole number, a number, a JSON list or map)
and quoted with ' or " when it holds a comma. The configuration of the diff file is not changed: ``apply_assignments``
makes the configuration that is planned, validated as a whole. An assigned option is also a selector: only the
changes of the selected parts are applied, the rest of the diff file is listed as not applied.

What a selector picks are the *changes* of a plan (their paths, see ``plan_model.Change``). ``split`` divides
the changes into the selected and the left-out ones, and ``restore`` makes the wanted state what it would be if
the left-out changes were not wanted: the steps are built from that state, so a step that writes a whole
property string (a network, a mount point, a rootfs) keeps the live values of what was not selected.
"""

import copy
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from proxmox import schema
from proxmox.config import ConfigError
from proxmox.ct import merge_configs, validate_ct_config
from proxmox.ct_model import BLOCK_KEYS, SCALAR_KEYS, canonicalize
from proxmox.firewall import FIREWALL_OPTION_KEYS, canonical_cidr
from proxmox.plan_model import Change
from proxmox.schema import Kind

ITEM_COLLECTIONS = {"network": "networks", "mount_point": "mount_points", "device": "devices"}
_PLURALS = {
    "networks": "network",
    "mount_points": "mount_point",
    "devices": "device",
    "rules": "rule",
    "aliases": "alias",
    "ipsets": "ipset",
    "entries": "entry",
}
_BLOCKS = frozenset(BLOCK_KEYS)
_SCALARS = frozenset(SCALAR_KEYS)


class SelectionError(ConfigError):
    """A selector that is not valid, or does not name anything in the configuration."""


@dataclass(frozen=True, slots=True)
class Token:
    """A piece of a ``--hcl`` selector: its text, and whether it was written in brackets (a label)."""

    text: str
    literal: bool  # written in brackets: a label, never a name or a keyword


_OPENERS = "[{("
_CLOSERS = "]})"
_INT = re.compile(r"-?[0-9]+")
_FLOAT = re.compile(r"-?[0-9]+\.[0-9]+")


def _starts_quoted(text: str, index: int) -> bool:
    """Whether the quote at ``index`` opens a quoted part: only where a value or a label starts (after ``=``,
    ``[``, ``,`` or at the start). Inside a word, such as ``it's`` in a description or a mount point label
    ``/srv/it's``, a quote is an ordinary character."""
    return index == 0 or text[index - 1] in "=[,"


def _split(text: str, separator: str) -> list[str]:
    """Split at ``separator`` outside brackets and outside quotes (a quoted value may hold commas)."""
    parts, depth, start, quote = [], 0, 0, None
    for index, char in enumerate(text):
        if quote is not None:
            if char == quote:
                quote = None
        elif char in "'\"" and _starts_quoted(text, index):
            quote = char
        elif char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth -= 1
            if depth < 0:
                break
        elif char == separator and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    if depth != 0:
        raise SelectionError(f"--hcl: unbalanced brackets in {text!r}")
    if quote is not None:
        raise SelectionError(f"--hcl: unbalanced quotes in {text!r}")
    parts.append(text[start:])
    return parts


def _assignment(text: str) -> tuple[str, str] | None:
    """``(path, value)`` of ``path=value``, or None for a selector (the first ``=`` outside brackets)."""
    depth = 0
    for index, char in enumerate(text):
        if char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth -= 1
        elif char == "=" and depth == 0:
            return text[:index].strip(), text[index + 1 :].strip()
    return None


def _unquoted(raw: str) -> str:
    """The value without the quotes around it (``'testbridge'`` and ``"testbridge"`` are ``testbridge``)."""
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
        return raw[1:-1]
    return raw


def _tokens(selector: str) -> tuple[Token, ...]:
    tokens: list[Token] = []
    for part in _split(selector, "."):
        match = re.fullmatch(r"([^\[\]]*)\[(.+)\]", part)
        if match:
            if match[1]:
                tokens.append(Token(match[1], False))
            tokens.append(Token(match[2], True))
        elif not part or "[" in part or "]" in part:
            raise SelectionError(f"--hcl: {selector!r} is not a path like network.net0.bridge")
        else:
            tokens.append(Token(part, False))
    return tuple(tokens)


@dataclass(frozen=True, slots=True)
class Selector:
    """One selector of ``--hcl``: a path to an option, an item or a block."""

    text: str
    tokens: tuple[Token, ...]


Predicate = Callable[[str], bool]


@dataclass(frozen=True, slots=True)
class Assignment:
    """``path=value`` (``--hcl``): the value an option gets for this apply."""

    text: str  # as written: network.net0.bridge='testbridge'
    selector: Selector  # the option's path
    raw: str  # the value, quotes removed; typed by the option when it is applied


@dataclass(frozen=True, slots=True)
class Selection:
    """Which parts of the configuration to apply, and the values some of them get (``--hcl``)."""

    selectors: tuple[Selector, ...]
    assignments: tuple[Assignment, ...] = ()

    @classmethod
    def parse(cls, values: Iterable[str]) -> Selection:
        """The selection of the ``--hcl`` values (each may hold several items separated by commas)."""
        selectors: list[Selector] = []
        assignments: list[Assignment] = []
        for value in values:
            for part in _split(value, ","):
                text = part.strip()
                if not text:
                    raise SelectionError(f"--hcl: empty selector in {value!r}")
                if (split := _assignment(text)) is not None:
                    path, raw = split
                    assignments.append(Assignment(text, Selector(path, _tokens(path)), _unquoted(raw)))
                else:
                    selectors.append(Selector(text, _tokens(text)))
        if not selectors and not assignments:
            raise SelectionError("--hcl needs at least one path, like network or rootfs.size, or an assignment")
        return cls(tuple(selectors), tuple(assignments))

    def __str__(self) -> str:
        """The selection as it was given (selectors and assignments joined by commas)."""
        return ",".join([*(selector.text for selector in self.selectors), *(item.text for item in self.assignments)])

    def apply_assignments(self, config: Mapping[str, Any], *, vmid: int | None = None) -> dict[str, Any]:
        """``config`` (a validated CT configuration, in the file's shape) with every assignment set, validated again.

        ``vmid`` (if given) names the CT the configuration is for, so an assignment cannot change which one it is.
        The configuration is returned as a new dict: the diff file it came from is not changed.
        """
        merged = copy.deepcopy(dict(config))
        if vmid is not None:
            merged["vmid"] = vmid
        context = _Context(canonicalize(config), {}, [])
        for item in self.assignments:
            leaf = _leaf_path(item.selector, context)
            value = _typed(item.selector, _leaf_kind(leaf, item.selector), item.raw)
            merged = merge_configs(merged, _patch(leaf, value))
        try:
            validate_ct_config(merged)
        except ConfigError as exc:
            raise SelectionError(f"--hcl {self}: the configuration with these values is not valid: {exc}") from exc
        return merged

    def _predicates(
        self, desired: Mapping[str, Any], current: Mapping[str, Any], changes: list[Change]
    ) -> list[tuple[Selector, Predicate]]:
        context = _Context(desired, current, changes)
        found = [(selector, _predicate(selector, context)) for selector in self.selectors]
        for item in self.assignments:  # an assignment selects the option it sets, and a change of its item or block
            found.append((item.selector, _option_predicate(_leaf_path(item.selector, context))))
        return found

    def split(
        self, changes: list[Change], desired: Mapping[str, Any], current: Mapping[str, Any]
    ) -> tuple[list[Change], list[Change]]:
        """``(selected, left out)``: the changes some selector picks, and the others (in their order)."""
        predicates = [predicate for _, predicate in self._predicates(desired, current, changes)]
        selected, left_out = [], []
        for change in changes:
            (selected if any(predicate(change.path) for predicate in predicates) else left_out).append(change)
        return selected, left_out

    def unmatched(self, changes: list[Change], desired: Mapping[str, Any], current: Mapping[str, Any]) -> list[str]:
        """The selectors that pick no change at all. An assignment is not one: a value already in place is fine."""
        context = _Context(desired, current, changes)
        found = [(selector, _predicate(selector, context)) for selector in self.selectors]
        return [selector.text for selector, predicate in found if not any(predicate(change.path) for change in changes)]


# --- what a selector names ---------------------------------------------------------------


class _Context:
    """The labels and names a selector may refer to: those of the wanted state and of the live one."""

    def __init__(self, desired: Mapping[str, Any], current: Mapping[str, Any], changes: list[Change]) -> None:
        self.sources = (desired, current)
        self.changes = changes

    def items(self, collection: str) -> dict[str, set[str]]:
        """Every label of an item collection -> the ``name`` attributes it has had (networks have one)."""
        labels: dict[str, set[str]] = {}
        for source in self.sources:
            for label, body in (source.get(ITEM_COLLECTIONS[collection]) or {}).items():
                labels.setdefault(label, set())
                if isinstance(body, Mapping) and "name" in body:
                    labels[label].add(str(body["name"]))
        return labels

    def firewall_names(self, kind: str) -> set[str]:
        names = {
            str(body["name"])
            for source in self.sources
            for body in ((source.get("firewall") or {}).get(_FIREWALL_COLLECTIONS[kind]) or {}).values()
        }
        pattern = re.compile(rf"firewall\.{kind}\[([^\]]+)\]")
        return names | {match[1] for change in self.changes if (match := pattern.match(change.path))}


_FIREWALL_COLLECTIONS = {"alias": "aliases", "ipset": "ipsets"}


def _fail(selector: Selector, message: str) -> SelectionError:
    return SelectionError(f"--hcl {selector.text}: {message}")


def _prefix_matches(prefix: str) -> Predicate:
    return lambda path: path == prefix or path.startswith((f"{prefix}.", f"{prefix}["))


def _option_predicate(leaf: str) -> Predicate:
    """The changes that set ``leaf``: itself, or one that adds or removes the item or block it is part of."""
    return lambda path: path == leaf or leaf.startswith((f"{path}.", f"{path}["))


def _predicate(selector: Selector, context: _Context) -> Predicate:
    tokens = selector.tokens
    first = tokens[0]
    head = _PLURALS.get(first.text, first.text) if not first.literal else first.text
    if head in ITEM_COLLECTIONS:
        return _prefix_matches(_item_prefix(selector, head, context))
    if head == "firewall":
        return _firewall_predicate(selector, context)
    if head == "lxc":
        return _prefix_matches(_plain_path(selector, 3))
    if head in _BLOCKS:
        return _prefix_matches(_plain_path(selector, 2))
    if head in _SCALARS:
        return _prefix_matches(_plain_path(selector, 1))
    known = sorted({*_SCALARS, *_BLOCKS, *ITEM_COLLECTIONS, "firewall", "lxc"})
    raise _fail(selector, f"unknown option {first.text!r} (options: {', '.join(known)})")


def _plain_path(selector: Selector, depth: int) -> str:
    if len(selector.tokens) > depth:
        raise _fail(selector, f"too deep: at most {depth} part(s) are selectable here")
    return ".".join(token.text for token in selector.tokens)


def _item_prefix(selector: Selector, collection: str, context: _Context) -> str:
    tokens = selector.tokens
    if len(tokens) > 3:
        raise _fail(selector, "too deep: use [brackets] around a label that contains a dot")
    if len(tokens) == 1:
        return collection
    label = _item_label(selector, collection, tokens[1], context)
    prefix = f"{collection}[{label}]"
    return prefix if len(tokens) == 2 else f"{prefix}.{tokens[2].text}"


def _item_label(selector: Selector, collection: str, token: Token, context: _Context) -> str:
    """The label an item is selected by: its label, or (not in brackets) its ``name``."""
    labels = context.items(collection)
    if token.text in labels:
        return token.text
    if not token.literal:
        named = sorted(label for label, names in labels.items() if token.text in names)
        if len(named) == 1:
            return named[0]
        if len(named) > 1:
            raise _fail(selector, f"{token.text!r} is the name of several {collection}s ({', '.join(named)})")
    known = ", ".join(sorted(labels)) or "none"
    raise _fail(selector, f"there is no {collection} {token.text!r} (labels: {known})")


def _firewall_predicate(selector: Selector, context: _Context) -> Predicate:
    tokens = selector.tokens
    if len(tokens) == 1:
        return _prefix_matches("firewall")
    word = tokens[1].text if not tokens[1].literal else ""
    word = _PLURALS.get(word, word)
    if word in FIREWALL_OPTION_KEYS:
        return _prefix_matches(_plain_path(selector, 2))
    if word == "options":
        if len(tokens) > 2:
            raise _fail(selector, "too deep: firewall.options has no parts")
        return lambda path: path.removeprefix("firewall.") in FIREWALL_OPTION_KEYS and path.startswith("firewall.")
    if word == "rule":
        if len(tokens) == 2:
            return _prefix_matches("firewall.rule")
        if len(tokens) > 3 or not tokens[2].text.isdigit():
            raise _fail(selector, "a rule is selected by its number: firewall.rule[2]")
        return _prefix_matches(f"firewall.rule[{tokens[2].text}]")
    if word in ("alias", "ipset"):
        return _prefix_matches(_alias_or_ipset(selector, word, context))
    raise _fail(
        selector,
        f"unknown firewall part {tokens[1].text!r} (options, an option name, rule, alias, ipset)",
    )


def _alias_or_ipset(selector: Selector, kind: str, context: _Context) -> str:
    tokens = selector.tokens
    prefix = f"firewall.{kind}"
    if len(tokens) == 2:
        return prefix
    wanted = tokens[2].text.lower()  # Proxmox treats these names case-insensitively
    names = sorted(name for name in context.firewall_names(kind) if name.lower() == wanted)
    if not names:
        known = ", ".join(sorted(context.firewall_names(kind))) or "none"
        raise _fail(selector, f"there is no firewall {kind} {tokens[2].text!r} (known: {known})")
    prefix = f"{prefix}[{names[0]}]"
    rest = tokens[3:]
    if not rest:
        return prefix
    key = rest[0].text if not rest[0].literal else ""
    if kind == "alias" and len(rest) == 1 and key in ("cidr", "comment"):
        return f"{prefix}.{key}"
    if kind == "ipset" and len(rest) == 1 and key == "comment":
        return f"{prefix}.comment"
    if kind == "ipset" and key in ("entry", "entries") and len(rest) <= 2:
        # the plan names an entry by its canonical address: 192.0.2.2 is 192.0.2.2/32
        return f"{prefix}.entry" if len(rest) == 1 else f"{prefix}.entry[{canonical_cidr(rest[1].text)}]"
    raise _fail(selector, f"unknown part of a firewall {kind}: {'.'.join(token.text for token in rest)!r}")


# --- assignments: one option, its value and the part of the configuration it sets ----------

_REFUSED = {
    "vmid": "vmid names the CT the diff file is for: it cannot be assigned",
    "password": "a password is not given on the command line: set password_env or password_file in the file",
    "lxc": "raw LXC options cannot be assigned: change the file",
    "bootstrap": "bootstrap scripts cannot be assigned: change the file",
}
_LEAF_ALIAS_IPSET = re.compile(r"firewall\.(alias|ipset)\[[^\]]+\]\.[a-z_]+")


def _leaf_path(selector: Selector, context: _Context) -> str:
    """The one option an assignment sets, named as the changes of a plan name it (``network[net0].bridge``)."""
    tokens = selector.tokens
    first = tokens[0]
    head = _PLURALS.get(first.text, first.text) if not first.literal else first.text
    if head in _REFUSED and not first.literal:
        raise _fail(selector, _REFUSED[head])
    if head in ITEM_COLLECTIONS:
        if len(tokens) != 3:
            raise _fail(selector, "an assignment sets one option of one item, like network.net0.bridge=VALUE")
        return _item_prefix(selector, head, context)
    if head == "firewall":
        return _firewall_leaf(selector, context)
    if len(tokens) == 1 and head in _SCALARS:
        return head
    if len(tokens) == 2 and head in _BLOCKS:
        return f"{head}.{tokens[1].text}"
    if len(tokens) == 1 and head in _BLOCKS:
        raise _fail(selector, f"{head} is a block: assign one of its options, like {head}.{_example(head)}")
    known = sorted({*_SCALARS, *_BLOCKS, *ITEM_COLLECTIONS, "firewall"})
    raise _fail(selector, f"unknown option {first.text!r} (options: {', '.join(known)})")


def _example(block: str) -> str:
    return schema.names(option for option in schema.BLOCKS[block] if option.kind is not Kind.BLOCK)[0]


def _firewall_leaf(selector: Selector, context: _Context) -> str:
    tokens = selector.tokens
    if len(tokens) == 2 and not tokens[1].literal and tokens[1].text in FIREWALL_OPTION_KEYS:
        return f"firewall.{tokens[1].text}"
    if len(tokens) >= 3 and not tokens[1].literal and tokens[1].text in ("alias", "ipset"):
        leaf = _alias_or_ipset(selector, tokens[1].text, context)
        if _LEAF_ALIAS_IPSET.fullmatch(leaf):
            return leaf
    if len(tokens) > 1 and not tokens[1].literal and tokens[1].text in ("rule", "rules"):
        raise _fail(selector, "firewall rules cannot be assigned: change the file")
    raise _fail(
        selector,
        "an assignment sets one firewall option (firewall.policy_in=DROP) or one option of an alias or ipset "
        "(firewall.alias.lan.cidr=10.0.0.0/8)",
    )


def _leaf_kind(leaf: str, selector: Selector) -> Kind:
    """The kind of value an option of a configuration takes (``network[net0].bridge`` is text)."""
    if _LEAF_ALIAS_IPSET.fullmatch(leaf):
        return Kind.TEXT  # alias and ipset options are all text
    if match := _ITEM_PATH.fullmatch(leaf):
        return _option_kind(selector, schema.BLOCKS[match[1]], match[3])
    if match := _BLOCK_PATH.fullmatch(leaf):
        return _option_kind(selector, schema.BLOCKS[match[1]], match[2])
    return _option_kind(selector, schema.TOP_LEVEL, leaf)


def _option_kind(selector: Selector, options: Iterable[schema.Option], name: str) -> Kind:
    """The kind of an option that holds a value (``_leaf_path`` has refused blocks, items and sections)."""
    for option in options:
        if option.name == name:
            return option.kind
    raise _fail(selector, f"unknown option {name!r}")


def _typed(selector: Selector, kind: Kind, raw: str) -> Any:
    """The value an assignment gives an option of ``kind`` (lists and maps are written as JSON)."""
    if kind is Kind.TEXT:
        return raw
    if kind is Kind.BOOL:
        if raw in ("true", "false"):
            return raw == "true"
        raise _fail(selector, f"{raw!r} is not a boolean: true or false")
    if kind is Kind.INT:
        if _INT.fullmatch(raw):
            return int(raw)
        raise _fail(selector, f"{raw!r} is not a whole number")
    if kind is Kind.NUMBER:
        if _INT.fullmatch(raw):
            return int(raw)
        if _FLOAT.fullmatch(raw):
            return float(raw)
        raise _fail(selector, f"{raw!r} is not a number")
    if kind is Kind.LIST and not raw.startswith("["):
        return [raw]  # one name is written as a string, as in the file: a list of one
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise _fail(selector, f"{raw!r} is not JSON ({exc.msg})") from exc
    wanted, example = (list, '["a","b"]') if kind is Kind.LIST else (dict, '{"KEY":"value"}')
    if not isinstance(value, wanted):
        raise _fail(selector, f"a {'list' if wanted is list else 'map'} is written as JSON, like {example}")
    return value


def _patch(leaf: str, value: Any) -> dict[str, Any]:
    """The part of a configuration, in the file's shape, that sets the option ``leaf`` to ``value``."""
    if match := _ITEM_PATH.fullmatch(leaf):  # network[net0].bridge
        return {match[1]: [{match[2]: {match[3]: value}}]}
    if match := re.fullmatch(r"firewall\.(alias|ipset)\[([^\]]+)\]\.([a-z_]+)", leaf):
        return {"firewall": [{match[1]: [{match[2]: {match[3]: value}}]}]}
    if match := re.fullmatch(r"firewall\.([a-z_0-9]+)", leaf):
        return {"firewall": [{match[1]: value}]}
    if match := _BLOCK_PATH.fullmatch(leaf):  # memory.dedicated
        return {match[1]: [{match[2]: value}]}
    return {leaf: value}


# --- the wanted state without the changes that are left out -----------------------------------

_ITEM_PATH = re.compile(r"(network|mount_point|device)\[(.+?)\](?:\.([a-z_0-9]+))?")
_RULE_PATH = re.compile(r"firewall\.rule\[([0-9]+)\]")
_ALIAS_PATH = re.compile(r"firewall\.alias\[([^\]]+)\](?:\.([a-z_]+))?")
_IPSET_PATH = re.compile(r"firewall\.ipset\[([^\]]+)\](?:\.(comment)|\.entry\[(.+)\])?")
_OPTION_PATH = re.compile(r"firewall\.([a-z_0-9]+)")
_LXC_PATH = re.compile(r"lxc\.([a-z0-9_]+)\.([a-z0-9_]+)")
_BLOCK_PATH = re.compile(r"([a-z_]+)\.([a-z_0-9]+)")
_SCALAR_PATH = re.compile(r"[a-z_0-9]+")


def _nested(data: Any, keys: tuple[str, ...]) -> Any:
    for key in keys:
        data = data.get(key, {}) if isinstance(data, Mapping) else {}
    return data


def _ensure(data: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    for key in keys:
        data = data.setdefault(key, {})
    return data


def _restore_key(out: dict[str, Any], current: Mapping[str, Any], parents: tuple[str, ...], key: str) -> None:
    """Make ``out[parents...][key]`` what the live state has (or take it out if the live state has none)."""
    source = _nested(current, parents)
    if key in source:
        _ensure(out, parents)[key] = copy.deepcopy(source[key])
    else:
        _nested(out, parents).pop(key, None)


def _restore_entry(out: dict[str, Any], current: Mapping[str, Any], name: str, cidr: str) -> None:
    key = name.lower()
    item = (out.get("firewall") or {}).get("ipsets", {}).get(key)
    if item is None:
        return
    live = _nested(current, ("firewall", "ipsets", key)).get("entries", [])
    entries = [entry for entry in item.get("entries", []) if entry["cidr"] != cidr]
    entries += [copy.deepcopy(entry) for entry in live if entry["cidr"] == cidr]
    item["entries"] = sorted(entries, key=lambda entry: entry["cidr"])


def _restore_rules(out: dict[str, Any], current: Mapping[str, Any], indices: set[int]) -> None:
    """Rules are positional: a left-out rule is the live rule at its place (or none, past the end)."""
    firewall = out.setdefault("firewall", {})
    wanted = firewall.get("rules", [])
    live = _nested(current, ("firewall", "rules")) or []
    merged: list[Any] = []
    gap: int | None = None
    for index in range(max(len(wanted), len(live))):
        source = live if index in indices else wanted
        if index >= len(source):
            gap = index if gap is None else gap
            continue
        if gap is not None:
            raise SelectionError(
                f"--hcl: firewall rules are positional: select rule[{gap}] as well to apply rule[{index}]"
            )
        merged.append(copy.deepcopy(source[index]))
    firewall["rules"] = merged


def restore(wanted: Mapping[str, Any], current: Mapping[str, Any], left_out: list[Change]) -> dict[str, Any]:
    """``wanted`` as it would be if the left-out changes were not wanted: those values are the live ones again."""
    out = copy.deepcopy(dict(wanted))
    rules: set[int] = set()
    for change in left_out:
        path = change.path
        if match := _ITEM_PATH.fullmatch(path):
            collection, label, key = ITEM_COLLECTIONS[match[1]], match[2], match[3]
            if key is None:
                _restore_key(out, current, (collection,), label)
            else:
                _restore_key(out, current, (collection, label), key)
        elif match := _RULE_PATH.fullmatch(path):
            rules.add(int(match[1]))
        elif match := _ALIAS_PATH.fullmatch(path):
            name = match[1].lower()
            if match[2] is None:
                _restore_key(out, current, ("firewall", "aliases"), name)
            else:
                _restore_key(out, current, ("firewall", "aliases", name), match[2])
        elif match := _IPSET_PATH.fullmatch(path):
            name = match[1].lower()
            if match[3] is not None:
                _restore_entry(out, current, name, match[3])
            elif match[2] is not None:
                _restore_key(out, current, ("firewall", "ipsets", name), "comment")
            else:
                _restore_key(out, current, ("firewall", "ipsets"), name)
        elif match := _OPTION_PATH.fullmatch(path):
            _restore_key(out, current, ("firewall", "options"), match[1])
        elif match := _LXC_PATH.fullmatch(path):
            _restore_key(out, current, ("lxc", match[1]), match[2])
        elif match := _BLOCK_PATH.fullmatch(path):
            _restore_key(out, current, (match[1],), match[2])
        else:  # a scalar option
            _restore_key(out, current, (), path)
    if rules:
        _restore_rules(out, current, rules)
    return out
