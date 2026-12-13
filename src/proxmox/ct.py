"""Loading of container (CT) definitions written in HCL2."""

import copy
import hashlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypeGuard

lazy import hcl2
lazy from hcl2.utils import SerializationOptions
lazy from lark import Token, Tree
lazy from lark.exceptions import LarkError

from proxmox import schema
from proxmox.config import ConfigError
from proxmox.ct_validation import validate_ct_config


def _hcl_options() -> SerializationOptions:
    """How python-hcl2 returns a file (built when a file is parsed: the parser is imported lazily)."""
    return SerializationOptions(strip_string_quotes=True, with_comments=False, with_meta=False, preserve_heredocs=False)


_BLOCK_MARKER = "__is_block__"
# Limits on what a definition may be (a definition is a few KiB; the samples are the largest real examples):
MAX_CONFIG_BYTES = 1024 * 1024  # one file, read before it is parsed
MAX_CONFIG_VALUES = 10_000  # list items and map entries in one file, after it is parsed
MAX_INCLUDE_DEPTH = 16  # includes inside includes, one after the other
MAX_INCLUDED_FILES = 64  # distinct files read for one configuration


def load_ct_config(path: Path) -> dict[str, Any]:
    """Parse and validate an HCL2 CT definition file into plain Python data.

    String values have their quotes removed and heredocs become plain strings.
    Comments and python-hcl2 block markers are dropped. ``includes = ["file.hcl", ...]`` pulls in
    other files first (like C's ``#include``, see ``merge_configs``); the result is validated as
    a whole, so an included file may be a partial config. See ``proxmox.ct_validation`` for the
    checks applied to the result.

    An include is relative to the file that names it, or absolute (used as it is); nothing else is searched.
    The files are limited in size and number (see ``MAX_CONFIG_BYTES`` and the other limits).

    Raises:
        ConfigError: if a file cannot be read, is too large, is not valid HCL2, includes itself or
            goes past a limit, or the merged config fails validation.
    """
    return load_ct_config_with_digest(path)[0]


def load_ct_config_with_digest(path: Path) -> tuple[dict[str, Any], str]:
    """``load_ct_config`` and ``config_digest`` of the same bytes: every file is read once.

    So a file that is edited meanwhile cannot give a plan whose digest is not its content's.
    """
    return load_config_with_digest(path, validate_ct_config, _BLOCKS)


def load_config_with_digest(
    path: Path, validate: Callable[[Mapping[str, Any]], None], blocks: dict[str, tuple[str, dict[str, Any]]]
) -> tuple[dict[str, Any], str]:
    """The merged config of ``path`` (its blocks merge as ``blocks`` says), checked by ``validate``, and its digest.

    The loading every kind of guest shares: only the blocks and the validation differ.
    """
    loader = _Loader(blocks)
    data = loader.load(path)
    try:
        validate(data)
    except ConfigError as exc:
        raise ConfigError(f"invalid config {path}: {exc}") from exc
    return data, _digest(loader.files)


def config_digest(path: Path) -> str:
    """SHA-256 (hex) of a config file and, if it includes others, of all the files it includes.

    For a file without ``includes`` this is the SHA-256 of the file's bytes, so a plan notices
    when any of the files behind its configuration changed.
    """
    loader = _Loader(_BLOCKS)
    loader.load(path)
    return _digest(loader.files)


def _digest(files: dict[Path, bytes]) -> str:
    if len(files) == 1:
        return hashlib.sha256(next(iter(files.values()))).hexdigest()
    digest = hashlib.sha256()
    for file, content in files.items():
        digest.update(str(file).encode("utf-8") + b"\0" + content + b"\0")
    return digest.hexdigest()


def load_with_includes(path: Path) -> tuple[dict[str, Any], list[Path]]:
    """The merged (not yet validated) config of ``path`` and every file that went into it.

    The files are listed in the order they were read: included files first, ``path`` last.
    """
    loader = _Loader(_BLOCKS)
    data = loader.load(path)
    return data, list(loader.files)


class _Loader:
    """Reads a top-level file and the files it includes, each once: ``files`` gets their bytes, in order.

    Includes are relative to the including file or absolute, and may name any file, at most
    ``MAX_INCLUDE_DEPTH`` levels deep, with at most ``MAX_INCLUDED_FILES`` files in all. A file that was
    loaded before is not read again: its merged result is reused.
    """

    def __init__(self, blocks: dict[str, Any]) -> None:
        self.blocks = blocks
        self.files: dict[Path, bytes] = {}
        self.loaded: dict[Path, dict[str, Any]] = {}

    def load(self, path: Path) -> dict[str, Any]:
        """The merged config of the top-level file ``path``."""
        return self._load(path, ())

    def _load(self, path: Path, stack: tuple[Path, ...]) -> dict[str, Any]:
        resolved = path.resolve()
        if resolved in stack:
            chain = " -> ".join(str(item) for item in (*stack, resolved))
            raise ConfigError(f"include loop: {chain}")
        if resolved in self.loaded:
            return self.loaded[resolved]
        if len(stack) >= MAX_INCLUDE_DEPTH:
            raise ConfigError(f"includes nest more than {MAX_INCLUDE_DEPTH} levels deep (at {path})")
        if resolved not in self.files and len(self.files) + len(stack) >= MAX_INCLUDED_FILES:
            raise ConfigError(f"more than {MAX_INCLUDED_FILES} files would be read for one configuration")
        content = _read(path)
        data = _parse(path, content)

        includes = data.pop("includes", [])
        if not isinstance(includes, list) or not all(isinstance(item, str) and item for item in includes):
            raise ConfigError(f'invalid config {path}: includes must be a list of file names: includes = ["a.hcl"]')

        merged: dict[str, Any] = {}
        for name in includes:
            target = self._include_target(path, name)
            merged = _merge(merged, self._load(target, (*stack, resolved)), self.blocks)
        self.files.setdefault(resolved, content)
        result = _merge(merged, data, self.blocks)
        self.loaded[resolved] = result
        return result

    def _include_target(self, path: Path, name: str) -> Path:
        """The file an ``includes`` entry names: relative to the including file, or absolute."""
        target = (path.parent / name).resolve()  # an absolute name replaces the directory
        if not target.is_file():
            raise ConfigError(f"cannot read config file {target}: not found (included from {path})")
        return target


def _read(path: Path) -> bytes:
    """The bytes of a config file, at most ``MAX_CONFIG_BYTES`` + 1 of them read (a larger file is refused)."""
    try:
        with path.open("rb") as handle:
            content = handle.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config file {path}: {exc.strerror or exc}") from exc
    if len(content) > MAX_CONFIG_BYTES:
        raise ConfigError(f"config file {path} is larger than {MAX_CONFIG_BYTES} bytes")
    return content


def _position(exc: LarkError) -> str:
    """Where a syntax error is. The token's text is left out: it may be a secret (a file that is no definition)."""
    line, column = getattr(exc, "line", None), getattr(exc, "column", None)
    if isinstance(line, int) and isinstance(column, int):
        return f"syntax error at line {line}, column {column}"
    return "syntax error"


def _count_values(data: Any) -> int:
    """The list items and map entries of parsed data, counted without recursion (a deep nesting is refused later)."""
    total, pending = 0, [data]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            total += len(node)
            pending.extend(node.values())
        elif isinstance(node, list):
            total += len(node)
            pending.extend(node)
    return total


def _refuse_repeated_attributes(tree: Any, path: Path) -> None:
    """HCL allows an attribute once per body; a repeated one would silently keep its last value, so it is an error.

    Checked on the parse tree, where each attribute still has its line (``hcl2`` returns a dict that has lost it).
    """
    for body in tree.find_data("body"):
        seen: dict[str, int] = {}
        for attribute in body.children:
            if not (isinstance(attribute, Tree) and attribute.data == "attribute"):
                continue
            name = next(attribute.scan_values(lambda value: isinstance(value, Token)))
            if str(name) in seen:
                raise ConfigError(
                    f"invalid HCL2 in {path}: {name} is set twice (lines {seen[str(name)]} and {name.line}); "
                    "keep one of them"
                )
            seen[str(name)] = name.line


def _parse(path: Path, content: bytes) -> dict[str, Any]:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"invalid HCL2 in {path}: the file is not UTF-8 text") from exc
    try:
        tree = hcl2.parses_to_tree(text)
        _refuse_repeated_attributes(tree, path)
        data = hcl2.serialize(hcl2.transform(tree), serialization_options=_hcl_options())
    except LarkError as exc:
        raise ConfigError(f"invalid HCL2 in {path}: {_position(exc)}") from exc
    except RecursionError as exc:  # a value nested deeper than the parser can follow
        raise ConfigError(f"invalid HCL2 in {path}: nested too deeply to be read") from exc
    if _count_values(data) > MAX_CONFIG_VALUES:
        raise ConfigError(f"config file {path} has more than {MAX_CONFIG_VALUES} values")
    return _drop_block_markers(data)


# How the blocks of a config merge: ``single`` (at most one: the bodies are merged, key by key),
# ``labelled`` (``name "label" {}``: blocks with the same label are merged, others are added) and
# ``repeated`` (every block counts: the later ones are appended). The inner dict names the blocks
# inside such a block, and, with ``accumulate``, the lists inside it whose items are added up (lists of
# strings, such as the ``*_prepend`` / ``*_append`` scripts of ``bootstrap``). Everything else (attributes,
# other lists, maps) is replaced by the later file.
_BLOCKS: dict[str, tuple[str, dict[str, Any]]] = {
    "features": ("single", {}),
    "cpu": ("single", {}),
    "memory": ("single", {}),
    "startup": ("single", {}),
    "rootfs": ("single", {}),
    "dns": ("single", {}),
    "bootstrap": (
        "single",
        {
            "internet": ("single", {}),
            **{name: ("accumulate", {}) for name in schema.BOOTSTRAP_EXTRA},
        },
    ),
    "lxc": ("single", {"cgroup2": ("single", {})}),
    "mount_point": ("labelled", {}),
    "device": ("labelled", {}),
    "network": ("labelled", {}),
    "firewall": (
        "single",
        {
            "rule": ("repeated", {}),
            "alias": ("labelled", {}),
            "ipset": ("labelled", {"entry": ("repeated", {})}),
        },
    ),
}


def merge_configs(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    """``over`` on top of ``base`` (both parsed, not validated): what the later file says wins.

    Attributes are replaced. Blocks are merged as described at ``_BLOCKS``: a block in ``over``
    changes only the keys it sets, so ``cpu { cores = 2 }`` keeps the other ``cpu`` options of
    ``base``. Neither argument is modified.
    """
    return _merge(base, over, _BLOCKS)


def _merge(base: dict[str, Any], over: dict[str, Any], blocks: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, original in over.items():
        value = copy.deepcopy(original)
        kind, inner = blocks.get(key, (None, {}))
        current = result.get(key)
        if kind == "accumulate" and isinstance(current, list) and isinstance(value, list):
            result[key] = current + value
        elif kind is None or not _is_block_list(current) or not _is_block_list(value):
            result[key] = value  # an attribute, or something validation will complain about
        elif kind == "single":
            if len(current) == 1 and len(value) == 1:
                result[key] = [_merge(current[0], value[0], inner)]
            else:
                result[key] = value  # more than one block: validation reports it
        elif kind == "repeated":
            result[key] = current + value
        else:
            result[key] = _merge_labelled(current, value, inner)
    return result


def _merge_labelled(current: list[dict], over: list[dict], inner: dict[str, Any]) -> list[dict]:
    merged = list(current)
    for block in over:
        if len(block) != 1:  # not a labelled block: validation reports it
            merged.append(block)
            continue
        ((label, body),) = block.items()
        position = next((i for i, item in enumerate(merged) if label in item), None)
        if position is None or not isinstance(body, dict):
            merged.append(block)
        elif isinstance(merged[position][label], dict):
            merged[position] = {label: _merge(merged[position][label], body, inner)}
        else:
            merged[position] = block
    return merged


def _is_block_list(value: Any) -> TypeGuard[list[dict[str, Any]]]:
    return isinstance(value, list) and all(isinstance(item, dict) for item in value) and bool(value)


def _drop_block_markers(node: Any) -> Any:
    if isinstance(node, dict):
        return {key: _drop_block_markers(value) for key, value in node.items() if key != _BLOCK_MARKER}
    if isinstance(node, list):
        return [_drop_block_markers(item) for item in node]
    return node
