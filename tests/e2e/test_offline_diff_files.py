"""Diff files that are not diff files, that another version made, or that are damaged: ``ct diff`` reads them offline
(the plan key is needed only for a signature, and these fail before it). Nothing is sent (see AGENTS.md).
"""

import hashlib
import struct

import msgpack
import pytest

from proxmox import cli
from proxmox.planfile import MAGIC, PLAN_VERSION, format_tag

HEADER = struct.Struct(">H32s32s")  # version, SHA-256 of the payload, signature


def framed(payload: bytes, *, digest: bytes | None = None) -> bytes:
    """A diff file of the current version around ``payload``; the digest is right unless one is given."""
    digest = hashlib.sha256(payload).digest() if digest is None else digest
    return MAGIC + HEADER.pack(PLAN_VERSION, digest, bytes(32)) + payload


@pytest.mark.parametrize(
    ("data", "trust", "message"),
    [
        (b"junk", False, "error: not a diff file"),
        (MAGIC, False, "error: not a diff file"),
        (MAGIC + struct.pack(">H", PLAN_VERSION - 1), False, "made by an older proxmox-cli"),
        (MAGIC + struct.pack(">H", PLAN_VERSION + 1), False, "upgrade this tool to apply it"),
        (MAGIC + struct.pack(">H", PLAN_VERSION), False, "the diff file is damaged (truncated)"),
        (framed(b"payload", digest=bytes(32)), False, "the diff file is damaged (checksum mismatch)"),
        (framed(b"\xc1"), True, "the diff file is damaged:"),  # not msgpack at all
        (framed(msgpack.packb([1])), True, "its payload is not a mapping"),
        (framed(msgpack.packb({"format": "other"})), True, "made by another version of proxmox-cli"),
        (framed(msgpack.packb({"format": format_tag()})), True, "the diff file is damaged: 'version'"),
    ],
)
def test_a_diff_file_that_cannot_be_read_is_named_by_its_damage(tmp_path, capsys, data, trust, message):
    path = tmp_path / "plan.bin"
    path.write_bytes(data)
    args = ["ct", "diff", str(path), *(["--trust-plan"] if trust else [])]

    assert cli.main(args) == 1
    assert message in capsys.readouterr().err
