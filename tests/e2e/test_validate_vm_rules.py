"""The rules of a VM definition, through ``vm validate`` (offline: no node is needed, so these run wherever the
end-to-end tests run; see AGENTS.md).

The cases are the tables of ``tests/test_vm_validation.py``: the same invalid values, the same messages, but through
the command that a user runs, so the reporting of the rules is covered by the end-to-end run as well.
"""

import re

import pytest

from proxmox import cli
from test_vm_validation import BLOCK_RULES, DISK_RULES, NETWORK_RULES, TOP_LEVEL_RULES
from vm_helpers import MINIMAL


def validate(tmp_path, capsys, text: str, message: str) -> None:
    path = tmp_path / "vm.hcl"
    path.write_text(text, encoding="utf-8")

    assert cli.main(["vm", "validate", str(path)]) == 1
    # the tables are regular expressions (as the unit tests match them): "." stands for the quotes of a repr
    assert re.search(message, capsys.readouterr().err)


@pytest.mark.parametrize(("line", "message"), TOP_LEVEL_RULES)
def test_a_top_level_value_that_breaks_a_rule_is_named(tmp_path, capsys, line, message):
    # a `name` line replaces the one MINIMAL has: a second one would be refused first, as a duplicate
    base = "" if line.startswith("name") else MINIMAL
    validate(tmp_path, capsys, base + line + "\n", message)


@pytest.mark.parametrize(("block", "message"), BLOCK_RULES)
def test_a_block_that_breaks_a_rule_is_named(tmp_path, capsys, block, message):
    validate(tmp_path, capsys, MINIMAL + block + "\n", message)


@pytest.mark.parametrize(("disk", "message"), DISK_RULES)
def test_a_disk_that_breaks_a_rule_is_named(tmp_path, capsys, disk, message):
    validate(tmp_path, capsys, MINIMAL + disk + "\n", message)


@pytest.mark.parametrize(("network", "message"), NETWORK_RULES)
def test_a_network_that_breaks_a_rule_is_named(tmp_path, capsys, network, message):
    validate(tmp_path, capsys, MINIMAL + network + "\n", message)
