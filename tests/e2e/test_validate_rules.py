"""The value rules of a definition and the scalar styles of bootstrap variables, through ``ct validate`` (offline:
no node is needed, so these run wherever the end-to-end tests run; see AGENTS.md).

Each case is one invalid value and the message it gets, or one operator and the text it is read as.
"""

from pathlib import Path

import pytest

from proxmox import cli

MINIMAL = (Path(__file__).resolve().parents[1] / "ct" / "minimal.hcl").read_text(encoding="utf-8")

RULES = [
    ('description = "' + "x" * 9000 + '"', "description must be at most 8192 characters"),
    ("tty = 99", "tty must be an integer between 0 and 6"),
    ('environment = { "bad name" = "x" }', "variable names must be letters, digits or '_'"),
    ('environment = { LANG = "a\\nb" }', "without control characters"),
    ('password = "x"', "password must be at least 5 characters long"),
    ('password = "change-me-1"\npassword_env = "PW"', "set only one of password, password_env"),
    ('password_file = "pw.txt"', "password_file must be an absolute path"),
    ('password_env = "bad name"', "password_env must be an environment variable name"),
    ('ssh_public_keys = ["not a key"]', "ssh_public_keys entries must be single-line OpenSSH public keys"),
    ('ostemplate = "-"', "ostemplate must be a template volume"),
    ('ostemplate = "local:backup/vzdump-lxc-1.tar.zst"', "ostemplate must be a template volume"),
    ('ostemplate = "/tmp/x.txt"', "ostemplate must be a template volume"),
    ('devices = ["dev/fuse"]', "expected a path like /dev/net/tun"),
    ('dns {\n  servers = ["not-an-ip"]\n}', "invalid IPv4 or IPv6 address 'not-an-ip'"),
    ("cpu {\n  cores = 1\n}\ncpu {\n  cores = 2\n}", "only one cpu block is allowed"),
    ('network {\n  bridge = "vmbr0"\n}', 'network must be a labelled block: network "label"'),
    ('network "net0" {\n  bridge = "vmbr0"\n}\nnetwork "net0" {\n  bridge = "vmbr0"\n}', 'duplicate network "net0"'),
    ('mount_point "srv" {\n  storage = "local-lvm"\n  size = "1G"\n}', "label must be an absolute path such as /srv"),
    (
        'firewall {\n  rule {\n    type = "sideways"\n    action = "ACCEPT"\n  }\n}',
        "type must be one of group, in, out",
    ),
    (
        'firewall {\n  alias "lan" {\n    cidr = "192.0.2.0/24"\n    comment = "a\\nb"\n  }\n}',
        "comment must not contain a line break",
    ),
    ("bootstrap {\n  internet {\n    timeout = 99999\n  }\n}", "timeout must be an integer between 0 and 86400"),
    ('lxc {\n  cgroup2 {\n    devices_allow = ["nonsense"]\n  }\n}', "rule must be a device rule like"),
    ('startup {\n  order = "first"\n}', "startup: order must be an integer at least 0"),
]


@pytest.mark.parametrize(("block", "message"), RULES)
def test_a_value_that_breaks_a_rule_is_rejected_with_its_message(tmp_path, capsys, block, message):
    path = tmp_path / "rule.hcl"
    # a rule about ostemplate replaces the line MINIMAL has: a second one is a duplicate, refused first (H4)
    base = "".join(line for line in MINIMAL.splitlines(keepends=True) if not line.startswith("ostemplate"))
    path.write_text(base + "\n" + block + "\n", encoding="utf-8")

    assert cli.main(["ct", "validate", str(path)]) == 1
    assert message in capsys.readouterr().err


# A bootstrap variable in a script: ``{{ TEXT <operator> }}`` reads its value in that YAML scalar style.
# (value as HCL, operator, the status and, if it fails, the message)
SCALAR_STYLES = [
    ('"a\\nb\\n"', "|", 0, None),  # literal block
    ('"a\\nb\\n"', "|-", 0, None),  # literal, strip
    ('"a\\nb\\n"', "|+", 0, None),  # literal, keep
    ('"a\\nb\\n"', ">", 0, None),  # folded block
    ('"a\\nb\\n"', ">-", 0, None),
    ('"a\\nb\\n"', ">+", 0, None),
    ('"a\\nb\\n"', "|2", 1, "indented less than the indentation indicator"),
    ('"a\\nb\\n"', ">2+", 1, "indented less than the indentation indicator"),
    ('"a\\nb\\n"', "|0", 1, "is not a block scalar header"),
    ('"  lead\\n\\n  x"', "|2", 0, None),  # the indentation indicator removes two spaces
    ('"  lead\\n\\n  x"', ">2+", 0, None),
    ('"  lead\\n\\n  x"', "|9", 1, "indented less than the indentation indicator"),
    ('"a b  "', "plain", 0, None),  # plain: the surrounding spaces go
    ('"a b  "', "'", 0, None),  # single-quoted
    ('"a b  "', "'-", 0, None),
    ("\"it''s\"", "'", 0, None),
    ('"tab\\there"', '\\"', 0, None),  # double-quoted, with escapes
    ('"tab\\there"', '\\"+', 0, None),
    ('"\\x41\\u00e9\\U0001F600"', '\\"', 0, None),
    ('"back\\\\\\nslash"', '\\"', 0, None),  # a backslash at the end of a line joins the next one
    ('"bad\\qesc"', '\\"', 1, "unknown escape"),
    ('"nul\\u0000"', "|", 1, "must be a string, number or boolean"),
]


@pytest.mark.parametrize(("value", "operator", "status", "message"), SCALAR_STYLES)
def test_a_bootstrap_variable_is_read_in_its_scalar_style(tmp_path, capsys, value, operator, status, message):
    script = '"echo {{ TEXT ' + operator + ' }}"'
    block = f"bootstrap {{\n  variables = {{ TEXT = {value} }}\n  boot = [{script}]\n}}\n"
    path = tmp_path / "scalar.hcl"
    path.write_text(MINIMAL + "\n" + block, encoding="utf-8")

    assert cli.main(["ct", "validate", str(path)]) == status
    if message:
        assert message in capsys.readouterr().err
