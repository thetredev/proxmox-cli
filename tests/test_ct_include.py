import copy
import hashlib
import json
import re
from pathlib import Path

import pytest
from lark.exceptions import LarkError

from proxmox import cli, ct
from proxmox.config import ConfigError
from proxmox.ct import config_digest, load_ct_config, load_ct_config_with_digest, load_with_includes, merge_configs
from proxmox.ct_model import canonicalize
from proxmox.workflow import _changed_since

TEMPLATE = """\
ostype        = "centos"
ostemplate    = "local:vztmpl/almalinux-10-default_20250930_amd64.tar.xz"
architecture  = "amd64"
unprivileged  = true
tags          = ["base"]

features {
  nesting = true
}

cpu {
  cores = 1
}

memory {
  dedicated = 512
  swap      = 128
}

rootfs {
  storage = "ct"
  size    = "8G"
}

mount_point "/srv" {
  storage = "ct"
  size    = "1G"
}

network "net0" {
  name   = "eth0"
  bridge = "vmbr0"
  ip6    = "auto"
}

network "net1" {
  name   = "eth1"
  bridge = "vmbr1"
  ip6    = "dhcp"
}

firewall {
  enable = true

  rule {
    type   = "in"
    action = "ACCEPT"
    iface  = "net1"
    macro  = "SSH"
  }

  alias "lan" {
    cidr    = "192.0.2.0/24"
    comment = "from the template"
  }
}
"""


@pytest.fixture
def write(tmp_path):
    def write(name, text):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    return write


def test_the_example_of_the_todo(write):
    write("template.hcl", TEMPLATE)
    main = write("almalinux.hcl", 'includes = ["template.hcl"]\n\nhostname = "management"\n')

    config = load_ct_config(main)

    assert config["hostname"] == "management"
    assert config["ostype"] == "centos"
    assert config["cpu"] == [{"cores": 1}]
    assert "include" not in config
    assert canonicalize(config)["networks"]["net1"]["ip6"] == "dhcp"


def test_a_template_alone_is_not_a_complete_config_but_the_merge_is(write):
    template = write("template.hcl", 'ostype = "centos"\nunprivileged = true\n')
    main = write("a.hcl", 'includes = ["template.hcl"]\nostemplate = "local:vztmpl/x.tar.xz"\nhostname = "a"\n')
    assert load_ct_config(template)["ostype"] == "centos"  # nothing requires a hostname when loading
    assert load_ct_config(main)["unprivileged"] is True


def test_the_including_file_wins_and_later_includes_win_over_earlier_ones(write):
    write("one.hcl", 'hostname = "one"\ntimezone = "UTC"\nvmid = 111\n')
    write("two.hcl", 'hostname = "two"\ntimezone = "Europe/Berlin"\n')
    main = write("main.hcl", 'includes = ["one.hcl", "two.hcl"]\nhostname = "main"\n')

    config = load_ct_config(main)

    assert config["hostname"] == "main"
    assert config["timezone"] == "Europe/Berlin"
    assert config["vmid"] == 111


def test_lists_and_maps_are_replaced_not_merged(write):
    write("t.hcl", 'tags = ["a", "b"]\nenvironment = { A = "1", B = "2" }\n')
    main = write("m.hcl", 'includes = ["t.hcl"]\ntags = ["c"]\nenvironment = { C = "3" }\nhostname = "x"\n')

    config = load_ct_config(main)

    assert config["tags"] == ["c"]
    assert config["environment"] == {"C": "3"}


def test_single_blocks_are_merged_key_by_key(write):
    write("t.hcl", TEMPLATE)
    main = write(
        "m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\ncpu {\n  cores = 4\n  limit = 2\n}\nmemory {\n  swap = 0\n}\n'
    )

    config = load_ct_config(main)

    assert config["cpu"] == [{"cores": 4, "limit": 2}]
    assert config["memory"] == [{"dedicated": 512, "swap": 0}]
    assert config["features"] == [{"nesting": True}]


def test_labelled_blocks_are_merged_by_label_and_added_otherwise(write):
    write("t.hcl", TEMPLATE)
    main = write(
        "m.hcl",
        'includes = ["t.hcl"]\nhostname = "x"\n'
        'network "net1" {\n  ip6 = "auto"\n}\n'
        'network "net2" {\n  name = "eth2"\n  bridge = "vmbr2"\n}\n'
        'mount_point "/data" {\n  storage = "ct"\n  size = "2G"\n}\n',
    )

    networks = canonicalize(load_ct_config(main))["networks"]

    assert list(networks) == ["net0", "net1", "net2"]
    assert networks["net1"]["bridge"] == "vmbr1" and networks["net1"]["ip6"] == "auto"
    assert list(canonicalize(load_ct_config(main))["mount_points"]) == ["/srv", "/data"]


def test_firewall_rules_are_appended_and_aliases_merged(write):
    write("t.hcl", TEMPLATE)
    main = write(
        "m.hcl",
        'includes = ["t.hcl"]\nhostname = "x"\n'
        "firewall {\n  radv = false\n"
        '  rule {\n    type = "in"\n    action = "DROP"\n    iface = "net0"\n    proto = "tcp"\n    dport = "25"\n  }\n'
        '  alias "lan" {\n    cidr = "198.51.100.0/24"\n  }\n'
        '  alias "wan" {\n    cidr = "203.0.113.0/24"\n  }\n}\n',
    )

    firewall = load_ct_config(main)["firewall"][0]

    assert firewall["enable"] is True and firewall["radv"] is False
    assert [rule["action"] for rule in firewall["rule"]] == ["ACCEPT", "DROP"]  # the template's first
    assert firewall["alias"] == [
        {"lan": {"cidr": "198.51.100.0/24", "comment": "from the template"}},
        {"wan": {"cidr": "203.0.113.0/24"}},
    ]


def test_ipset_entries_and_lxc_blocks(write):
    write(
        "t.hcl",
        'hostname = "x"\n'
        'firewall {\n  ipset "trusted" {\n    comment = "t"\n    entry {\n      cidr = "192.0.2.1"\n    }\n  }\n}\n'
        'lxc {\n  cgroup2 {\n    devices_allow = ["c 10:200 rwm"]\n  }\n}\n',
    )
    main = write(
        "m.hcl",
        'includes = ["t.hcl"]\n'
        'firewall {\n  ipset "trusted" {\n    entry {\n      cidr = "192.0.2.2"\n    }\n  }\n}\n'
        'lxc {\n  cgroup2 {\n    devices_deny = ["b *:* m"]\n  }\n}\n',
    )

    config = load_ct_config(main)

    (ipset,) = config["firewall"][0]["ipset"]
    assert ipset["trusted"]["comment"] == "t"
    assert [entry["cidr"] for entry in ipset["trusted"]["entry"]] == ["192.0.2.1", "192.0.2.2"]
    assert config["lxc"][0]["cgroup2"] == [{"devices_allow": ["c 10:200 rwm"], "devices_deny": ["b *:* m"]}]


def test_includes_nest_and_are_relative_to_the_including_file(write):
    write("shared/base.hcl", 'ostype = "centos"\n')
    write("shared/web.hcl", 'includes = ["base.hcl"]\ntimezone = "UTC"\n')
    main = write("web.hcl", 'includes = ["shared/web.hcl"]\nhostname = "web"\n')

    config = load_ct_config(main)

    assert (config["ostype"], config["timezone"], config["hostname"]) == ("centos", "UTC", "web")


def test_a_parent_directory_and_a_symbolic_link_are_followed_like_any_other_path(write, tmp_path):
    base = write("common/base.hcl", 'ostype = "debian"\n')
    write("cts/placeholder.hcl", "")
    (tmp_path / "cts" / "link.hcl").symlink_to(base)

    up = write("cts/a.hcl", 'includes = ["../common/base.hcl"]\nhostname = "x"\n')
    linked = write("cts/b.hcl", 'includes = ["link.hcl"]\nhostname = "x"\n')

    assert load_ct_config(up)["ostype"] == "debian"
    assert load_ct_config(linked)["ostype"] == "debian"


def test_an_absolute_path_is_read_from_where_it_is(write, tmp_path):
    base = write("system/shared.hcl", 'ostype = "debian"\n')
    main = write("cts/m.hcl", f'includes = ["{base}"]\nhostname = "x"\n')

    assert load_ct_config(main)["ostype"] == "debian"


def test_a_relative_name_is_relative_to_the_file_that_names_it_not_to_the_top_level_file(write):
    write("cts/sub/base.hcl", 'ostype = "debian"\n')
    write("cts/sub/middle.hcl", 'includes = ["base.hcl"]\n')
    main = write("cts/web.hcl", 'includes = ["sub/middle.hcl"]\nhostname = "x"\n')

    assert load_ct_config(main)["ostype"] == "debian"


def test_a_missing_absolute_include_is_an_error(write, tmp_path):
    main = write("m.hcl", f'includes = ["{tmp_path / "nowhere.hcl"}"]\n')
    with pytest.raises(ConfigError, match="not found"):
        load_ct_config(main)


def test_the_top_level_file_may_be_anywhere(write, tmp_path):
    main = write("elsewhere/m.hcl", 'ostype = "debian"\nhostname = "x"\n')
    assert load_ct_config(main)["ostype"] == "debian"


def test_the_same_file_included_twice_is_not_a_loop(write):
    write("base.hcl", 'ostype = "centos"\n')
    write("a.hcl", 'includes = ["base.hcl"]\ntimezone = "UTC"\n')
    write("b.hcl", 'includes = ["base.hcl"]\ntags = ["b"]\n')
    main = write("m.hcl", 'includes = ["a.hcl", "b.hcl"]\nhostname = "x"\n')

    config, files = load_with_includes(main)

    assert config["tags"] == ["b"]
    assert [file.name for file in files] == ["base.hcl", "a.hcl", "b.hcl", "m.hcl"]  # each once


@pytest.mark.parametrize(
    "files",
    [
        {"m.hcl": 'includes = ["m.hcl"]\n'},
        {"m.hcl": 'includes = ["a.hcl"]\n', "a.hcl": 'includes = ["b.hcl"]\n', "b.hcl": 'includes = ["a.hcl"]\n'},
    ],
)
def test_an_include_loop_is_an_error(write, files):
    paths = [write(name, text) for name, text in files.items()]
    with pytest.raises(ConfigError, match=r"include loop: .*m\.hcl|include loop: .*a\.hcl -> .*b\.hcl -> .*a\.hcl"):
        load_ct_config(paths[0])


def test_a_missing_include_names_both_files(write, tmp_path):
    main = write("m.hcl", 'includes = ["nope.hcl"]\n')
    with pytest.raises(ConfigError, match=r"cannot read config file") as error:
        load_ct_config(main)
    assert f"cannot read config file {tmp_path / 'nope.hcl'}: not found (included from {main})" == str(error.value)


@pytest.mark.parametrize("value", ['"a.hcl"', "[1]", '[""]', "{ a = 1 }"])
def test_include_must_be_a_list_of_file_names(write, value):
    main = write("m.hcl", f"includes = {value}\n")
    with pytest.raises(ConfigError, match="includes must be a list of file names"):
        load_ct_config(main)


def test_a_broken_included_file_is_named(write):
    bad = write("bad.hcl", "hostname = = 1\n")
    main = write("m.hcl", 'includes = ["bad.hcl"]\n')
    with pytest.raises(ConfigError, match=f"invalid HCL2 in {bad}"):
        load_ct_config(main)


def test_validation_covers_the_merged_config(write):
    write("t.hcl", "cpu {\n  cores = 1\n}\n")
    main = write("m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\ncpu {\n  cores = 0\n}\n')
    with pytest.raises(ConfigError, match=f"invalid config {main}: "):
        load_ct_config(main)


def test_unknown_options_in_an_included_file_are_rejected(write):
    write("t.hcl", "bogus = 1\n")
    main = write("m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\n')
    with pytest.raises(ConfigError, match="unknown option"):
        load_ct_config(main)


def test_malformed_merges_are_left_to_validation(write):
    write("t.hcl", 'cpu {\n  cores = 1\n}\nnetwork "net0" {\n  name = "eth0"\n  bridge = "vmbr0"\n}\n')
    main = write(
        "m.hcl",
        'includes = ["t.hcl"]\nhostname = "x"\ncpu {\n  cores = 2\n}\ncpu {\n  cores = 3\n}\n',
    )
    with pytest.raises(ConfigError, match="only one cpu block is allowed"):
        load_ct_config(main)

    attribute = write("a.hcl", 'includes = ["t.hcl"]\nhostname = "x"\ncpu = 2\n')
    with pytest.raises(ConfigError, match="cpu must be a block"):
        load_ct_config(attribute)

    unlabelled = write("u.hcl", 'includes = ["t.hcl"]\nhostname = "x"\nnetwork {\n  name = "eth1"\n}\n')
    with pytest.raises(ConfigError, match="network must be a labelled block"):
        load_ct_config(unlabelled)


def test_merge_configs_does_not_modify_its_arguments():
    base = {"cpu": [{"cores": 1}], "network": [{"net0": {"name": "eth0"}}], "tags": ["a"]}
    over = {"cpu": [{"limit": 2}], "network": [{"net0": {"bridge": "vmbr0"}}], "tags": ["b"]}
    before = copy.deepcopy((base, over))

    merged = merge_configs(base, over)
    merged["cpu"][0]["cores"] = 99

    assert (base, over) == before
    assert merge_configs(base, over)["network"] == [{"net0": {"name": "eth0", "bridge": "vmbr0"}}]


# --- the digest and the commands ------------------------------------------------------------


def test_the_digest_of_a_file_without_includes_is_its_sha256(write):
    main = write("m.hcl", 'hostname = "x"\n')
    assert config_digest(main) == hashlib.sha256(main.read_bytes()).hexdigest()


def test_the_digest_changes_with_an_included_file(write):
    included = write("t.hcl", 'ostype = "centos"\n')
    main = write("m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\n')
    first = config_digest(main)
    assert first == config_digest(main) != hashlib.sha256(main.read_bytes()).hexdigest()

    included.write_text('ostype = "debian"\n', encoding="utf-8")

    assert config_digest(main) != first


def test_json_prints_the_merged_config(write, capsys):
    write("t.hcl", 'ostype = "centos"\n')
    main = write("m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\n')

    assert cli.main(["ct", "validate", str(main), "--json"]) == 0

    assert json.loads(capsys.readouterr().out) == {"hostname": "x", "ostype": "centos"}


def test_a_plan_made_from_included_files_notices_a_changed_include(write, tmp_path):
    included = write("t.hcl", 'ostype = "centos"\n')
    main = write("m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\n')
    digest = config_digest(main)
    assert _changed_since(main, digest) is None

    included.write_text('ostype = "debian"\n', encoding="utf-8")
    assert _changed_since(main, digest) == "it (or a file it includes) changed"
    included.write_text("hostname = = 1\n", encoding="utf-8")  # now unreadable, hence "changed"
    assert (_changed_since(main, digest) or "").startswith("it cannot be read: invalid HCL2 in")
    included.unlink()
    assert (_changed_since(main, digest) or "").startswith("it cannot be read: cannot read config file")
    main.unlink()
    assert _changed_since(main, digest) == "it is gone"


def test_a_label_whose_body_is_not_a_block_is_left_to_validation():
    merged = merge_configs({"network": [{"net0": 1}]}, {"network": [{"net0": {"name": "eth0"}}]})
    assert merged == {"network": [{"net0": {"name": "eth0"}}]}
    merged = merge_configs({"network": [{"net0": {"name": "eth0"}}]}, {"network": [{"net0": 1}]})
    assert merged == {"network": [{"net0": {"name": "eth0"}}, {"net0": 1}]}  # a duplicate: validation says so
    merged = merge_configs({"network": [{"net0": {}}]}, {"network": [{"a": {}, "b": {}}]})
    assert merged == {"network": [{"net0": {}}, {"a": {}, "b": {}}]}


def test_bootstrap_blocks_merge_and_their_lists_are_replaced(write):
    write("t.hcl", 'bootstrap {\n  chroot = ["a"]\n  boot = ["b"]\n}\n')
    main = write("m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\nbootstrap {\n  boot = ["c"]\n}\n')

    assert load_ct_config(main)["bootstrap"] == [{"chroot": ["a"], "boot": ["c"]}]
    assert canonicalize(load_ct_config(main))["bootstrap"] == {"chroot": ["a"], "boot": ["c"]}


def test_the_internet_blocks_of_a_bootstrap_merge_option_by_option(write):
    write("t.hcl", 'bootstrap {\n  internet {\n    check = true\n    host = "a.example"\n  }\n}\n')
    main = write(
        "m.hcl",
        'includes = ["t.hcl"]\nhostname = "x"\nbootstrap {\n  internet {\n    timeout = 9\n  }\n  boot = ["c"]\n}\n',
    )

    assert canonicalize(load_ct_config(main))["bootstrap"] == {
        "chroot": [],
        "boot": ["c"],
        "internet": {"check": True, "host": "a.example", "timeout": 9},
    }


def test_the_timeout_of_the_scripts_is_canonical(write):
    main = write("m.hcl", 'hostname = "x"\nbootstrap {\n  timeout = 60\n}\n')

    assert canonicalize(load_ct_config(main))["bootstrap"] == {"chroot": [], "boot": [], "timeout": 60}


def test_the_config_and_its_digest_come_from_one_read_of_every_file(write, monkeypatch):
    write("t.hcl", 'ostype = "centos"\n')
    main = write("m.hcl", 'includes = ["t.hcl"]\nhostname = "x"\n')
    reads: list[str] = []
    real = ct._read
    monkeypatch.setattr(ct, "_read", lambda path: reads.append(path.name) or real(path))

    config, digest = load_ct_config_with_digest(main)

    assert config == {"hostname": "x", "ostype": "centos"}
    assert sorted(reads) == ["m.hcl", "t.hcl"]  # each file once
    assert digest == config_digest(main)


def test_prepend_and_append_scripts_of_every_file_are_added_up_and_the_lists_are_replaced(write):
    write(
        "base.hcl",
        'bootstrap {\n  chroot_prepend = ["base-first"]\n  chroot = ["base"]\n  boot_append = ["base-last"]\n}\n',
    )
    write(
        "mid.hcl",
        'includes = ["base.hcl"]\nbootstrap {\n  chroot_prepend = ["mid-first"]\n  chroot_append = ["mid"]\n}\n',
    )
    main = write(
        "main.hcl",
        'includes = ["mid.hcl"]\nhostname = "x"\nbootstrap {\n  boot = ["own"]\n  boot_append = ["own-last"]\n}\n',
    )

    merged = load_ct_config(main)["bootstrap"][0]

    assert merged["chroot_prepend"] == ["base-first", "mid-first"]  # added up, the earlier file first
    assert merged["chroot_append"] == ["mid"]
    assert merged["chroot"] == ["base"]
    assert merged["boot"] == ["own"]
    assert merged["boot_append"] == ["base-last", "own-last"]


def test_a_script_list_that_is_not_a_list_is_replaced_not_added_up():
    merged = merge_configs(
        {"bootstrap": [{"chroot_append": ["a"]}]},
        {"bootstrap": [{"chroot_append": "not a list"}]},
    )
    assert merged == {"bootstrap": [{"chroot_append": "not a list"}]}


def test_the_canonical_form_runs_prepended_then_listed_then_appended_scripts(write):
    main = write(
        "m.hcl",
        'hostname = "x"\nbootstrap {\n  chroot_append = ["3"]\n  chroot = ["2"]\n  chroot_prepend = ["1"]\n'
        '  boot_append = ["c"]\n}\n',
    )

    canonical = canonicalize(load_ct_config(main))["bootstrap"]

    assert canonical == {"chroot": ["1", "2", "3"], "boot": ["c"]}


# --- what a definition may be: parse errors, size, number of values, depth, files, reuse ----------


def test_a_syntax_error_gives_its_place_and_never_the_token_text(write):
    secret = write("env", "PROXMOX_TOKEN_VALUE FAKE-SECRET-123\n")
    main = write("m.hcl", f'includes = ["{secret.name}"]\n')

    with pytest.raises(ConfigError, match=r"invalid HCL2 in") as error:
        load_ct_config(main)

    assert re.fullmatch(
        rf"invalid HCL2 in {re.escape(str(secret))}: syntax error at line \d+, column \d+", str(error.value)
    )
    assert "FAKE-SECRET" not in str(error.value) and "PROXMOX" not in str(error.value)


def test_a_file_that_is_not_utf8_is_refused_without_its_bytes(write, tmp_path):
    path = tmp_path / "m.hcl"
    path.write_bytes(b'hostname = "\xff\xfe"\n')

    with pytest.raises(ConfigError, match="not UTF-8 text"):
        load_ct_config(path)


def test_a_file_larger_than_the_limit_is_refused_before_it_is_parsed(write, monkeypatch):
    monkeypatch.setattr(ct, "MAX_CONFIG_BYTES", 40)
    main = write("m.hcl", 'hostname = "x"\n' + "# padding\n" * 10)

    with pytest.raises(ConfigError, match="is larger than 40 bytes"):
        load_ct_config(main)


def test_a_file_at_the_limit_is_read(write, monkeypatch):
    main = write("m.hcl", 'hostname = "x"\n')
    monkeypatch.setattr(ct, "MAX_CONFIG_BYTES", len(main.read_bytes()))

    assert load_ct_config(main)["hostname"] == "x"


def test_too_many_values_in_one_file_are_refused(write, monkeypatch):
    monkeypatch.setattr(ct, "MAX_CONFIG_VALUES", 5)
    items = ", ".join(f'"t{i}"' for i in range(6))
    main = write("m.hcl", f'hostname = "x"\ntags = [{items}]\n')

    with pytest.raises(ConfigError, match="has more than 5 values"):
        load_ct_config(main)


def test_the_shipped_samples_are_far_below_the_limits():
    samples = Path(__file__).parent / "ct"
    for sample in samples.glob("*.hcl"):
        assert len(sample.read_bytes()) < ct.MAX_CONFIG_BYTES // 16, sample.name


def test_includes_nest_only_to_the_depth_limit(write, monkeypatch):
    monkeypatch.setattr(ct, "MAX_INCLUDE_DEPTH", 2)
    write("c.hcl", 'ostype = "debian"\n')
    write("b.hcl", 'includes = ["c.hcl"]\n')
    write("a.hcl", 'includes = ["b.hcl"]\n')
    main = write("m.hcl", 'includes = ["a.hcl"]\nhostname = "x"\n')

    with pytest.raises(ConfigError, match="nest more than 2 levels deep"):
        load_ct_config(main)
    monkeypatch.setattr(ct, "MAX_INCLUDE_DEPTH", 4)
    assert load_ct_config(main)["ostype"] == "debian"


def test_the_number_of_included_files_is_limited(write, monkeypatch):
    monkeypatch.setattr(ct, "MAX_INCLUDED_FILES", 3)
    names = [write(f"f{i}.hcl", f'tags = ["{i}"]\n').name for i in range(3)]
    main = write("m.hcl", f'includes = {json.dumps(names)}\nhostname = "x"\n')

    with pytest.raises(ConfigError, match="more than 3 files would be read"):
        load_ct_config(main)
    assert load_ct_config(write("ok.hcl", f'includes = {json.dumps(names[:2])}\nhostname = "x"\n'))


def test_a_file_included_through_two_paths_is_read_once(write, monkeypatch):
    write("base.hcl", 'ostype = "centos"\n')
    write("a.hcl", 'includes = ["base.hcl"]\ntimezone = "UTC"\n')
    write("b.hcl", 'includes = ["base.hcl"]\ntags = ["b"]\n')
    main = write("m.hcl", 'includes = ["a.hcl", "b.hcl"]\nhostname = "x"\n')
    reads: list[str] = []
    real = ct._read
    monkeypatch.setattr(ct, "_read", lambda path: reads.append(path.name) or real(path))

    config, files = load_with_includes(main)

    assert sorted(reads) == ["a.hcl", "b.hcl", "base.hcl", "m.hcl"]
    assert config["tags"] == ["b"] and config["ostype"] == "centos"
    assert [file.name for file in files] == ["base.hcl", "a.hcl", "b.hcl", "m.hcl"]


def test_a_syntax_error_without_a_place_says_so():
    assert ct._position(LarkError("no place")) == "syntax error"
