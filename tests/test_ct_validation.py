import copy
import re
from collections.abc import Callable
from typing import Any

import pytest

from proxmox.config import ConfigError
from proxmox.ct import load_ct_config
from proxmox.ct_validation import (
    ARCHITECTURES,
    MOUNT_OPTIONS,
    OSTYPES,
    check_variables,
    validate_ct_config,
)
from proxmox.pve_firewall_data import (
    ICMP_TYPE_NAMES,
    ICMPV6_TYPE_NAMES,
    MACRO_NAMES,
    PROTOCOL_NAMES,
    PROTOCOL_NUMBERS,
)
from samples import ALMALINUX_SAMPLE

Mutation = Callable[[dict[str, Any]], object]


def sample() -> dict[str, Any]:
    """A fresh, valid config: the parsed sample CT definition."""
    return copy.deepcopy(load_ct_config(ALMALINUX_SAMPLE))


def add_rule(config: dict[str, Any], **fields: Any) -> None:
    config["firewall"][0]["rule"].append(fields)


def add_in_rule(config: dict[str, Any], **fields: Any) -> None:
    add_rule(config, **{"type": "in", "action": "ACCEPT", **fields})


def assert_valid(mutate: Mutation) -> None:
    config = sample()
    mutate(config)
    validate_ct_config(config)


def assert_invalid(mutate: Mutation, message: str) -> None:
    config = sample()
    mutate(config)
    with pytest.raises(ConfigError, match=re.escape(message)):
        validate_ct_config(config)


def test_sample_is_valid():
    validate_ct_config(sample())


MINIMAL = {"hostname": "app", "rootfs": [{"storage": "ct", "size": "8G"}]}


def test_minimal_config_is_valid():
    validate_ct_config(MINIMAL)


def test_nothing_is_required_to_parse():
    """What a new CT needs (hostname, rootfs, ...) is checked when planning, see test_plan.py."""
    validate_ct_config({})
    validate_ct_config({"hostname": "app"})
    validate_ct_config({"rootfs": [{"quota": True}]})


def test_sample_without_hostname_or_rootfs_is_valid():
    assert_valid(lambda c: c.pop("hostname"))
    assert_valid(lambda c: c.pop("rootfs"))


def test_everything_is_optional():
    assert_valid(lambda c: c.clear())


# --- top-level options -----------------------------------------------------------------


def test_unknown_top_level_option_is_rejected():
    assert_invalid(lambda c: c.update(bogus=1), "config: unknown option(s): bogus")


@pytest.mark.parametrize("hostname", ["a", "web-01", "web-01.example.com", "A1", "a" * 63])
def test_hostname_valid(hostname):
    assert_valid(lambda c: c.update(hostname=hostname))


@pytest.mark.parametrize(
    "hostname",
    ["", "bad_host", "-a", "a-", "a..b", "a.", ".a", "a b", "a" * 64, f"{'a.' * 127}com"],
)
def test_hostname_invalid(hostname):
    assert_invalid(lambda c: c.update(hostname=hostname), "hostname must consist of letters")


@pytest.mark.parametrize("value", [5, None, True, ["a"]])
def test_hostname_must_be_a_string(value):
    assert_invalid(lambda c: c.update(hostname=value), "hostname must be a string")


@pytest.mark.parametrize("ostype", sorted(OSTYPES))
def test_ostype_valid(ostype):
    assert_valid(lambda c: c.update(ostype=ostype))


@pytest.mark.parametrize("ostype", ["almalinux", "CentOS", "", 5, None])
def test_ostype_invalid(ostype):
    assert_invalid(lambda c: c.update(ostype=ostype), "ostype must be one of")


@pytest.mark.parametrize("architecture", sorted(ARCHITECTURES))
def test_architecture_valid(architecture):
    assert_valid(lambda c: c.update(architecture=architecture))


@pytest.mark.parametrize("architecture", ["x86_64", "AMD64", "", 64, None])
def test_architecture_invalid(architecture):
    assert_invalid(lambda c: c.update(architecture=architecture), "architecture must be one of")


BOOLEAN_OPTIONS = [
    "unprivileged",
    "start_on_boot",
    "protection",
    "template",
    "debug",
    "console",
    "start",
    "ha_managed",
]


@pytest.mark.parametrize("key", BOOLEAN_OPTIONS)
@pytest.mark.parametrize("value", [True, False])
def test_boolean_options_valid(key, value):
    assert_valid(lambda c: c.update({key: value}))


@pytest.mark.parametrize("key", BOOLEAN_OPTIONS)
@pytest.mark.parametrize("value", [1, 0, "true", "yes", None])
def test_boolean_options_invalid(key, value):
    assert_invalid(lambda c: c.update({key: value}), f"{key} must be true or false")


@pytest.mark.parametrize("value", ["", "text", "multi\nline\n"])
def test_description_valid(value):
    assert_valid(lambda c: c.update(description=value))


@pytest.mark.parametrize("value", [5, None, ["a"], True])
def test_description_must_be_a_string(value):
    assert_invalid(lambda c: c.update(description=value), "description must be a string")


# --- features, cpu, memory -------------------------------------------------------------


@pytest.mark.parametrize("name", ["features", "cpu", "memory", "rootfs", "dns", "firewall"])
def test_single_blocks_reject_a_second_block(name):
    assert_invalid(lambda c: c.update({name: c[name] * 2}), f"only one {name} block is allowed")


@pytest.mark.parametrize("name", ["features", "cpu", "memory", "rootfs", "dns", "firewall"])
@pytest.mark.parametrize("value", ["x", 5, None, {"a": 1}])
def test_single_blocks_must_be_blocks(name, value):
    assert_invalid(lambda c: c.update({name: value}), f"{name} must be a block")


@pytest.mark.parametrize("value", [True, False])
def test_features_nesting_valid(value):
    assert_valid(lambda c: c["features"][0].update(nesting=value))


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_features_nesting_invalid(value):
    assert_invalid(lambda c: c["features"][0].update(nesting=value), "features: nesting must be true or false")


@pytest.mark.parametrize("name", ["features", "cpu", "memory", "rootfs", "dns", "firewall"])
def test_unknown_option_in_single_block_is_rejected(name):
    assert_invalid(lambda c: c[name][0].update(bogus=1), f"{name}: unknown option(s): bogus (allowed:")


@pytest.mark.parametrize("cores", [1, 2, 8192])
def test_cpu_cores_valid(cores):
    assert_valid(lambda c: c["cpu"][0].update(cores=cores))


@pytest.mark.parametrize("cores", [0, -1, 8193, "2", True, 1.5, None])
def test_cpu_cores_invalid(cores):
    assert_invalid(lambda c: c["cpu"][0].update(cores=cores), "cpu: cores must be an integer between 1 and 8192")


@pytest.mark.parametrize("options", [{}, {"dedicated": 512}, {"swap": 0}])
def test_memory_options_are_optional(options):
    assert_valid(lambda c: c.update(memory=[options]))


@pytest.mark.parametrize("dedicated", [16, 512, 1048576])
def test_memory_dedicated_valid(dedicated):
    assert_valid(lambda c: c["memory"][0].update(dedicated=dedicated))


@pytest.mark.parametrize("dedicated", [0, 15, -512, "512", True, 512.0, None, 2**53 + 1])
def test_memory_dedicated_invalid(dedicated):
    assert_invalid(
        lambda c: c["memory"][0].update(dedicated=dedicated),
        "memory: dedicated must be an integer at least 16",
    )


@pytest.mark.parametrize("swap", [0, 128, 4096])
def test_memory_swap_valid(swap):
    assert_valid(lambda c: c["memory"][0].update(swap=swap))


@pytest.mark.parametrize("swap", [-1, "128", False, 1.5, None])
def test_memory_swap_invalid(swap):
    assert_invalid(lambda c: c["memory"][0].update(swap=swap), "memory: swap must be an integer at least 0")


# --- rootfs ----------------------------------------------------------------------------


@pytest.mark.parametrize("storage", ["ct", "local-lvm", "BX11", "my.store_1"])
def test_storage_valid(storage):
    assert_valid(lambda c: c["rootfs"][0].update(storage=storage))


@pytest.mark.parametrize("storage", ["", "x", "1ct", "-ct", "ct-", "a b", "a/b", "ct:"])
def test_storage_invalid(storage):
    assert_invalid(lambda c: c["rootfs"][0].update(storage=storage), "rootfs: storage must be a storage ID")


@pytest.mark.parametrize("value", [5, None, True])
def test_storage_must_be_a_string(value):
    assert_invalid(lambda c: c["rootfs"][0].update(storage=value), "rootfs: storage must be a string")


@pytest.mark.parametrize("size", ["8G", "512M", "1T", "100K", "8", "1.5G", "0.5G"])
def test_size_valid(size):
    assert_valid(lambda c: c["rootfs"][0].update(size=size))


@pytest.mark.parametrize("size", ["", "G", "0G", "0", "0.0G", "-1G", "8GB", "8 G", "1.5.5G", "8g", "+8G"])
def test_size_invalid(size):
    assert_invalid(lambda c: c["rootfs"][0].update(size=size), "rootfs: size must be a positive size")


@pytest.mark.parametrize("value", [8, None, 1.5])
def test_size_must_be_a_string(value):
    assert_invalid(lambda c: c["rootfs"][0].update(size=value), "rootfs: size must be a string")


@pytest.mark.parametrize("key", ["storage", "size"])
def test_rootfs_needs_neither_storage_nor_size_to_parse(key):
    assert_valid(lambda c: c["rootfs"][0].pop(key))


def test_rootfs_rejects_backup_option():
    assert_invalid(lambda c: c["rootfs"][0].update(backup=True), "rootfs: unknown option(s): backup")


@pytest.mark.parametrize("option", sorted(MOUNT_OPTIONS))
def test_mount_option_valid(option):
    assert_valid(lambda c: c["rootfs"][0].update(mount_options=[option]))


def test_mount_options_may_be_empty():
    assert_valid(lambda c: c["rootfs"][0].update(mount_options=[]))


@pytest.mark.parametrize("value", ["discard", None, {"a": 1}, 5])
def test_mount_options_must_be_a_list(value):
    assert_invalid(lambda c: c["rootfs"][0].update(mount_options=value), "mount_options must be a list")


@pytest.mark.parametrize("value", [[1], ["discard", None], [["discard"]]])
def test_mount_options_must_be_strings(value):
    assert_invalid(lambda c: c["rootfs"][0].update(mount_options=value), "mount_options must be a list")


@pytest.mark.parametrize("option", ["bogus", "ro", "Discard", ""])
def test_mount_option_unknown(option):
    assert_invalid(
        lambda c: c["rootfs"][0].update(mount_options=["discard", option]),
        "mount_options entry must be one of",
    )


def test_mount_options_reject_duplicates():
    assert_invalid(
        lambda c: c["rootfs"][0].update(mount_options=["discard", "noatime", "discard"]),
        "mount_options must not contain duplicates",
    )


# --- mount points ----------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/srv", "/srv/data", "/mnt/a-b_c.d", "/a"])
def test_mount_point_path_valid(path):
    assert_valid(lambda c: c.update(mount_point=[{path: {"storage": "ct", "size": "1G"}}]))


@pytest.mark.parametrize(
    "path",
    ["srv", "", "/", "/srv/", "//srv", "/a//b", "/a/../b", "/a/./b", "/..", "/a b", "/a,b", "./srv"],
)
def test_mount_point_path_invalid(path):
    assert_invalid(
        lambda c: c.update(mount_point=[{path: {"storage": "ct", "size": "1G"}}]),
        "mount_point: label must be an absolute path",
    )


def test_mount_point_may_be_absent_or_empty():
    assert_valid(lambda c: c.pop("mount_point"))
    assert_valid(lambda c: c.update(mount_point=[]))


def test_multiple_mount_points_are_valid():
    assert_valid(lambda c: c["mount_point"].append({"/data": {"storage": "vm", "size": "20G", "backup": False}}))


def test_duplicate_mount_point_is_rejected():
    assert_invalid(
        lambda c: c["mount_point"].append({"/srv": {"storage": "ct", "size": "1G"}}),
        'duplicate mount_point "/srv"',
    )


@pytest.mark.parametrize("value", ["/srv", [{"/srv": "x"}], [{"/srv": {}, "/data": {}}], ["/srv"]])
def test_mount_point_must_be_a_labelled_block(value):
    assert_invalid(lambda c: c.update(mount_point=value), "mount_point must be a labelled block")


@pytest.mark.parametrize("key", ["storage", "size"])
def test_mount_point_needs_neither_storage_nor_size_to_parse(key):
    assert_valid(lambda c: c["mount_point"][0]["/srv"].pop(key))


@pytest.mark.parametrize("value", [True, False])
def test_mount_point_backup_valid(value):
    assert_valid(lambda c: c["mount_point"][0]["/srv"].update(backup=value))


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_mount_point_backup_invalid(value):
    assert_invalid(lambda c: c["mount_point"][0]["/srv"].update(backup=value), "backup must be true or false")


def test_mount_point_validates_storage_size_and_options():
    assert_invalid(lambda c: c["mount_point"][0]["/srv"].update(storage="1x"), 'mount_point "/srv": storage')
    assert_invalid(lambda c: c["mount_point"][0]["/srv"].update(size="0G"), 'mount_point "/srv": size')
    assert_invalid(
        lambda c: c["mount_point"][0]["/srv"].update(mount_options=["x"]),
        'mount_point "/srv": mount_options entry',
    )


def test_mount_point_rejects_unknown_option():
    assert_invalid(
        lambda c: c["mount_point"][0]["/srv"].update(bogus=True),
        'mount_point "/srv": unknown option',
    )


# --- devices ---------------------------------------------------------------------------


@pytest.mark.parametrize("devices", [[], ["/dev/net/tun"], ["/dev/net/tun", "/dev/fuse"], ["/dev/dri/renderD128"]])
def test_devices_valid(devices):
    assert_valid(lambda c: c.update(devices=devices))


@pytest.mark.parametrize(
    "device",
    ["net/tun", "/etc/passwd", "/dev", "/dev/", "/dev/../etc", "/dev//tun", "/dev/a b", "/dev/a,b", 5, None],
)
def test_devices_invalid(device):
    assert_invalid(lambda c: c.update(devices=[device]), "devices: expected a path like /dev/net/tun")


@pytest.mark.parametrize("value", ["/dev/net/tun", None, 5, {"a": "b"}])
def test_devices_must_be_a_list(value):
    assert_invalid(lambda c: c.update(devices=value), "devices must be a list")


def test_devices_reject_duplicates():
    assert_invalid(
        lambda c: c.update(devices=["/dev/net/tun", "/dev/net/tun"]),
        "devices must not contain duplicates",
    )


# --- network ---------------------------------------------------------------------------
# The sample has net0 (name eth0, bridge vmbr0) and net1 (name eth1, bridge vmbr1), both with
# the firewall enabled and no mac_address.


def net0(config: dict[str, Any]) -> dict[str, Any]:
    return config["network"][0]["net0"]


def add_network(config: dict[str, Any], label: str, **fields: Any) -> None:
    config["network"].append({label: fields})


@pytest.mark.parametrize("label", ["net2", "net9", "net10", "net31"])
def test_network_label_valid(label):
    assert_valid(lambda c: add_network(c, label, name="eth9", bridge="vmbr0"))


@pytest.mark.parametrize(
    "label", ["eth0", "net", "net-1", "net01", "net32", "net100", "Net2", "", "net2 ", "2", "net_2"]
)
def test_network_label_invalid(label):
    assert_invalid(
        lambda c: add_network(c, label, name="eth9", bridge="vmbr0"),
        "network: label must be net0 to net31",
    )


def test_network_may_be_absent_when_nothing_references_it():
    def mutate(c):
        c.pop("network")
        c.pop("firewall")

    assert_valid(mutate)


@pytest.mark.parametrize("value", ["net0", [{"net0": "x"}], [{"net0": {}, "net1": {}}], ["net0"]])
def test_network_must_be_a_labelled_block(value):
    assert_invalid(lambda c: c.update(network=value), "network must be a labelled block")


def test_duplicate_network_is_rejected():
    assert_invalid(lambda c: add_network(c, "net0", name="eth9", bridge="vmbr2"), 'duplicate network "net0"')


@pytest.mark.parametrize("key", ["name", "bridge"])
def test_network_requires_name_and_bridge(key):
    assert_invalid(lambda c: net0(c).pop(key), f'network "net0": {key} is required')


@pytest.mark.parametrize("name", ["eth0", "lan", "a", "net_1", "my-nic", "eth0.100", "a" * 15])
def test_network_name_valid(name):
    assert_valid(lambda c: net0(c).update(name=name))


@pytest.mark.parametrize("name", ["", "a" * 16, "eth 0", ".", "..", "eth/0", "eth:0"])
def test_network_name_invalid(name):
    assert_invalid(lambda c: net0(c).update(name=name), "name must be an interface name")


@pytest.mark.parametrize("name", [0, None, True])
def test_network_name_must_be_a_string(name):
    assert_invalid(lambda c: net0(c).update(name=name), "name must be a string")


def test_network_names_must_be_unique():
    assert_invalid(
        lambda c: c["network"][1]["net1"].update(name="eth0"),
        "name 'eth0' is already used by network \"net0\"",
    )


@pytest.mark.parametrize("bridge", ["vmbr0", "vmbr10", "br-lan", "a" * 15])
def test_bridge_valid(bridge):
    assert_valid(lambda c: net0(c).update(bridge=bridge))


@pytest.mark.parametrize("bridge", ["", "vm br", "a" * 16, "..", "vmbr/0"])
def test_bridge_invalid(bridge):
    assert_invalid(lambda c: net0(c).update(bridge=bridge), "bridge must be a bridge name")


@pytest.mark.parametrize("bridge", [0, None, True])
def test_bridge_must_be_a_string(bridge):
    assert_invalid(lambda c: net0(c).update(bridge=bridge), "bridge must be a string")


@pytest.mark.parametrize("value", [True, False])
def test_network_firewall_valid(value):
    assert_valid(lambda c: net0(c).update(firewall=value))


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_network_firewall_invalid(value):
    assert_invalid(lambda c: net0(c).update(firewall=value), "firewall must be true or false")


def test_network_rejects_unknown_option():
    assert_invalid(lambda c: net0(c).update(bogus="x"), 'network "net0": unknown option(s): bogus')


@pytest.mark.parametrize(
    "mac",
    ["BC:24:11:BB:F1:46", "bc:24:11:bb:f1:46", "00:00:00:00:00:00", "FE:FF:FF:FF:FF:FE", None],
)
def test_mac_address_valid(mac):
    assert_valid(lambda c: net0(c).update(mac_address=mac))


def test_mac_address_may_be_absent():
    assert "mac_address" not in net0(sample())
    assert_valid(lambda c: net0(c).pop("mac_address", None))


@pytest.mark.parametrize(
    "mac",
    [
        "",
        "BC:24:11",
        "BC-24-11-BB-F1-46",
        "BC:24:11:BB:F1:4G",
        "BC:24:11:BB:F1:46:00",
        " BC:24:11:BB:F1:46",
        5,
    ],
)
def test_mac_address_invalid(mac):
    assert_invalid(lambda c: net0(c).update(mac_address=mac), "mac_address must")


@pytest.mark.parametrize("mac", ["01:00:5E:00:00:01", "FF:FF:FF:FF:FF:FF", "33:33:00:00:00:01"])
def test_mac_address_must_be_unicast(mac):
    assert_invalid(lambda c: net0(c).update(mac_address=mac), "mac_address must be a unicast")


def test_mac_address_must_be_unique():
    def mutate(c):
        net0(c)["mac_address"] = "BC:24:11:BB:F1:46"
        c["network"][1]["net1"]["mac_address"] = "bc:24:11:bb:f1:46"

    assert_invalid(mutate, 'is already used by network "net0"')


def test_missing_mac_addresses_do_not_conflict():
    assert_valid(lambda c: None)  # the sample has two networks without mac_address


# --- firewall --------------------------------------------------------------------------


@pytest.mark.parametrize("key", ["enable", "radv"])
@pytest.mark.parametrize("value", [True, False])
def test_firewall_flags_valid(key, value):
    assert_valid(lambda c: c["firewall"][0].update({key: value}))


@pytest.mark.parametrize("key", ["enable", "radv"])
@pytest.mark.parametrize("value", [1, "true", None])
def test_firewall_flags_invalid(key, value):
    assert_invalid(lambda c: c["firewall"][0].update({key: value}), f"firewall: {key} must be true or false")


@pytest.mark.parametrize("options", [{}, {"enable": True}, {"radv": False}])
def test_firewall_options_are_optional(options):
    assert_valid(lambda c: c.update(firewall=[options]))


def test_firewall_without_rules_is_valid():
    assert_valid(lambda c: c["firewall"][0].pop("rule"))
    assert_valid(lambda c: c["firewall"][0].update(rule=[]))


@pytest.mark.parametrize("value", ["x", ["a"], [1], None, {"a": 1}])
def test_firewall_rule_must_be_a_block(value):
    assert_invalid(lambda c: c["firewall"][0].update(rule=value), "firewall: rule must be a block")


@pytest.mark.parametrize("key", ["type", "action"])
def test_rule_requires_type_and_action(key):
    def mutate(c):
        add_in_rule(c)
        c["firewall"][0]["rule"][-1].pop(key)

    assert_invalid(mutate, f"firewall rule #7: {key} is required")


@pytest.mark.parametrize("rule_type", ["in", "out", "group"])
def test_rule_type_valid(rule_type):
    action = "http" if rule_type == "group" else "ACCEPT"
    assert_valid(lambda c: add_rule(c, type=rule_type, action=action))


@pytest.mark.parametrize("rule_type", ["forward", "IN", "", 5, None])
def test_rule_type_invalid(rule_type):
    assert_invalid(lambda c: add_rule(c, type=rule_type, action="ACCEPT"), "type must be one of")


@pytest.mark.parametrize("action", ["ACCEPT", "DROP", "REJECT"])
@pytest.mark.parametrize("rule_type", ["in", "out"])
def test_rule_action_valid(rule_type, action):
    assert_valid(lambda c: add_in_rule(c, type=rule_type, action=action))


@pytest.mark.parametrize("action", ["accept", "ALLOW", "DENY", "", 5, None])
def test_rule_action_invalid(action):
    assert_invalid(lambda c: add_in_rule(c, action=action), "action must be one of")


@pytest.mark.parametrize("group", ["http", "web-servers", "A1", "a_b", "ab", "a" * 18])
def test_group_name_valid(group):
    assert_valid(lambda c: add_rule(c, type="group", action=group, iface="net0"))


# Proxmox API: security group names are 2-18 characters, [A-Za-z][A-Za-z0-9\-\_]+
@pytest.mark.parametrize("group", ["", "a", "9http", "-a", "a b", "a/b", "a" * 19, "a.b"])
def test_group_name_invalid(group):
    assert_invalid(lambda c: add_rule(c, type="group", action=group), "action must be a security group name")


@pytest.mark.parametrize("group", [5, None, ["http"]])
def test_group_name_must_be_a_string(group):
    assert_invalid(lambda c: add_rule(c, type="group", action=group), "action must be a string")


@pytest.mark.parametrize("key", ["proto", "macro", "dest", "dport", "ipversion"])
def test_group_rule_only_supports_iface_and_enable(key):
    assert_invalid(lambda c: add_rule(c, type="group", action="http", **{key: 6}), "unknown option(s)")


def test_group_rule_supports_enable():
    assert_valid(lambda c: add_rule(c, type="group", action="http", iface="net1", enable=False))


@pytest.mark.parametrize("iface", ["net0", "net1"])
def test_rule_iface_valid(iface):
    assert_valid(lambda c: add_in_rule(c, iface=iface))


def test_rule_iface_is_optional():
    assert_valid(add_in_rule)


@pytest.mark.parametrize("iface", ["net2", "eth0", "eth1", "", "NET0"])
def test_rule_iface_must_be_a_declared_network(iface):
    assert_invalid(lambda c: add_in_rule(c, iface=iface), "is not a declared network (declared: net0, net1)")


def test_rule_iface_without_any_network():
    assert_invalid(lambda c: c.pop("network"), "is not a declared network (declared: none)")


@pytest.mark.parametrize("iface", [0, None, ["net0"]])
def test_rule_iface_must_be_a_string(iface):
    assert_invalid(lambda c: add_in_rule(c, iface=iface), "iface must be a string")


@pytest.mark.parametrize("value", [True, False])
def test_rule_enable_valid(value):
    assert_valid(lambda c: add_in_rule(c, enable=value))


@pytest.mark.parametrize("value", [1, "false", None])
def test_rule_enable_invalid(value):
    assert_invalid(lambda c: add_in_rule(c, enable=value), "enable must be true or false")


@pytest.mark.parametrize("version", [4, 6])
def test_rule_ipversion_valid(version):
    assert_valid(lambda c: add_in_rule(c, ipversion=version))


@pytest.mark.parametrize("version", [0, 5, "6", 6.0, True, None])
def test_rule_ipversion_invalid(version):
    assert_invalid(lambda c: add_in_rule(c, ipversion=version), "ipversion must be 4 or 6")


@pytest.mark.parametrize("macro", sorted(MACRO_NAMES))
def test_rule_macro_accepts_every_known_macro(macro):
    assert_valid(lambda c: add_in_rule(c, macro=macro))


@pytest.mark.parametrize("macro", ["dns", "DNS", "dhcpv6", "ssh", "Https"])
def test_rule_macro_is_case_insensitive(macro):
    assert_valid(lambda c: add_in_rule(c, macro=macro))


@pytest.mark.parametrize("macro", ["", "D NS", "1DNS", "-DNS", "Web-Proxy", "NoSuchMacro"])
def test_rule_macro_invalid(macro):
    assert_invalid(lambda c: add_in_rule(c, macro=macro), "unknown macro")


@pytest.mark.parametrize("macro", [5, None])
def test_rule_macro_must_be_a_string(macro):
    assert_invalid(lambda c: add_in_rule(c, macro=macro), "macro must be a string")


# --- firewall rule: proto --------------------------------------------------------------
# Proxmox accepts the protocol names and numbers of its protocols.json (see /etc/protocols).


@pytest.mark.parametrize("proto", sorted(PROTOCOL_NAMES))
def test_rule_proto_accepts_every_known_name(proto):
    assert_valid(lambda c: add_in_rule(c, proto=proto))


@pytest.mark.parametrize("number", sorted(PROTOCOL_NUMBERS, key=int))
def test_rule_proto_accepts_every_known_number(number):
    assert_valid(lambda c: add_in_rule(c, proto=number))
    assert_valid(lambda c: add_in_rule(c, proto=int(number)))


@pytest.mark.parametrize(
    "proto", ["", "TCP", "Udp", "u dp", "-tcp", "tcp/udp", "foo", "tcp ", " tcp", "999", "256", "-1", "06"]
)
def test_rule_proto_unknown(proto):
    assert_invalid(lambda c: add_in_rule(c, proto=proto), "unknown proto")


@pytest.mark.parametrize("proto", [999, 256, -1])
def test_rule_proto_unknown_number(proto):
    assert_invalid(lambda c: add_in_rule(c, proto=proto), "unknown proto")


@pytest.mark.parametrize("proto", [None, True, False, 6.5, ["tcp"], {"a": 1}])
def test_rule_proto_must_be_a_name_or_number(proto):
    assert_invalid(lambda c: add_in_rule(c, proto=proto), "proto must be a protocol name or number")


# --- firewall rule: dport --------------------------------------------------------------
# Proxmox: port numbers 0-65535, ranges like 80:85, comma separated lists of those, and service
# names from /etc/services; at most 15 port numbers (a range counts as two). Only for protocols
# that have ports: tcp, udp, udplite, dccp and sctp.

PORT_PROTOCOLS = ["tcp", "udp", "udplite", "dccp", "sctp", "6", "17", "136", "33", "132", 6, 17]


@pytest.mark.parametrize("proto", PORT_PROTOCOLS)
def test_rule_dport_protocols_with_ports(proto):
    assert_valid(lambda c: add_in_rule(c, proto=proto, dport=80))


@pytest.mark.parametrize("port", [0, 1, 80, 51820, 65535])
def test_rule_dport_valid_integer(port):
    assert_valid(lambda c: add_in_rule(c, proto="tcp", dport=port))


@pytest.mark.parametrize(
    "spec",
    [
        "80",
        "0",
        "65535",
        "80:85",
        "0:65535",
        "80,443",
        "80:85,443,8000:8010",
        "http",
        "https",
        "ssh",
        "http,https",
        "ssh,22,8000:8100",
        ",".join(str(n) for n in range(1, 16)),  # 15 numbers
        "1:2,3:4,5:6,7:8,9:10,11:12,13:14,15",  # 7 ranges and a number: 15 numbers
        "080",
    ],
)
def test_rule_dport_valid_specification(spec):
    assert_valid(lambda c: add_in_rule(c, proto="tcp", dport=spec))


@pytest.mark.parametrize(
    "port",
    [
        -1,
        65536,
        100000,
        True,
        False,
        80.5,
        None,
        [80],
        {"a": 1},
        "",
        " 80",
        "80 ",
        "80,",
        ",80",
        "80,,443",
        "80:",
        ":80",
        "80:85:90",
        "85:80",
        "80:70000",
        "70000",
        "-1",
        "0x50",
        "nosuchservice",
        "HTTP",
        "http,",
        "80-85",
        ",".join(str(n) for n in range(1, 17)),  # 16 numbers
        "1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16",  # 8 ranges: 16 numbers
    ],
)
def test_rule_dport_invalid(port):
    assert_invalid(lambda c: add_in_rule(c, proto="tcp", dport=port), "invalid dport")


def test_rule_dport_error_explains_the_problem():
    assert_invalid(lambda c: add_in_rule(c, proto="tcp", dport="85:80"), "backwards range")
    assert_invalid(lambda c: add_in_rule(c, proto="tcp", dport="70000"), "ports go from 0 to 65535")
    assert_invalid(lambda c: add_in_rule(c, proto="tcp", dport="80,"), "extraneous comma")
    assert_invalid(lambda c: add_in_rule(c, proto="tcp", dport="nope"), "known service name")
    assert_invalid(
        lambda c: add_in_rule(c, proto="tcp", dport="1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16"), "too many port numbers"
    )


def test_rule_dport_requires_proto():
    assert_invalid(lambda c: add_in_rule(c, dport=80), "dport requires proto")


@pytest.mark.parametrize("proto", ["icmp", "ipv6-icmp", "icmpv6", "gre", "esp", "ah", "ospf", "47", 1])
def test_rule_dport_rejects_protocols_without_ports(proto):
    assert_invalid(lambda c: add_in_rule(c, proto=proto, dport=80), "does not support ports")


# --- firewall rule: dest ---------------------------------------------------------------
# Proxmox: an IP set (+name), an alias (name, dc/name, guest/name), a single address range, or
# a comma separated list of IPs and CIDR networks (no IPv4/IPv6 mix), at most 512 characters.


@pytest.mark.parametrize(
    "dest",
    [
        "192.0.2.1",
        "192.0.2.0/24",
        "192.0.2.0/24,198.51.100.7",
        "0.0.0.0/0",
        "198.51.100.7/32",
        "2001:db8::1",
        "2001:db8::/32",
        "::/0",
        "::1",
        "2a01:4f9:3a:1ec7::3/128",
        "2001:db8::1,2001:db8:1::/48",
        "192.0.2.1-192.0.2.10",
        "192.0.2.5-192.0.2.5",
        "2001:db8::1-2001:db8::ff",
    ],
)
def test_rule_dest_valid_addresses(dest):
    assert_valid(lambda c: add_in_rule(c, dest=dest))


@pytest.mark.parametrize(
    "dest",
    [
        "myalias",
        "ab",
        "dc/myalias",
        "guest/my-alias",
        "My_Alias1",
        "+myset",
        "+ab",
        "+dc/my_set",
        "+guest/set1",
        "+sdn/vnet1",
    ],
)
def test_rule_dest_valid_alias_and_ipset(dest):
    assert_valid(lambda c: add_in_rule(c, dest=dest))


@pytest.mark.parametrize(
    "dest",
    [
        "",
        "not an ip",
        "example.local",
        "192.0.2.1/33",
        "2001:db8::/129",
        "192.0.2.1/255.255.255.0",
        "192.0.2.1, 198.51.100.7",
        "192.0.2.1,",
        ",192.0.2.1",
        "192.0.2.1,,198.51.100.7",
        "256.0.0.1",
        "fe80::1%eth0",
        "192.0.2.1/",
        "192.0.2.1/24/8",
        "192.0.2.1/24",  # host bits set
        "2001:db8::1/64",  # host bits set
        "192.0.2.10-192.0.2.1",  # range ends before it starts
        "192.0.2.0/24-192.0.2.9",  # CIDR inside a range
        "192.0.2.1-192.0.2.5-192.0.2.9",
        "192.0.2.1-",
        "-192.0.2.1",
        "a",
        "1alias",
        "dc/",
        "alias/dc",
        "+",
        "+a",
        "+bad name",
        "+1set",
        "+dc/",
        "x" * 65,  # alias too long
        "+" + "x" * 65,  # ipset name too long
    ],
)
def test_rule_dest_invalid(dest):
    assert_invalid(lambda c: add_in_rule(c, dest=dest), "invalid dest")


@pytest.mark.parametrize(
    "dest",
    [
        "192.0.2.1,2001:db8::1",
        "2001:db8::/32,198.51.100.0/24",
        "192.0.2.1-2001:db8::1",
    ],
)
def test_rule_dest_must_not_mix_ipv4_and_ipv6(dest):
    assert_invalid(lambda c: add_in_rule(c, dest=dest), "mix IPv4 and IPv6")


def test_rule_dest_range_must_stand_alone():
    assert_invalid(
        lambda c: add_in_rule(c, dest="192.0.2.1-192.0.2.5,198.51.100.7"),
        "an address range cannot be combined with other entries",
    )
    assert_invalid(
        lambda c: add_in_rule(c, dest="198.51.100.7,192.0.2.1-192.0.2.5"),
        "an address range cannot be combined with other entries",
    )


def test_rule_dest_length_is_limited():
    long_dest = ",".join(f"10.{i // 256}.{i % 256}.1" for i in range(60))  # > 512 characters

    assert len(long_dest) > 512
    assert_invalid(lambda c: add_in_rule(c, dest=long_dest), "longer than 512 characters")
    assert_valid(lambda c: add_in_rule(c, dest=long_dest[:500].rsplit(",", 1)[0]))


@pytest.mark.parametrize("dest", [5, None, ["192.0.2.1"]])
def test_rule_dest_must_be_a_string(dest):
    assert_invalid(lambda c: add_in_rule(c, dest=dest), "dest must be a string")


# --- firewall rule: IP version consistency ---------------------------------------------


@pytest.mark.parametrize(
    ("fields", "detail"),
    [
        ({"ipversion": 6, "dest": "192.0.2.1"}, "dest '192.0.2.1' is IPv4, ipversion is IPv6"),
        ({"ipversion": 4, "dest": "2001:db8::/32"}, "dest '2001:db8::/32' is IPv6, ipversion is IPv4"),
        ({"proto": "icmp", "ipversion": 6}, "proto 'icmp' is IPv4, ipversion is IPv6"),
        ({"proto": "icmpv6", "ipversion": 4}, "proto 'icmpv6' is IPv6, ipversion is IPv4"),
        ({"proto": "ipv6-icmp", "ipversion": 4}, "proto 'ipv6-icmp' is IPv6, ipversion is IPv4"),
        ({"proto": "icmp", "dest": "2001:db8::1"}, "proto 'icmp' is IPv4, dest '2001:db8::1' is IPv6"),
        ({"proto": "ipv6-icmp", "dest": "192.0.2.1"}, "proto 'ipv6-icmp' is IPv6, dest '192.0.2.1' is IPv4"),
    ],
)
def test_rule_ip_versions_must_agree(fields, detail):
    assert_invalid(lambda c: add_in_rule(c, **fields), f"conflicting IP versions: {detail}")


@pytest.mark.parametrize(
    "fields",
    [
        {"ipversion": 4, "dest": "192.0.2.1"},
        {"ipversion": 6, "dest": "2001:db8::1"},
        {"proto": "icmp", "ipversion": 4, "dest": "192.0.2.0/24"},
        {"proto": "ipv6-icmp", "ipversion": 6, "dest": "2001:db8::/32"},
        {"proto": "icmpv6", "dest": "2001:db8::1"},
        {"proto": "icmp", "dest": "myalias"},  # an alias's IP version is not known here
        {"proto": "ipv6-icmp", "ipversion": 6, "dest": "+myset"},
        {"proto": "tcp", "dport": 80, "ipversion": 4, "dest": "192.0.2.1"},
    ],
)
def test_rule_ip_versions_that_agree_are_valid(fields):
    assert_valid(lambda c: add_in_rule(c, **fields))


# --- firewall rule: misc ---------------------------------------------------------------


def test_rule_rejects_unknown_option():
    assert_invalid(lambda c: add_in_rule(c, bogus=1234), "firewall rule #7: unknown option(s): bogus")


def test_rule_error_names_the_rule_position():
    def mutate(c):
        c["firewall"][0]["rule"][2]["dport"] = 70000

    assert_invalid(mutate, "firewall rule #3: invalid dport 70000")


def test_sample_wireguard_rule_is_valid_with_each_dport_form():
    for dport in (51820, "51820", "51820:51821", "51820,51821"):

        def mutate(c, dport=dport):
            c["firewall"][0]["rule"][2]["dport"] = dport

        assert_valid(mutate)


# =========================================================================================
# Every other CT option settable in the web UI or with `pct` (see ct_validation.py)
# =========================================================================================

# --- general options -------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["shell", "console", "tty"])
def test_console_mode_valid(mode):
    assert_valid(lambda c: c.update(console_mode=mode))


@pytest.mark.parametrize("mode", ["", "TTY", "none", 5, None])
def test_console_mode_invalid(mode):
    assert_invalid(lambda c: c.update(console_mode=mode), "console_mode must be one of")


@pytest.mark.parametrize("tty", [0, 1, 2, 6])
def test_tty_valid(tty):
    assert_valid(lambda c: c.update(tty=tty))


@pytest.mark.parametrize("tty", [-1, 7, "2", True, 2.5, None])
def test_tty_invalid(tty):
    assert_invalid(lambda c: c.update(tty=tty), "tty must be an integer between 0 and 6")


@pytest.mark.parametrize("entrypoint", ["/sbin/init", "/bin/sh -c 'sleep 1'", "init\t--flag", "x"])
def test_entrypoint_valid(entrypoint):
    assert_valid(lambda c: c.update(entrypoint=entrypoint))


@pytest.mark.parametrize("entrypoint", ["", "a\nb", "a\x00b", "a\x1fb", "a\x7fb"])
def test_entrypoint_invalid(entrypoint):
    assert_invalid(lambda c: c.update(entrypoint=entrypoint), "entrypoint must be a non-empty")


@pytest.mark.parametrize("entrypoint", [5, None, ["/sbin/init"]])
def test_entrypoint_must_be_a_string(entrypoint):
    assert_invalid(lambda c: c.update(entrypoint=entrypoint), "entrypoint must be a string")


@pytest.mark.parametrize(
    "environment",
    [{}, {"LANG": "C.UTF-8"}, {"A_1": ""}, {"X": "a b=c"}, {"0": "x"}, {"A": "a\tb"}],
)
def test_environment_valid(environment):
    assert_valid(lambda c: c.update(environment=environment))


@pytest.mark.parametrize("environment", [["A=b"], "A=b", None, 5, [{"A": "b"}]])
def test_environment_must_be_a_map(environment):
    assert_invalid(lambda c: c.update(environment=environment), "environment must be a map")


@pytest.mark.parametrize("name", ["A-B", "", "A B", "A=B", "Ä"])
def test_environment_variable_name_invalid(name):
    assert_invalid(lambda c: c.update(environment={name: "x"}), "environment: variable names must be")


@pytest.mark.parametrize("value", [5, None, True, ["x"], "x\ny", "x\x00y", "x\x7fy"])
def test_environment_value_invalid(value):
    assert_invalid(
        lambda c: c.update(environment={"A": value}),
        "environment: value of A must be a string without control characters",
    )


@pytest.mark.parametrize("hookscript", ["local:snippets/hook.pl", "ct:snippets/a-b.sh", "my.store:x"])
def test_hookscript_valid(hookscript):
    assert_valid(lambda c: c.update(hookscript=hookscript))


@pytest.mark.parametrize(
    "hookscript",
    ["", "hook.pl", "local:", ":x", "local:a b", "local:a,b", "1local:x", "/var/lib/vz/hook.pl"],
)
def test_hookscript_invalid(hookscript):
    assert_invalid(lambda c: c.update(hookscript=hookscript), "hookscript must be a volume ID")


@pytest.mark.parametrize("hookscript", [5, None])
def test_hookscript_must_be_a_string(hookscript):
    assert_invalid(lambda c: c.update(hookscript=hookscript), "hookscript must be a string")


@pytest.mark.parametrize(
    "timezone",
    ["host", "UTC", "Europe/Berlin", "America/Argentina/Buenos_Aires", "Asia/Ho_Chi_Minh", "Etc/GMT+3"],
)
def test_timezone_valid(timezone):
    assert_valid(lambda c: c.update(timezone=timezone))


@pytest.mark.parametrize("timezone", ["", "utc", "Host", "Berlin", "Europe/", "/Europe/Berlin", "Europe Berlin", "GMT"])
def test_timezone_invalid(timezone):
    assert_invalid(lambda c: c.update(timezone=timezone), "timezone must be host, UTC or a zone")


@pytest.mark.parametrize("timezone", [5, None])
def test_timezone_must_be_a_string(timezone):
    assert_invalid(lambda c: c.update(timezone=timezone), "timezone must be a string")


@pytest.mark.parametrize("tags", [[], ["web"], ["web", "prod_1", "a.b", "a+b", "a-b", "_x", "9lives"], ["Web", "web"]])
def test_tags_valid(tags):
    assert_valid(lambda c: c.update(tags=tags))


@pytest.mark.parametrize("tag", ["", "a b", "a;b", "a,b", "-a", "+a", ".a", "ä", "a/b"])
def test_tags_invalid_entry(tag):
    assert_invalid(lambda c: c.update(tags=["ok", tag]), "tags entry must be letters")


@pytest.mark.parametrize("tags", ["web", ["web", 5], None, {"a": "b"}, [None]])
def test_tags_must_be_a_list_of_strings(tags):
    assert_invalid(lambda c: c.update(tags=tags), "tags must be a list of strings")


def test_tags_reject_duplicates():
    assert_invalid(lambda c: c.update(tags=["a", "b", "a"]), "tags must not contain duplicates")


def test_description_length_is_limited():
    assert_valid(lambda c: c.update(description="x" * 8192))
    assert_invalid(lambda c: c.update(description="x" * 8193), "description must be at most 8192 characters")


# --- creation options ------------------------------------------------------------------


@pytest.mark.parametrize("vmid", [100, 200, 12345, 999999999])
def test_vmid_valid(vmid):
    assert_valid(lambda c: c.update(vmid=vmid))


@pytest.mark.parametrize("vmid", [0, 99, -100, 1000000000, "200", True, 100.5, None])
def test_vmid_invalid(vmid):
    assert_invalid(lambda c: c.update(vmid=vmid), "vmid must be an integer between 100 and 999999999")


@pytest.mark.parametrize("node", ["pve", "pve-1", "a", "Node01", "0"])
def test_node_valid(node):
    assert_valid(lambda c: c.update(node=node))


@pytest.mark.parametrize("node", ["", "-pve", "pve-", "pve_1", "pve.local", "a b", "a" * 64])
def test_node_invalid(node):
    assert_invalid(lambda c: c.update(node=node), "node must be a node name")


@pytest.mark.parametrize("node", [5, None])
def test_node_must_be_a_string(node):
    assert_invalid(lambda c: c.update(node=node), "node must be a string")


@pytest.mark.parametrize("pool", ["prod", "pool-1", "a.b_c", "A"])
def test_pool_valid(pool):
    assert_valid(lambda c: c.update(pool=pool))


@pytest.mark.parametrize("pool", ["", "a b", "a/b", "a,b", "ä"])
def test_pool_invalid(pool):
    assert_invalid(lambda c: c.update(pool=pool), "pool must be a pool ID")


@pytest.mark.parametrize(
    "template",
    [
        "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst",
        "local:vztmpl/almalinux-9-default_20240911_amd64.tar.xz",
        "ct:vztmpl/alpine-3.20-default_20240908_amd64.tar.xz",
        "local:vztmpl/a.tar",
        "local:vztmpl/a.tar.gz",
        "local:vztmpl/a.tar.bz2",
        "local:vztmpl/my.custom_template-1.0.tar.zst",
        "local:vztmpl/archive.tar.tar",
        # an absolute path to an archive (the path may also use lzo)
        "/var/lib/vz/template/cache/debian.tar.zst",
        "/root/rootfs.tar",
        "/mnt/templates/custom.tar.lzo",
        "/mnt/with space/custom.tar.gz",
        "/" + "a" * 246 + ".tar.zst",  # exactly 255 characters
    ],
)
def test_ostemplate_valid(template):
    assert len(template) <= 255
    assert_valid(lambda c: c.update(ostemplate=template))


@pytest.mark.parametrize(
    "template",
    [
        "",
        "debian",
        "local:",
        ":vztmpl/a.tar.gz",
        "local:a b",
        "relative/path.tar.gz",
        "local:vztmpl/",
        "local:vztmpl/debian",  # not an archive
        "local:vztmpl/a.zip",
        "local:vztmpl/a.tar.lzo",  # lzo only works for plain paths
        "local:vztmpl/a.tar.Z",
        "local:vztmpl/a.TAR.GZ",  # Proxmox looks at the lowercase suffix only
        "local:vztmpl/a.tar.gz.sig",
        "local:vztmpl/sub/a.tar.gz",
        "local:vztmpl/a b.tar.gz",
        "local:iso/debian.tar.gz",
        "local:snippets/a.tar.gz",
        "1local:vztmpl/a.tar.gz",
        "local:vztmpl/a.tar.gz,extra",
        "/var/lib/vz/template/cache/debian",
        "/var/lib/vz/template/cache/debian.zip",
        "/var/lib/vz/template/cache/debian.tar.Z",
        "/a.tar\n",
        "/a\x00.tar",
        "/" + "a" * 247 + ".tar.zst",  # 256 characters
    ],
)
def test_ostemplate_invalid(template):
    assert_invalid(lambda c: c.update(ostemplate=template), "ostemplate must be a template volume")


@pytest.mark.parametrize(
    "backup",
    [
        "ct:backup/vzdump-lxc-100-2024_01_01-00_00_00.tar.zst",
        "local:backup/vzdump-lxc-100-2024_01_01-00_00_00.tar.gz",
        "local:backup/anything.tgz",
    ],
)
def test_ostemplate_rejects_backups(backup):
    assert_invalid(
        lambda c: c.update(ostemplate=backup),
        "is a backup, and restoring from a backup is not supported",
    )


def test_ostemplate_rejects_stdin():
    assert_invalid(lambda c: c.update(ostemplate="-"), "'-' (read from stdin) is only for restoring")


def test_ostemplate_accepts_the_official_almalinux_template():
    """Listed as Location: system/almalinux-9-default_20240911_amd64.tar.xz in Proxmox's index."""
    assert_valid(lambda c: c.update(ostemplate="local:vztmpl/almalinux-9-default_20240911_amd64.tar.xz"))


@pytest.mark.parametrize("template", [5, None])
def test_ostemplate_must_be_a_string(template):
    assert_invalid(lambda c: c.update(ostemplate=template), "ostemplate must be a string")


@pytest.mark.parametrize("password", ["12345", "a longer password with spaces!", "ä" * 5])
def test_password_valid(password):
    assert_valid(lambda c: c.update(password=password))


@pytest.mark.parametrize("password", ["", "1234"])
def test_password_too_short(password):
    assert_invalid(lambda c: c.update(password=password), "password must be at least 5 characters long")


@pytest.mark.parametrize("password", [12345, None])
def test_password_must_be_a_string(password):
    assert_invalid(lambda c: c.update(password=password), "password must be a string")


ED25519_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
RSA_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7vbqajDhA admin@example.invalid"


@pytest.mark.parametrize(
    "keys",
    [
        [],
        [ED25519_KEY],
        [ED25519_KEY, RSA_KEY],
        [f"{ED25519_KEY} user@workstation"],
        ["ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY= key"],
        ["sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAI"],
    ],
)
def test_ssh_public_keys_valid(keys):
    assert_valid(lambda c: c.update(ssh_public_keys=keys))


@pytest.mark.parametrize(
    "key",
    [
        "",
        "not a key",
        "ssh-ed25519",
        "ssh-ed25519 ",
        "ssh-ed25519 AAAA...",
        "ssh-foo AAAA",
        f"{ED25519_KEY}\n{ED25519_KEY}",
        f"{ED25519_KEY}\n",
    ],
)
def test_ssh_public_keys_invalid(key):
    assert_invalid(
        lambda c: c.update(ssh_public_keys=[key]),
        "ssh_public_keys entries must be single-line OpenSSH public keys",
    )


@pytest.mark.parametrize("keys", [ED25519_KEY, [5], None, {"a": "b"}])
def test_ssh_public_keys_must_be_a_list_of_strings(keys):
    assert_invalid(lambda c: c.update(ssh_public_keys=keys), "ssh_public_keys must be a list of strings")


def test_ssh_public_keys_reject_duplicates():
    assert_invalid(
        lambda c: c.update(ssh_public_keys=[ED25519_KEY, ED25519_KEY]),
        "ssh_public_keys must not contain duplicates",
    )


# --- features --------------------------------------------------------------------------


@pytest.mark.parametrize("flag", ["force_rw_sys", "fuse", "keyctl", "mknod", "nesting"])
@pytest.mark.parametrize("value", [True, False])
def test_feature_flags_valid(flag, value):
    assert_valid(lambda c: c["features"][0].update({flag: value}))


@pytest.mark.parametrize("flag", ["force_rw_sys", "fuse", "keyctl", "mknod", "nesting"])
@pytest.mark.parametrize("value", [1, "yes", None])
def test_feature_flags_invalid(flag, value):
    assert_invalid(lambda c: c["features"][0].update({flag: value}), f"features: {flag} must be true or false")


@pytest.mark.parametrize("mount", [[], ["nfs"], ["nfs", "cifs", "ext4", "fuse_x"]])
def test_features_mount_valid(mount):
    assert_valid(lambda c: c["features"][0].update(mount=mount))


@pytest.mark.parametrize("fstype", ["", "nfs;cifs", "nfs cifs", "fuse.sshfs", "nf-s", "ä"])
def test_features_mount_invalid_entry(fstype):
    assert_invalid(
        lambda c: c["features"][0].update(mount=["nfs", fstype]),
        "features: mount entry must be a file system type",
    )


@pytest.mark.parametrize("mount", ["nfs", [5], None])
def test_features_mount_must_be_a_list_of_strings(mount):
    assert_invalid(lambda c: c["features"][0].update(mount=mount), "features: mount must be a list of strings")


def test_features_mount_rejects_duplicates():
    assert_invalid(
        lambda c: c["features"][0].update(mount=["nfs", "nfs"]),
        "features: mount must not contain duplicates",
    )


# --- cpu limit and units ---------------------------------------------------------------


@pytest.mark.parametrize("options", [{}, {"cores": 2}, {"limit": 1.5}, {"units": 512}])
def test_cpu_options_are_optional(options):
    assert_valid(lambda c: c.update(cpu=[options]))


@pytest.mark.parametrize("limit", [0, 0.5, 2, 8192, 8192.0])
def test_cpu_limit_valid(limit):
    assert_valid(lambda c: c["cpu"][0].update(limit=limit))


@pytest.mark.parametrize("limit", [-1, -0.1, 8193, "2", True, None, float("nan"), float("inf")])
def test_cpu_limit_invalid(limit):
    assert_invalid(lambda c: c["cpu"][0].update(limit=limit), "cpu: limit must be a number between 0 and 8192")


@pytest.mark.parametrize("units", [0, 100, 1024, 500000])
def test_cpu_units_valid(units):
    assert_valid(lambda c: c["cpu"][0].update(units=units))


@pytest.mark.parametrize("units", [-1, 500001, "100", 100.5, True, None])
def test_cpu_units_invalid(units):
    assert_invalid(lambda c: c["cpu"][0].update(units=units), "cpu: units must be an integer between 0 and")


# --- startup ---------------------------------------------------------------------------


@pytest.mark.parametrize("startup", [{}, {"order": 1}, {"order": 0, "up": 30, "down": 60}, {"up": 0}, {"down": 120}])
def test_startup_valid(startup):
    assert_valid(lambda c: c.update(startup=[startup]))


@pytest.mark.parametrize("key", ["order", "up", "down"])
@pytest.mark.parametrize("value", [-1, "1", True, 1.5, None])
def test_startup_invalid(key, value):
    assert_invalid(lambda c: c.update(startup=[{key: value}]), f"startup: {key} must be an integer at least 0")


def test_startup_rejects_unknown_option():
    assert_invalid(lambda c: c.update(startup=[{"delay": 1}]), "startup: unknown option(s): delay")


def test_startup_must_be_a_single_block():
    assert_invalid(lambda c: c.update(startup=[{}, {}]), "only one startup block is allowed")
    assert_invalid(lambda c: c.update(startup="order=1"), "startup must be a block")


# --- rootfs and mount points: all volume options ---------------------------------------


def rootfs(config: dict[str, Any]) -> dict[str, Any]:
    return config["rootfs"][0]


def srv(config: dict[str, Any]) -> dict[str, Any]:
    return config["mount_point"][0]["/srv"]


VOLUME_BLOCKS = [pytest.param(rootfs, id="rootfs"), pytest.param(srv, id="mount_point")]


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
@pytest.mark.parametrize("volume", ["ct:subvol-100-disk-0", "local-lvm:vm-100-disk-0", "/mnt/data", "/srv/share"])
def test_existing_volume_or_bind_mount_is_valid(block, volume):
    def mutate(c):
        target = block(c)
        target.pop("storage")
        target["volume"] = volume

    assert_valid(mutate)


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
@pytest.mark.parametrize(
    "volume",
    ["", "subvol", "ct:", ":x", "/a/../b", "/a/./b", "/..", "/a/..", "../a", "/a b", "/a,b", "rel/path"],
)
def test_volume_invalid(block, volume):
    def mutate(c):
        target = block(c)
        target.pop("storage")
        target["volume"] = volume

    assert_invalid(mutate, "volume must be a volume ID like local-lvm:subvol-100-disk-0")


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
@pytest.mark.parametrize("volume", [5, None, ["ct:x"]])
def test_volume_must_be_a_string(block, volume):
    def mutate(c):
        target = block(c)
        target.pop("storage")
        target["volume"] = volume

    assert_invalid(mutate, "volume must be a string")


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
def test_volume_cannot_be_combined_with_storage(block):
    assert_invalid(
        lambda c: block(c).update(volume="ct:subvol-100-disk-0"),
        "volume cannot be combined with storage",
    )


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
def test_volume_does_not_need_a_size(block):
    def mutate(c):
        target = block(c)
        target.pop("storage")
        target.pop("size")
        target["volume"] = "ct:subvol-100-disk-0"

    assert_valid(mutate)


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
@pytest.mark.parametrize("flag", ["acl", "quota", "replicate", "read_only", "shared"])
@pytest.mark.parametrize("value", [True, False])
def test_volume_flags_valid(block, flag, value):
    assert_valid(lambda c: block(c).update({flag: value}))


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
@pytest.mark.parametrize("flag", ["acl", "quota", "replicate", "read_only", "shared"])
@pytest.mark.parametrize("value", [1, "yes", None])
def test_volume_flags_invalid(block, flag, value):
    assert_invalid(lambda c: block(c).update({flag: value}), f"{flag} must be true or false")


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
@pytest.mark.parametrize(
    "idmap",
    [
        "passthrough",
        "u:0:100000:65536",
        "g:100:50:5",
        "u:0:100000:1;g:0:100000:1",
        "u:123:456:1;u:200:900:10;g:1:1:1",
    ],
)
def test_idmap_valid(block, idmap):
    assert_valid(lambda c: block(c).update(idmap=idmap))


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
@pytest.mark.parametrize(
    "idmap",
    ["", "x:0:1:1", "u:0:1:0", "u:a:1:1", "passthrough;u:0:1:1", "u:0:1:1;", " passthrough", "u:0:1"],
)
def test_idmap_invalid(block, idmap):
    assert_invalid(lambda c: block(c).update(idmap=idmap), "idmap must be passthrough or")


@pytest.mark.parametrize("block", VOLUME_BLOCKS)
def test_idmap_must_be_a_string(block):
    assert_invalid(lambda c: block(c).update(idmap=5), "idmap must be a string")


@pytest.mark.parametrize("flag", ["backup", "keepattrs"])
@pytest.mark.parametrize("value", [True, False])
def test_mount_point_only_flags_valid(flag, value):
    assert_valid(lambda c: srv(c).update({flag: value}))


@pytest.mark.parametrize("flag", ["backup", "keepattrs"])
@pytest.mark.parametrize("value", [1, "yes", None])
def test_mount_point_only_flags_invalid(flag, value):
    assert_invalid(lambda c: srv(c).update({flag: value}), f"{flag} must be true or false")


@pytest.mark.parametrize("flag", ["backup", "keepattrs"])
def test_rootfs_rejects_mount_point_only_flags(flag):
    assert_invalid(lambda c: rootfs(c).update({flag: True}), f"rootfs: unknown option(s): {flag}")


def test_mount_point_can_bind_mount_a_host_directory():
    assert_valid(
        lambda c: c["mount_point"].append({"/mnt/media": {"volume": "/srv/media", "read_only": True, "shared": True}})
    )


# --- device blocks ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "options",
    [
        {},
        {"deny_write": True},
        {"mode": "0660"},
        {"gid": 100, "uid": 0},
        {"deny_write": False, "gid": 0, "mode": "0777", "uid": 1000},
    ],
)
def test_device_block_valid(options):
    assert_valid(lambda c: c.update(device=[{"/dev/fuse": options}]))


@pytest.mark.parametrize("path", ["fuse", "/etc/passwd", "/dev", "/dev/", "/dev/../x", "/dev/a b"])
def test_device_block_label_invalid(path):
    assert_invalid(lambda c: c.update(device=[{path: {}}]), "device: label must be a path like /dev/net/tun")


@pytest.mark.parametrize("mode", ["660", "0888", "07777", "0 66", "0660 ", ""])
def test_device_mode_invalid(mode):
    assert_invalid(lambda c: c.update(device=[{"/dev/fuse": {"mode": mode}}]), "mode must be an octal mode")


@pytest.mark.parametrize("mode", [660, None, True])
def test_device_mode_must_be_a_string(mode):
    assert_invalid(lambda c: c.update(device=[{"/dev/fuse": {"mode": mode}}]), "mode must be a string")


@pytest.mark.parametrize("key", ["gid", "uid"])
@pytest.mark.parametrize("value", [-1, "1", True, 1.5, None])
def test_device_ids_invalid(key, value):
    assert_invalid(
        lambda c: c.update(device=[{"/dev/fuse": {key: value}}]),
        f"{key} must be an integer at least 0",
    )


@pytest.mark.parametrize("value", [1, "yes", None])
def test_device_deny_write_invalid(value):
    assert_invalid(
        lambda c: c.update(device=[{"/dev/fuse": {"deny_write": value}}]),
        "deny_write must be true or false",
    )


def test_device_block_rejects_unknown_option():
    assert_invalid(
        lambda c: c.update(device=[{"/dev/fuse": {"path": "/dev/x"}}]),
        'device "/dev/fuse": unknown option(s): path',
    )


def test_device_block_duplicates_are_rejected():
    assert_invalid(
        lambda c: c.update(device=[{"/dev/fuse": {}}, {"/dev/fuse": {"mode": "0660"}}]),
        'duplicate device "/dev/fuse"',
    )
    assert_invalid(
        lambda c: c.update(device=[{"/dev/net/tun": {"mode": "0660"}}]),
        'device "/dev/net/tun": already listed in devices',
    )


@pytest.mark.parametrize("value", ["/dev/fuse", [{"/dev/fuse": "x"}], ["/dev/fuse"], [{"a": {}, "b": {}}]])
def test_device_must_be_a_labelled_block(value):
    assert_invalid(lambda c: c.update(device=value), "device must be a labelled block")


def test_at_most_256_devices():
    many = [f"/dev/test{i}" for i in range(256)]
    assert_valid(lambda c: c.update(devices=many))
    assert_valid(lambda c: c.update(devices=many[:255], device=[{"/dev/other": {}}]))
    assert_invalid(
        lambda c: c.update(devices=many, device=[{"/dev/other": {}}]),
        "at most 256 devices can be passed through, got 257",
    )


# --- network: all options --------------------------------------------------------------


def test_network_type_valid():
    assert_valid(lambda c: net0(c).update(type="veth"))


@pytest.mark.parametrize("value", ["tap", "", "VETH", 5, None])
def test_network_type_invalid(value):
    assert_invalid(lambda c: net0(c).update(type=value), "type must be one of veth")


@pytest.mark.parametrize("ip", ["dhcp", "manual", "192.0.2.10/24", "10.0.0.1/8", "192.0.2.10/32", "192.0.2.0/24"])
def test_network_ip_valid(ip):
    assert_valid(lambda c: net0(c).update(ip=ip))


@pytest.mark.parametrize(
    "ip",
    [
        "auto",
        "DHCP",
        "192.0.2.10",
        "192.0.2.10/7",
        "192.0.2.10/33",
        "192.0.2.10/",
        "192.0.2.10/24 ",
        "192.0.2.10/24/8",
        "2001:db8::1/64",
        "300.0.0.1/24",
        "",
    ],
)
def test_network_ip_invalid(ip):
    assert_invalid(lambda c: net0(c).update(ip=ip), "ip must be an IPv4 address with prefix length")


@pytest.mark.parametrize("ip", [5, None])
def test_network_ip_must_be_a_string(ip):
    assert_invalid(lambda c: net0(c).update(ip=ip), "ip must be a string")


@pytest.mark.parametrize("ip6", ["auto", "dhcp", "manual", "2001:db8::10/64", "fd00::1/8", "2001:db8::10/128"])
def test_network_ip6_valid(ip6):
    assert_valid(lambda c: net0(c).update(ip6=ip6))


@pytest.mark.parametrize(
    "ip6",
    [
        "static",
        "2001:db8::10",
        "2001:db8::10/7",
        "2001:db8::10/129",
        "2001:db8::10/",
        "192.0.2.1/24",
        "::1%eth0/64",
        "",
    ],
)
def test_network_ip6_invalid(ip6):
    assert_invalid(lambda c: net0(c).update(ip6=ip6), "ip6 must be an IPv6 address with prefix length")


@pytest.mark.parametrize("gateway", ["192.0.2.1", "10.0.0.254"])
def test_network_gateway_valid(gateway):
    assert_valid(lambda c: net0(c).update(gateway=gateway))


@pytest.mark.parametrize("gateway", ["2001:db8::1", "192.0.2.1/24", "gw", "", "192.0.2.256"])
def test_network_gateway_invalid(gateway):
    assert_invalid(lambda c: net0(c).update(gateway=gateway), "gateway must be an IPv4 address")


@pytest.mark.parametrize("gateway6", ["2001:db8::1", "fe80::1", "::1"])
def test_network_gateway6_valid(gateway6):
    assert_valid(lambda c: net0(c).update(gateway6=gateway6))


@pytest.mark.parametrize("gateway6", ["192.0.2.1", "2001:db8::1/64", "fe80::1%eth0", "gw", "", "2001:db8::zz"])
def test_network_gateway6_invalid(gateway6):
    assert_invalid(lambda c: net0(c).update(gateway6=gateway6), "gateway6 must be an IPv6 address")


@pytest.mark.parametrize("key", ["gateway", "gateway6"])
@pytest.mark.parametrize("value", [5, None])
def test_network_gateways_must_be_strings(key, value):
    assert_invalid(lambda c: net0(c).update({key: value}), f"{key} must be a string")


@pytest.mark.parametrize("mtu", [64, 1500, 9000, 65535])
def test_network_mtu_valid(mtu):
    assert_valid(lambda c: net0(c).update(mtu=mtu))


@pytest.mark.parametrize("mtu", [0, 63, 65536, "1500", True, 1500.5, None])
def test_network_mtu_invalid(mtu):
    assert_invalid(lambda c: net0(c).update(mtu=mtu), "mtu must be an integer between 64 and 65535")


@pytest.mark.parametrize("tag", [1, 100, 4094])
def test_network_vlan_tag_valid(tag):
    assert_valid(lambda c: net0(c).update(vlan_tag=tag))


@pytest.mark.parametrize("tag", [0, 4095, -1, "10", True, 10.5, None])
def test_network_vlan_tag_invalid(tag):
    assert_invalid(lambda c: net0(c).update(vlan_tag=tag), "vlan_tag must be an integer between 1 and 4094")


@pytest.mark.parametrize("trunks", [[], [10], [10, 20, 30], [1, 4094]])
def test_network_trunks_valid(trunks):
    assert_valid(lambda c: net0(c).update(trunks=trunks))


@pytest.mark.parametrize("trunks", ["10;20", 10, None, {"a": 1}])
def test_network_trunks_must_be_a_list(trunks):
    assert_invalid(lambda c: net0(c).update(trunks=trunks), "trunks must be a list of VLAN IDs")


@pytest.mark.parametrize("vlan", [0, 4095, "10", True, 1.5, None])
def test_network_trunks_invalid_entry(vlan):
    assert_invalid(lambda c: net0(c).update(trunks=[10, vlan]), "trunks entry must be an integer between 1")


def test_network_trunks_reject_duplicates():
    assert_invalid(lambda c: net0(c).update(trunks=[10, 20, 10]), "trunks must not contain duplicates")


@pytest.mark.parametrize("rate", [0, 1, 12.5, 1000])
def test_network_rate_limit_valid(rate):
    assert_valid(lambda c: net0(c).update(rate_limit=rate))


@pytest.mark.parametrize("rate", [1_000_001, float("inf")])
def test_network_rate_limit_above_the_ceiling_is_refused(rate):
    assert_invalid(lambda c: net0(c).update(rate_limit=rate), "rate_limit must be a number between 0 and 1000000")


@pytest.mark.parametrize("rate", [-1, -0.5, "10", True, None, float("nan")])
def test_network_rate_limit_invalid(rate):
    assert_invalid(lambda c: net0(c).update(rate_limit=rate), "rate_limit must be a number")


@pytest.mark.parametrize("flag", ["link_down", "host_managed"])
@pytest.mark.parametrize("value", [True, False])
def test_network_extra_flags_valid(flag, value):
    assert_valid(lambda c: net0(c).update({flag: value}))


@pytest.mark.parametrize("flag", ["link_down", "host_managed"])
@pytest.mark.parametrize("value", [1, "yes", None])
def test_network_extra_flags_invalid(flag, value):
    assert_invalid(lambda c: net0(c).update({flag: value}), f"{flag} must be true or false")


def test_network_with_every_option_is_valid():
    assert_valid(
        lambda c: net0(c).update(
            type="veth",
            firewall=True,
            mac_address="BC:24:11:BB:F1:46",
            mtu=1500,
            ip="192.0.2.10/24",
            gateway="192.0.2.1",
            ip6="2001:db8::10/64",
            gateway6="2001:db8::1",
            vlan_tag=100,
            trunks=[10, 20],
            rate_limit=12.5,
            link_down=False,
            host_managed=True,
        )
    )


# --- firewall options, aliases and IP sets ---------------------------------------------


@pytest.mark.parametrize("key", ["dhcp", "ipfilter", "macfilter", "ndp"])
@pytest.mark.parametrize("value", [True, False])
def test_firewall_extra_flags_valid(key, value):
    assert_valid(lambda c: c["firewall"][0].update({key: value}))


@pytest.mark.parametrize("key", ["dhcp", "ipfilter", "macfilter", "ndp"])
@pytest.mark.parametrize("value", [1, "true", None])
def test_firewall_extra_flags_invalid(key, value):
    assert_invalid(lambda c: c["firewall"][0].update({key: value}), f"firewall: {key} must be true or false")


LOG_LEVEL_NAMES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug", "nolog"]


@pytest.mark.parametrize("key", ["log_level_in", "log_level_out"])
@pytest.mark.parametrize("level", LOG_LEVEL_NAMES)
def test_firewall_log_level_valid(key, level):
    assert_valid(lambda c: c["firewall"][0].update({key: level}))


@pytest.mark.parametrize("key", ["log_level_in", "log_level_out"])
@pytest.mark.parametrize("level", ["INFO", "verbose", "", 5, None])
def test_firewall_log_level_invalid(key, level):
    assert_invalid(lambda c: c["firewall"][0].update({key: level}), f"firewall: {key} must be one of")


@pytest.mark.parametrize("key", ["policy_in", "policy_out"])
@pytest.mark.parametrize("policy", ["ACCEPT", "REJECT", "DROP"])
def test_firewall_policy_valid(key, policy):
    assert_valid(lambda c: c["firewall"][0].update({key: policy}))


@pytest.mark.parametrize("key", ["policy_in", "policy_out"])
@pytest.mark.parametrize("policy", ["accept", "DENY", "", 5, None])
def test_firewall_policy_invalid(key, policy):
    assert_invalid(lambda c: c["firewall"][0].update({key: policy}), f"firewall: {key} must be one of")


def add_alias(config: dict[str, Any], name: str, **fields: Any) -> None:
    config["firewall"][0].setdefault("alias", []).append({name: fields})


def add_ipset(config: dict[str, Any], name: str, **fields: Any) -> None:
    config["firewall"][0].setdefault("ipset", []).append({name: fields})


@pytest.mark.parametrize("name", ["ab", "lan_1", "a-b", "Lan", "A" + "b" * 63])
def test_alias_name_valid(name):
    assert_valid(lambda c: add_alias(c, name, cidr="192.0.2.0/24"))


@pytest.mark.parametrize("name", ["", "a", "1lan", "la n", "a" * 65, "lan.x", "-lan"])
def test_alias_name_invalid(name):
    assert_invalid(lambda c: add_alias(c, name, cidr="192.0.2.0/24"), "firewall alias: label must be a name")


@pytest.mark.parametrize(
    "cidr",
    [
        "192.0.2.1",
        "192.0.2.0/24",
        "192.0.2.5/24",  # host bits are cleaned by Proxmox
        "2001:db8::1",
        "2001:db8::/32",
        "0.0.0.0/0",
    ],
)
def test_alias_cidr_valid(cidr):
    assert_valid(lambda c: add_alias(c, "lan", cidr=cidr))


@pytest.mark.parametrize(
    "cidr",
    [
        "",
        "example.local",
        "lan",
        "192.0.2.1/33",
        "2001:db8::/129",
        "192.0.2.1-192.0.2.5",
        "192.0.2.1,192.0.2.2",
        "192.0.2.1/",
        "fe80::1%eth0",
    ],
)
def test_alias_cidr_invalid(cidr):
    assert_invalid(lambda c: add_alias(c, "lan", cidr=cidr), "cidr must be an IP address or CIDR")


def test_alias_cidr_must_be_a_string():
    assert_invalid(lambda c: add_alias(c, "lan", cidr=5), "cidr must be a string")


def test_alias_requires_cidr():
    assert_invalid(lambda c: add_alias(c, "lan"), 'firewall alias "lan": cidr is required')


def test_alias_rejects_unknown_option():
    assert_invalid(
        lambda c: add_alias(c, "lan", cidr="192.0.2.1", note="x"),
        'firewall alias "lan": unknown option(s): note',
    )


def test_alias_names_are_unique_ignoring_case():
    def mutate(c):
        add_alias(c, "lan", cidr="192.0.2.0/24")
        add_alias(c, "LAN", cidr="198.51.100.0/24")

    assert_invalid(mutate, "duplicate alias name (names are case-insensitive)")


def test_alias_label_duplicates_are_rejected():
    def mutate(c):
        add_alias(c, "lan", cidr="192.0.2.0/24")
        add_alias(c, "lan", cidr="198.51.100.0/24")

    assert_invalid(mutate, 'duplicate alias "lan"')


@pytest.mark.parametrize("comment", ["", "LAN behind the router", "ünïcode"])
def test_comments_valid(comment):
    assert_valid(lambda c: add_alias(c, "lan", cidr="192.0.2.0/24", comment=comment))
    assert_valid(lambda c: add_ipset(c, "set1", comment=comment))
    assert_valid(lambda c: add_in_rule(c, comment=comment))


@pytest.mark.parametrize("comment", ["a\nb", "a\rb", "a\r\nb"])
def test_comments_must_be_single_line(comment):
    for add in (
        lambda c: add_alias(c, "lan", cidr="192.0.2.0/24", comment=comment),
        lambda c: add_ipset(c, "set1", comment=comment),
        lambda c: add_in_rule(c, comment=comment),
    ):
        assert_invalid(add, "comment must not contain a line break")


@pytest.mark.parametrize("comment", [5, None, ["x"]])
def test_comments_must_be_strings(comment):
    assert_invalid(
        lambda c: add_alias(c, "lan", cidr="192.0.2.0/24", comment=comment),
        "comment must be a string",
    )


def test_alias_must_be_a_labelled_block():
    assert_invalid(lambda c: c["firewall"][0].update(alias="lan"), "alias must be a labelled block")


@pytest.mark.parametrize("name", ["ab", "trusted", "ipfilter-net0", "Set_1", "A" + "b" * 63])
def test_ipset_name_valid(name):
    assert_valid(lambda c: add_ipset(c, name))


@pytest.mark.parametrize("name", ["", "a", "1set", "se t", "a" * 65, "set.x"])
def test_ipset_name_invalid(name):
    assert_invalid(lambda c: add_ipset(c, name), "firewall ipset: label must be a name")


def test_ipset_with_entries_is_valid():
    assert_valid(
        lambda c: add_ipset(
            c,
            "trusted",
            comment="trusted hosts",
            entry=[
                {"cidr": "192.0.2.1"},
                {"cidr": "198.51.100.0/24", "comment": "office"},
                {"cidr": "lan", "nomatch": True},
                {"cidr": "dc/lan"},
                {"cidr": "guest/lan", "nomatch": False},
                {"cidr": "2001:db8::/32"},
            ],
        )
    )


@pytest.mark.parametrize("cidr", ["", "a", "1.2.3", "192.0.2.1/33", "192.0.2.1,192.0.2.2", "a b"])
def test_ipset_entry_cidr_invalid(cidr):
    assert_invalid(
        lambda c: add_ipset(c, "trusted", entry=[{"cidr": cidr}]),
        "cidr must be an IP address, CIDR network or alias",
    )


def test_ipset_entry_requires_cidr():
    assert_invalid(
        lambda c: add_ipset(c, "trusted", entry=[{"comment": "x"}]),
        'firewall ipset "trusted" entry #1: cidr is required',
    )


@pytest.mark.parametrize("nomatch", [1, "yes", None])
def test_ipset_entry_nomatch_invalid(nomatch):
    assert_invalid(
        lambda c: add_ipset(c, "trusted", entry=[{"cidr": "192.0.2.1", "nomatch": nomatch}]),
        "nomatch must be true or false",
    )


def test_ipset_entry_rejects_unknown_option():
    assert_invalid(
        lambda c: add_ipset(c, "trusted", entry=[{"cidr": "192.0.2.1", "ttl": 5}]),
        "entry #1: unknown option(s): ttl",
    )


def test_ipset_rejects_unknown_option():
    assert_invalid(
        lambda c: add_ipset(c, "trusted", members=["192.0.2.1"]),
        'firewall ipset "trusted": unknown option(s): members',
    )


@pytest.mark.parametrize("entry", ["192.0.2.1", ["192.0.2.1"], 5, None])
def test_ipset_entry_must_be_a_block(entry):
    assert_invalid(lambda c: add_ipset(c, "trusted", entry=entry), "entry must be a block")


def test_ipset_names_must_be_unique():
    def mutate(c):
        add_ipset(c, "trusted")
        add_ipset(c, "trusted")

    assert_invalid(mutate, 'duplicate ipset "trusted"')


def test_ipset_must_be_a_labelled_block():
    assert_invalid(lambda c: c["firewall"][0].update(ipset="x"), "ipset must be a labelled block")


# --- firewall rule: comment, log, source, sport, icmp_type, macro -----------------------


@pytest.mark.parametrize("level", LOG_LEVEL_NAMES)
def test_rule_log_valid(level):
    assert_valid(lambda c: add_in_rule(c, log=level))


@pytest.mark.parametrize("level", ["INFO", "verbose", "", 5, None])
def test_rule_log_invalid(level):
    assert_invalid(lambda c: add_in_rule(c, log=level), "log must be one of")


def test_group_rule_supports_comment_but_not_log():
    assert_valid(lambda c: add_rule(c, type="group", action="http", comment="web servers"))
    assert_invalid(lambda c: add_rule(c, type="group", action="http", log="info"), "unknown option(s): log")


@pytest.mark.parametrize("source", ["192.0.2.1", "192.0.2.0/24,198.51.100.7", "192.0.2.1-192.0.2.9", "lan", "+trusted"])
def test_rule_source_valid(source):
    assert_valid(lambda c: add_in_rule(c, source=source))


@pytest.mark.parametrize(
    "source", ["", "not an ip", "192.0.2.1/24", "192.0.2.1,2001:db8::1", "+a", "192.0.2.9-192.0.2.1"]
)
def test_rule_source_invalid(source):
    assert_invalid(lambda c: add_in_rule(c, source=source), "invalid source")


def test_rule_source_must_be_a_string():
    assert_invalid(lambda c: add_in_rule(c, source=5), "source must be a string")


def test_rule_source_and_dest_ip_versions_must_agree():
    assert_invalid(
        lambda c: add_in_rule(c, source="192.0.2.1", dest="2001:db8::1"),
        "conflicting IP versions: source '192.0.2.1' is IPv4, dest '2001:db8::1' is IPv6",
    )
    assert_invalid(
        lambda c: add_in_rule(c, source="2001:db8::/32", ipversion=4),
        "source '2001:db8::/32' is IPv6, ipversion is IPv4",
    )
    assert_valid(lambda c: add_in_rule(c, source="192.0.2.1", dest="198.51.100.0/24", ipversion=4))
    assert_valid(lambda c: add_in_rule(c, source="lan", dest="2001:db8::1"))


@pytest.mark.parametrize("sport", [0, 1024, "1024:65535", "80,443", "http", 65535])
def test_rule_sport_valid(sport):
    assert_valid(lambda c: add_in_rule(c, proto="tcp", sport=sport))


@pytest.mark.parametrize("sport", [-1, 65536, "85:80", "80,", "nosuchservice", True, None, ""])
def test_rule_sport_invalid(sport):
    assert_invalid(lambda c: add_in_rule(c, proto="udp", sport=sport), "invalid sport")


def test_rule_sport_requires_a_protocol_with_ports():
    assert_invalid(lambda c: add_in_rule(c, sport=80), "sport requires proto")
    assert_invalid(lambda c: add_in_rule(c, proto="icmp", sport=80), "does not support ports")
    assert_valid(lambda c: add_in_rule(c, proto="udp", sport=5353, dport=5353))


@pytest.mark.parametrize("name", sorted(ICMP_TYPE_NAMES))
def test_rule_icmp_type_accepts_every_icmp_name(name):
    assert_valid(lambda c: add_in_rule(c, proto="icmp", icmp_type=name))


@pytest.mark.parametrize("name", sorted(ICMPV6_TYPE_NAMES))
@pytest.mark.parametrize("proto", ["icmpv6", "ipv6-icmp"])
def test_rule_icmp_type_accepts_every_icmpv6_name(proto, name):
    assert_valid(lambda c: add_in_rule(c, proto=proto, icmp_type=name))


@pytest.mark.parametrize("name", ["", "ECHO-REQUEST", "echo_request", "8", "nonsense"])
def test_rule_icmp_type_unknown(name):
    assert_invalid(lambda c: add_in_rule(c, proto="icmp", icmp_type=name), "unknown icmp_type")


def test_rule_icmp_type_must_match_the_protocol():
    # "neighbor-solicitation" only exists for ICMPv6, "echo-reply" for ICMP and ICMPv6
    assert_invalid(
        lambda c: add_in_rule(c, proto="icmp", icmp_type="neighbor-solicitation"),
        "unknown icmp_type 'neighbor-solicitation' for proto 'icmp'",
    )
    assert_invalid(
        lambda c: add_in_rule(c, proto="ipv6-icmp", icmp_type="network-unreachable"),
        "unknown icmp_type 'network-unreachable' for proto 'ipv6-icmp'",
    )


@pytest.mark.parametrize("proto", [None, "tcp", "udp", "gre", "1", "58"])
def test_rule_icmp_type_requires_an_icmp_protocol(proto):
    fields = {"icmp_type": "echo-request"}
    if proto is not None:
        fields["proto"] = proto
    assert_invalid(lambda c: add_in_rule(c, **fields), "icmp_type requires proto icmp, icmpv6 or ipv6-icmp")


def test_rule_icmp_type_must_be_a_string():
    assert_invalid(lambda c: add_in_rule(c, proto="icmp", icmp_type=8), "icmp_type must be a string")


def test_rule_icmp_type_cannot_be_combined_with_dport():
    assert_invalid(
        lambda c: add_in_rule(c, proto="icmp", icmp_type="echo-request", dport=80),
        "does not support ports",
    )


# --- lxc -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule",
    ["a", "c 10:200 rwm", "b *:* m", "c *:* r", "c 1:3 wr", "b 8:0 rw", "c 226:128 rwm"],
)
def test_lxc_cgroup2_device_rule_valid(rule):
    assert_valid(lambda c: c["lxc"][0]["cgroup2"][0].update(devices_allow=[rule]))
    assert_valid(lambda c: c["lxc"][0]["cgroup2"][0].update(devices_deny=[rule]))


@pytest.mark.parametrize(
    "rule",
    [
        "",
        "x",
        "c",
        "c 10:200",
        "c 10:200 ",
        "c 10:200 x",
        "c 10:200 rr",
        "c 10:200 rwmw",
        "p 10:200 rwm",
        "c 10 rwm",
        "c a:b rwm",
        "c -1:0 rwm",
        "c *:*:* rwm",
        "a rwm",
        "A",
        " c 10:200 rwm",
    ],
)
@pytest.mark.parametrize("key", ["devices_allow", "devices_deny"])
def test_lxc_cgroup2_device_rule_invalid(key, rule):
    assert_invalid(
        lambda c: c["lxc"][0]["cgroup2"][0].update({key: [rule]}),
        f"lxc.cgroup2: {key}: rule must be",
    )


@pytest.mark.parametrize("key", ["devices_allow", "devices_deny"])
@pytest.mark.parametrize("value", ["c 10:200 rwm", [5], None, {"a": 1}])
def test_lxc_cgroup2_devices_must_be_a_list_of_strings(key, value):
    assert_invalid(
        lambda c: c["lxc"][0]["cgroup2"][0].update({key: value}),
        f"lxc.cgroup2: {key} must be a list of strings",
    )


@pytest.mark.parametrize("key", ["devices_allow", "devices_deny"])
def test_lxc_cgroup2_devices_reject_duplicates(key):
    assert_invalid(
        lambda c: c["lxc"][0]["cgroup2"][0].update({key: ["c 1:3 rw", "c 1:3 rw"]}),
        f"lxc.cgroup2: {key} must not contain duplicates",
    )


def test_lxc_block_may_be_empty_or_omitted():
    assert_valid(lambda c: c.update(lxc=[{}]))
    assert_valid(lambda c: c.update(lxc=[{"cgroup2": [{}]}]))
    assert_valid(lambda c: c.update(lxc=[{"cgroup2": [{"devices_allow": []}]}]))
    assert_valid(lambda c: c.pop("lxc"))


def test_lxc_rejects_unknown_options():
    assert_invalid(lambda c: c["lxc"][0].update(bogus=1), "lxc: unknown option(s): bogus")
    assert_invalid(lambda c: c["lxc"][0]["cgroup2"][0].update(bogus=1), "cgroup2: unknown option(s): bogus")


def test_lxc_and_cgroup2_allow_only_one_block():
    assert_invalid(lambda c: c.update(lxc=c["lxc"] * 2), "only one lxc block is allowed")
    assert_invalid(
        lambda c: c["lxc"][0].update(cgroup2=c["lxc"][0]["cgroup2"] * 2),
        "only one cgroup2 block is allowed",
    )


@pytest.mark.parametrize("value", ["x", 5, None, {"a": 1}])
def test_lxc_and_cgroup2_must_be_blocks(value):
    assert_invalid(lambda c: c.update(lxc=value), "lxc must be a block")
    assert_invalid(lambda c: c["lxc"][0].update(cgroup2=value), "cgroup2 must be a block")


@pytest.mark.parametrize("path", ["/dev/a;b", "/dev/a=b", "/dev/a$b", "/dev/a'b", "/dev/ä"])
def test_device_paths_must_be_ones_that_can_be_written_into_the_config_file(path):
    assert_invalid(lambda c: c.update(devices=[path]), "devices: expected a path like /dev/net/tun")


@pytest.mark.parametrize("value", [True, False])
def test_boot_valid(value):
    assert_valid(lambda c: c.update(boot=value))


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_boot_invalid(value):
    assert_invalid(lambda c: c.update(boot=value), "boot must be true or false")


# --- the password, read when applying --------------------------------------------------------


def test_password_env_and_password_file_are_valid():
    assert_valid(lambda c: (c.pop("password", None), c.update(password_env="CT_ROOT_PW")))
    assert_valid(lambda c: (c.pop("password", None), c.update(password_file="/run/secrets/pw")))
    assert_valid(lambda c: (c.pop("password", None), c.update(password_file="~/pw")))


@pytest.mark.parametrize("name", ["PROXMOX_TOKEN_VALUE", "proxmox_token_name", "OTHER_TOKEN_VALUE"])
def test_password_env_may_not_name_the_api_token(name):
    assert_invalid(lambda c: (c.pop("password", None), c.update(password_env=name)), "must not name the PVE API token")


@pytest.mark.parametrize("name", ["1ABC", "A-B", "", "A B", 5])
def test_password_env_must_name_a_variable(name):
    assert_invalid(lambda c: (c.pop("password", None), c.update(password_env=name)), "password_env must")


@pytest.mark.parametrize("path", ["relative/pw", "pw", "/a\nb"])
def test_password_file_must_be_an_absolute_path(path):
    assert_invalid(
        lambda c: (c.pop("password", None), c.update(password_file=path)), "password_file must be an absolute"
    )


def test_only_one_way_to_give_the_password():
    assert_invalid(lambda c: c.update(password="hunter22", password_env="PW"), "set only one of password, password_env")


# --- bootstrap variables -------------------------------------------------------------------------


def bootstrap_config(**block):
    return {**sample(), "bootstrap": [block]}


def test_bootstrap_variables_are_validated_and_their_placeholders_checked():
    validate_ct_config(bootstrap_config(variables={"A": "x", "B": 2, "C": True}, boot=["{{ A }}{{B}} \\{{ Z }}"]))


@pytest.mark.parametrize(
    ("block", "message"),
    [
        ({"variables": ["A=1"]}, "variables must be a map"),
        ({"variables": {"1A": "x"}}, "variable name must be"),
        ({"variables": {"A-B": "x"}}, "variable name must be"),
        ({"variables": {"A": ["x"]}}, "variable A must be a string, number or boolean"),
        ({"variables": {"A": "x\0"}}, "variable A must be a string, number or boolean"),
        ({"variables": {"A": "x"}, "boot": ["{{ B }}"]}, r"boot #1 uses \{\{ B \}\}.*defined: A"),
        ({"chroot": ["true", "{{ B }}"]}, r"chroot #2 uses .*defined: none"),
    ],
)
def test_invalid_bootstrap_variables(block, message):
    with pytest.raises(ConfigError, match=message):
        validate_ct_config(bootstrap_config(**block))


def test_variable_values_become_text():
    assert check_variables({"A": True, "B": False, "C": 7, "D": "x"}) == {
        "A": "true",
        "B": "false",
        "C": "7",
        "D": "x",
    }


@pytest.mark.parametrize("key", ["chroot_prepend", "chroot_append", "boot_prepend", "boot_append"])
def test_the_prepend_and_append_scripts_are_checked_like_the_others(key):
    validate_ct_config(bootstrap_config(**{key: ["true"]}))
    with pytest.raises(ConfigError, match=f"bootstrap: {key} #1 is empty"):
        validate_ct_config(bootstrap_config(**{key: [" "]}))
    with pytest.raises(ConfigError, match=rf"{key} #2 uses .*defined: none"):
        validate_ct_config(bootstrap_config(**{key: ["true", "{{ B }}"]}))
    with pytest.raises(ConfigError, match=f"bootstrap: {key} must be a list"):
        validate_ct_config(bootstrap_config(**{key: "true"}))
