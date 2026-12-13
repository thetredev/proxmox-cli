from typing import Any

import pytest

from fake_pve import alma_responses
from plan_samples import build, drifted_responses, new_ct_responses
from proxmox.plan import PlanError
from proxmox.plan_model import OP_ADD, OP_CHANGE, OP_REMOVE, Change
from proxmox.selection import Selection, SelectionError, restore


def pick(*values: str) -> Selection:
    return Selection.parse(values)


def paths(changes: list[Change]) -> list[str]:
    return [change.path for change in changes]


def split(selection: str, responses=None):
    plan, _ = build(drifted_responses() if responses is None else responses)
    selected, left = pick(selection).split(plan.changes, plan.desired, plan.prior or {})
    return paths(selected), paths(left)


# --- the syntax ----------------------------------------------------------------------------


def test_selectors_are_comma_separated_and_the_option_may_repeat():
    selection = Selection.parse(["network, rootfs.size", "firewall.rule[2]"])

    assert [selector.text for selector in selection.selectors] == ["network", "rootfs.size", "firewall.rule[2]"]
    assert str(selection) == "network,rootfs.size,firewall.rule[2]"


def test_a_label_in_brackets_may_contain_dots_and_commas():
    selection = Selection.parse(["network[eth0.100].bridge,firewall.ipset.lan.entry[10.0.0.0/24]"])

    assert [selector.text for selector in selection.selectors] == [
        "network[eth0.100].bridge",
        "firewall.ipset.lan.entry[10.0.0.0/24]",
    ]


@pytest.mark.parametrize(
    ("values", "message"),
    [
        ([], "needs at least one path"),
        ([""], "empty selector"),
        (["network,,rootfs"], "empty selector"),
        (["network[net0"], "unbalanced brackets"),
        (["network]net0["], "unbalanced brackets"),
        (["network..bridge"], "is not a path like network.net0.bridge"),
        (["network.[net0"], "unbalanced brackets"),
        (["net[work.x"], "unbalanced brackets"),
        (["a[b]c"], "is not a path"),
    ],
)
def test_a_selector_that_is_not_a_path_is_refused(values, message):
    with pytest.raises(SelectionError, match=message):
        Selection.parse(values)


# --- what is selected ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("selector", "selected"),
    [
        ("memory", ["memory.dedicated", "memory.swap"]),
        ("memory.swap", ["memory.swap"]),
        ("dns", ["dns.domain"]),
        ("dns.domain", ["dns.domain"]),
        ("network", ["network[net1]", "network[net2]"]),
        ("networks", ["network[net1]", "network[net2]"]),
        ("network.net1", ["network[net1]"]),
        ("network.eth1", ["network[net1]"]),  # by its name
        ("network.eth2", ["network[net2]"]),  # a network that is only on the node
        ("network[net1]", ["network[net1]"]),
        ("mount_point", ["mount_point[/srv].size", "mount_point[/data]"]),
        ("mount_point[/srv].size", ["mount_point[/srv].size"]),
        ("mount_point./srv.size", ["mount_point[/srv].size"]),
        ("mount_point./data", ["mount_point[/data]"]),
        ("mount_point[/srv]", ["mount_point[/srv].size"]),
        ("firewall.enable", ["firewall.enable"]),
        ("firewall.options", ["firewall.enable"]),
        ("firewall.rule", ["firewall.rule[3]", "firewall.rule[4]", "firewall.rule[5]"]),
        ("firewall.rules", ["firewall.rule[3]", "firewall.rule[4]", "firewall.rule[5]"]),
        ("firewall.rule[3]", ["firewall.rule[3]"]),
        ("firewall.rule.3", ["firewall.rule[3]"]),
        (
            "firewall",
            ["firewall.enable", "firewall.rule[3]", "firewall.rule[4]", "firewall.rule[5]"],
        ),
        ("memory.swap,dns", ["memory.swap", "dns.domain"]),
    ],
)
def test_what_a_selector_picks(selector, selected):
    got, left = split(selector)

    assert sorted(got) == sorted(selected)
    assert sorted(got + left) == sorted(
        [
            "memory.dedicated",
            "memory.swap",
            "dns.domain",
            "mount_point[/srv].size",
            "mount_point[/data]",
            "network[net1]",
            "network[net2]",
            "firewall.enable",
            "firewall.rule[3]",
            "firewall.rule[4]",
            "firewall.rule[5]",
        ]
    )


def test_a_selector_that_picks_nothing_is_reported():
    plan, _ = build(drifted_responses())

    selection = pick("memory.swap", "rootfs.size", "tags")

    assert selection.unmatched(plan.changes, plan.desired, plan.prior or {}) == ["rootfs.size", "tags"]


def test_a_network_name_that_two_networks_have_is_ambiguous():
    desired = {"networks": {"net0": {"name": "eth0"}, "net1": {"name": "eth0"}}}

    with pytest.raises(SelectionError, match="'eth0' is the name of several networks \\(net0, net1\\)"):
        pick("network.eth0").split([], desired, {})


def test_a_label_wins_and_brackets_are_always_a_label():
    desired = {"networks": {"net0": {"name": "net1"}, "net1": {"name": "eth1"}}}
    changes = [Change("network[net0]", OP_ADD, None, {}), Change("network[net1]", OP_ADD, None, {})]

    assert paths(pick("network.net1").split(changes, desired, {})[0]) == ["network[net1]"]
    with pytest.raises(SelectionError, match="there is no network 'eth1' "):
        pick("network[eth1]").split(changes, desired, {})


@pytest.mark.parametrize(
    ("selector", "message"),
    [
        ("network.net9", "--hcl network.net9: there is no network 'net9' \\(labels: net0, net1, net2\\)"),
        ("mount_point./nope", "there is no mount_point '/nope' \\(labels: /data, /srv\\)"),
        ("network.net1.bridge.x", "too deep"),
        ("memory.dedicated.x", "too deep"),
        ("hostname.x", "too deep"),
        ("lxc.cgroup2.devices_allow.x", "too deep"),
        ("firewall.options.x", "too deep"),
        ("firewall.rule[a]", "a rule is selected by its number"),
        ("firewall.rule.1.x", "a rule is selected by its number"),
        ("firewall.alias.nope", "there is no firewall alias 'nope' \\(known: none\\)"),
        ("firewall.ipset.nope", "there is no firewall ipset 'nope'"),
        ("firewall.nonsense", "unknown firewall part 'nonsense'"),
        ("nonsense", "unknown option 'nonsense' \\(options: "),
        ("[net0]", "unknown option 'net0'"),
    ],
)
def test_a_selector_that_names_nothing_that_exists_is_refused(selector, message):
    with pytest.raises(SelectionError, match=message):
        split(selector)


def firewall_changes():
    """A plan with alias, IP set and option changes (the live CT has none of them)."""
    desired = {
        "firewall": {
            "aliases": {"lan": {"name": "LAN", "cidr": "10.0.0.0/8", "comment": "c"}},
            "ipsets": {"trusted": {"name": "Trusted", "entries": [{"cidr": "10.0.0.0/24"}]}},
        }
    }
    changes = [
        Change("firewall.alias[LAN]", OP_ADD, None, {}),
        Change("firewall.alias[LAN].cidr", OP_CHANGE, "a", "b"),
        Change("firewall.alias[LAN].comment", OP_CHANGE, "a", "b"),
        Change("firewall.ipset[Trusted]", OP_ADD, None, {}),
        Change("firewall.ipset[Trusted].comment", OP_CHANGE, "a", "b"),
        Change("firewall.ipset[Trusted].entry[10.0.0.0/24]", OP_ADD, None, {}),
        Change("firewall.policy_in", OP_CHANGE, "a", "b"),
    ]
    return desired, changes


@pytest.mark.parametrize(
    ("selector", "selected"),
    [
        ("firewall.alias", ["firewall.alias[LAN]", "firewall.alias[LAN].cidr", "firewall.alias[LAN].comment"]),
        ("firewall.aliases.lan", ["firewall.alias[LAN]", "firewall.alias[LAN].cidr", "firewall.alias[LAN].comment"]),
        ("firewall.alias.LAN.cidr", ["firewall.alias[LAN].cidr"]),
        ("firewall.alias.lan.comment", ["firewall.alias[LAN].comment"]),
        (
            "firewall.ipset.trusted",
            [
                "firewall.ipset[Trusted]",
                "firewall.ipset[Trusted].comment",
                "firewall.ipset[Trusted].entry[10.0.0.0/24]",
            ],
        ),
        ("firewall.ipset.trusted.comment", ["firewall.ipset[Trusted].comment"]),
        ("firewall.ipset.trusted.entry", ["firewall.ipset[Trusted].entry[10.0.0.0/24]"]),
        ("firewall.ipset.trusted.entries", ["firewall.ipset[Trusted].entry[10.0.0.0/24]"]),
        ("firewall.ipset.trusted.entry[10.0.0.0/24]", ["firewall.ipset[Trusted].entry[10.0.0.0/24]"]),
        ("firewall.policy_in", ["firewall.policy_in"]),
    ],
)
def test_aliases_and_ip_sets_are_selected_by_their_name_in_any_case(selector, selected):
    desired, changes = firewall_changes()

    assert paths(pick(selector).split(changes, desired, {})[0]) == selected


@pytest.mark.parametrize(
    "selector",
    [
        "firewall.alias.lan.nope",
        "firewall.alias.lan.cidr.x",
        "firewall.ipset.trusted.nope",
        "firewall.ipset.trusted.entry.a.b",
    ],
)
def test_a_part_of_an_alias_or_ip_set_that_does_not_exist_is_refused(selector):
    desired, changes = firewall_changes()

    with pytest.raises(SelectionError, match="unknown part of a firewall"):
        pick(selector).split(changes, desired, {})


@pytest.mark.parametrize(
    ("selector", "state_key"),
    [("firewall.alias.lan.comment", "aliases"), ("firewall.ipset.trusted.comment", "ipsets")],
)
def test_alias_and_ip_set_names_are_known_from_the_state_when_no_change_names_them(selector, state_key):
    """After an apply the change is gone: the selector still resolves, and now picks nothing."""
    state = {"firewall": {state_key: {selector.split(".")[2]: {"name": selector.split(".")[2].upper()}}}}

    assert pick(selector).split([], state, {}) == ([], [])
    assert pick(selector).unmatched([], {}, state) == [selector]


def test_an_ip_set_entry_is_selected_by_its_address_as_well_as_by_its_canonical_form():
    changes = [Change("firewall.ipset[trusted].entry[192.0.2.2/32]", OP_ADD, None, {"cidr": "192.0.2.2/32"})]
    state = {"firewall": {"ipsets": {"trusted": {"name": "trusted"}}}}

    for selector in ("firewall.ipset.trusted.entry[192.0.2.2]", "firewall.ipset.trusted.entry[192.0.2.2/32]"):
        assert paths(pick(selector).split(changes, state, {})[0]) == [changes[0].path]


def test_raw_lxc_options_are_selected_by_their_path():
    changes = [Change("lxc.cgroup2.devices_allow", OP_ADD, None, ["a"])]

    for selector in ("lxc", "lxc.cgroup2", "lxc.cgroup2.devices_allow"):
        assert paths(pick(selector).split(changes, {}, {})[0]) == ["lxc.cgroup2.devices_allow"]


# --- the wanted state without what is left out -------------------------------------------------


LIVE: dict[str, Any] = {
    "hostname": "alma",
    "memory": {"dedicated": 256, "swap": 64},
    "networks": {"net0": {"name": "eth0", "bridge": "vmbr0", "ip6": "auto"}, "net2": {"name": "eth2"}},
    "mount_points": {"/srv": {"volume": "ct:vol", "size": "1G", "backup": True}},
    "firewall": {
        "options": {"enable": False, "policy_in": "DROP"},
        "rules": [{"type": "in", "action": "DROP"}, {"type": "in", "action": "REJECT"}],
        "aliases": {"lan": {"name": "LAN", "cidr": "10.0.0.0/8", "comment": "old"}},
        "ipsets": {"t": {"name": "T", "comment": "old", "entries": [{"cidr": "10.0.0.0/24"}, {"cidr": "10.1.0.0/24"}]}},
    },
    "lxc": {"cgroup2": {"devices_allow": ["a"]}},
}
WANTED = {
    "hostname": "other",
    "memory": {"dedicated": 512},
    "networks": {
        "net0": {"name": "eth0", "bridge": "vmbr9", "ip6": "dhcp", "firewall": True},
        "net1": {"name": "eth1"},
    },
    "mount_points": {"/srv": {"volume": "ct:vol", "size": "2G", "backup": False}, "/new": {"size": "1G"}},
    "firewall": {
        "options": {"enable": True},
        "rules": [{"type": "in", "action": "ACCEPT"}, {"type": "in", "action": "REJECT"}, {"type": "out"}],
        "aliases": {"lan": {"name": "LAN", "cidr": "10.9.0.0/16"}, "new": {"name": "new", "cidr": "1.1.1.1"}},
        "ipsets": {"t": {"name": "T", "entries": [{"cidr": "10.0.0.0/24", "nomatch": True}, {"cidr": "10.2.0.0/24"}]}},
    },
    "lxc": {"cgroup2": {"devices_allow": ["a", "b"], "devices_deny": ["c"]}},
}


def left_out(*changes: tuple[str, str]) -> list[Change]:
    return [Change(path, op) for path, op in changes]


def test_restoring_nothing_changes_nothing_and_leaves_the_input_alone():
    wanted = {"memory": {"dedicated": 1}}

    out = restore(wanted, LIVE, [])
    out["memory"]["dedicated"] = 2

    assert wanted == {"memory": {"dedicated": 1}}


def test_a_left_out_option_is_the_live_one_again():
    out = restore(
        WANTED,
        LIVE,
        left_out(
            ("hostname", OP_CHANGE),
            ("memory.dedicated", OP_CHANGE),
            ("memory.swap", OP_REMOVE),
            ("memory.nothing_live", OP_ADD),
        ),
    )

    assert out["hostname"] == "alma" and out["memory"] == {"dedicated": 256, "swap": 64}


def test_a_left_out_option_the_live_ct_does_not_have_is_taken_out():
    out = restore(WANTED, LIVE, left_out(("networks_not", OP_ADD), ("network[net0].firewall", OP_ADD)))

    assert "firewall" not in out["networks"]["net0"]


def test_a_left_out_item_part_keeps_the_rest_of_the_item():
    out = restore(WANTED, LIVE, left_out(("network[net0].bridge", OP_CHANGE), ("mount_point[/srv].backup", OP_CHANGE)))

    assert out["networks"]["net0"] == {"name": "eth0", "bridge": "vmbr0", "ip6": "dhcp", "firewall": True}
    assert out["mount_points"]["/srv"] == {"volume": "ct:vol", "size": "2G", "backup": True}


def test_a_left_out_item_is_added_or_removed_as_the_live_ct_has_it():
    out = restore(
        WANTED,
        LIVE,
        left_out(("network[net1]", OP_ADD), ("network[net2]", OP_REMOVE), ("mount_point[/new]", OP_ADD)),
    )

    assert set(out["networks"]) == {"net0", "net2"} and out["networks"]["net2"] == {"name": "eth2"}
    assert set(out["mount_points"]) == {"/srv"}


def test_a_left_out_item_that_is_gone_from_the_live_ct_and_the_wanted_state_is_harmless():
    out = restore({}, {}, left_out(("network[net0]", OP_REMOVE), ("network[net0].bridge", OP_CHANGE)))

    assert out == {}


def test_left_out_firewall_options_aliases_ip_sets_and_raw_options_are_live_again():
    out = restore(
        WANTED,
        LIVE,
        left_out(
            ("firewall.enable", OP_CHANGE),
            ("firewall.alias[LAN].cidr", OP_CHANGE),
            ("firewall.alias[LAN].comment", OP_REMOVE),
            ("firewall.alias[new]", OP_ADD),
            ("firewall.ipset[T].comment", OP_REMOVE),
            ("firewall.ipset[T].entry[10.0.0.0/24]", OP_CHANGE),
            ("firewall.ipset[T].entry[10.1.0.0/24]", OP_REMOVE),
            ("firewall.ipset[T].entry[10.2.0.0/24]", OP_ADD),
            ("firewall.ipset[gone].entry[1.1.1.1]", OP_ADD),
            ("lxc.cgroup2.devices_allow", OP_CHANGE),
            ("lxc.cgroup2.devices_deny", OP_ADD),
        ),
    )

    assert out["firewall"]["options"] == {"enable": False}
    assert out["firewall"]["aliases"] == {"lan": {"name": "LAN", "cidr": "10.0.0.0/8", "comment": "old"}}
    assert out["firewall"]["ipsets"]["t"] == {
        "name": "T",
        "comment": "old",
        "entries": [{"cidr": "10.0.0.0/24"}, {"cidr": "10.1.0.0/24"}],
    }
    assert out["lxc"]["cgroup2"] == {"devices_allow": ["a"]}


def test_a_left_out_ip_set_and_alias_are_restored_whole():
    out = restore(
        {"firewall": {"aliases": {}, "ipsets": {}}},
        LIVE,
        left_out(("firewall.alias[LAN]", OP_REMOVE), ("firewall.ipset[T]", OP_REMOVE)),
    )

    assert out["firewall"]["aliases"] == LIVE["firewall"]["aliases"]
    assert out["firewall"]["ipsets"] == LIVE["firewall"]["ipsets"]


def test_left_out_rules_are_the_live_rules_at_their_place():
    out = restore(WANTED, LIVE, left_out(("firewall.rule[0]", OP_CHANGE), ("firewall.rule[2]", OP_ADD)))

    assert out["firewall"]["rules"] == LIVE["firewall"]["rules"]


def test_a_left_out_rule_removal_keeps_the_live_rule():
    wanted = {"firewall": {"rules": [{"type": "in", "action": "DROP"}]}}

    out = restore(wanted, LIVE, left_out(("firewall.rule[1]", OP_REMOVE)))

    assert out["firewall"]["rules"] == LIVE["firewall"]["rules"]


def test_rules_are_positional_so_a_rule_cannot_be_applied_without_the_ones_before_it():
    wanted = {"firewall": {"rules": [{"type": "in"}, {"type": "in"}, {"type": "out"}, {"type": "out"}]}}
    live = {"firewall": {"rules": [{"type": "in"}]}}

    with pytest.raises(SelectionError, match="select rule\\[1\\] as well to apply rule\\[2\\]"):
        restore(wanted, live, left_out(("firewall.rule[1]", OP_ADD)))


# --- planning only the selected parts ----------------------------------------------------------


def selected_plan(*selectors: str, responses=None):
    plan, _ = build(drifted_responses() if responses is None else responses, select=pick(*selectors))
    return plan


def step_summary(plan):
    return [(step.method, step.path.removeprefix("nodes/pve/lxc/100/"), step.params) for step in plan.steps]


def test_a_selection_plans_the_selected_changes_and_keeps_the_others_aside():
    plan = selected_plan("memory.swap")

    assert paths(plan.changes) == ["memory.swap"]
    assert "network[net1]" in paths(plan.deselected) and len(plan.deselected) == 10
    assert step_summary(plan) == [("PUT", "config", {"swap": 128, "digest": "cfg-digest-1"})]
    assert plan.action == "update" and plan.ok


def test_selecting_a_block_item_or_option_makes_exactly_its_steps():
    assert step_summary(selected_plan("mount_point[/srv].size")) == [("PUT", "resize", {"disk": "mp0", "size": "1G"})]
    assert step_summary(selected_plan("network.eth2")) == [
        ("PUT", "config", {"delete": "net2", "digest": "cfg-digest-1"})
    ]
    net1 = step_summary(selected_plan("network.net1"))
    assert net1[0][2]["net1"] == "name=eth1,bridge=vmbr1,firewall=1,ip=dhcp,ip6=dhcp" and len(net1) == 1
    assert step_summary(selected_plan("firewall.enable")) == [("PUT", "firewall/options", {"enable": 1, "digest": "x"})]
    assert [step[1] for step in step_summary(selected_plan("firewall.rule"))] == [
        "firewall/rules/3",
        "firewall/rules",
        "firewall/rules",
    ]


def test_a_removed_mount_point_is_only_removed_when_it_is_selected():
    plan = selected_plan("mount_point[/data]")

    assert step_summary(plan) == [("PUT", "config", {"delete": "mp1", "digest": "cfg-digest-1"})]


def test_a_removed_mount_point_s_disk_is_only_destroyed_when_it_is_selected():
    plan, _ = build(drifted_responses(), destroy=True, select=pick("memory"))
    assert all(step.method != "DESTROY" for step in plan.steps)

    plan, _ = build(drifted_responses(), destroy=True, select=pick("mount_point./data"))
    assert [step.method for step in plan.steps] == ["PUT", "DESTROY"]


def test_the_rest_of_a_network_stays_as_it_is_when_one_attribute_is_selected():
    responses = alma_responses()
    net0 = responses["nodes/pve/lxc/100/config"]["net0"]
    responses["nodes/pve/lxc/100/config"]["net0"] = net0.replace("bridge=vmbr0", "bridge=vmbr7").replace(
        "ip6=2001:db8::10/64", "ip6=2001:db8::99/64"
    )

    plan = selected_plan("network.eth0.bridge", responses=responses)

    assert paths(plan.changes) == ["network[net0].bridge"]
    assert paths(plan.deselected) == ["network[net0].ip6"]
    (step,) = step_summary(plan)
    assert "bridge=vmbr0" in step[2]["net0"] and "ip6=2001:db8::99/64" in step[2]["net0"]  # the live ip6 stays


def test_one_rootfs_option_leaves_the_others_alone():
    responses = alma_responses()
    config = responses["nodes/pve/lxc/100/config"]
    config["rootfs"] = "ct:subvol-100-disk-0,mountoptions=discard,size=4G"

    plan = selected_plan("rootfs.mount_options", responses=responses)
    assert paths(plan.changes) == ["rootfs.mount_options"]
    assert step_summary(plan)[0][2]["rootfs"].startswith("ct:subvol-100-disk-0,")
    assert all(step[1] != "resize" for step in step_summary(plan))

    plan = selected_plan("rootfs.size", responses=responses)
    assert paths(plan.changes) == ["rootfs.size"]
    assert step_summary(plan) == [("PUT", "resize", {"disk": "rootfs", "size": "8G"})]


def test_a_rule_cannot_be_planned_without_the_rules_before_it():
    with pytest.raises(SelectionError, match="select rule\\[4\\] as well to apply rule\\[5\\]"):
        selected_plan("firewall.rule[5]")


def test_a_new_ct_can_only_be_created_fully():
    with pytest.raises(
        PlanError, match="a new CT can only be created fully: --hcl \\(memory\\) works on an existing CT"
    ):
        build(new_ct_responses(), select=pick("memory"))


# --- assignments (--hcl path=value) ----------------------------------------------------------

import copy  # noqa: E402

from plan_samples import alma_config  # noqa: E402
from proxmox.ct_model import canonicalize  # noqa: E402


def assign(*values: str) -> Selection:
    return Selection.parse(values)


def configured(assignment: str, config: dict[str, Any] | None = None) -> dict[str, Any]:
    """The alma configuration with one assignment applied (a new dict)."""
    return assign(assignment).apply_assignments(alma_config() if config is None else config, vmid=100)


def canonical(assignment: str, config: dict[str, Any] | None = None) -> dict[str, Any]:
    return canonicalize(configured(assignment, config))


def with_alias_and_ipset() -> dict[str, Any]:
    config = copy.deepcopy(alma_config())
    config["firewall"][0]["alias"] = [{"lan": {"cidr": "10.0.0.0/8", "comment": "office"}}]
    config["firewall"][0]["ipset"] = [{"lan": {"comment": "hosts", "entry": [{"cidr": "10.0.0.0/24"}]}}]
    return config


def with_dotted_label() -> dict[str, Any]:
    config = copy.deepcopy(alma_config())
    config["mount_point"].append({"/data.v1": {"storage": "ct", "size": "1G"}})
    return config


def with_device() -> dict[str, Any]:
    config = copy.deepcopy(alma_config())
    config["device"] = [{"/dev/fuse": {"deny_write": False}}]
    return config


# --- the syntax of an assignment ---------------------------------------------------------------


def test_an_assignment_is_an_item_of_its_own_and_a_selector_too():
    selection = assign("hostname=web,memory")

    assert [selector.text for selector in selection.selectors] == ["memory"]
    assert [item.text for item in selection.assignments] == ["hostname=web"]
    assert [item.raw for item in selection.assignments] == ["web"]
    assert str(selection) == "memory,hostname=web"


def test_an_assignment_alone_is_a_selection():
    selection = assign("hostname=web")

    assert selection.selectors == () and len(selection.assignments) == 1


@pytest.mark.parametrize(
    ("value", "raw"),
    [
        ("hostname=web", "web"),
        ("hostname = web", "web"),
        ("hostname='web'", "web"),
        ('hostname="web"', "web"),
        ("description='a, b'", "a, b"),
        ('description="a=b, c"', "a=b, c"),
        ("hostname=", ""),
        ("hostname=''", ""),
        ("hostname='it''s'", "it''s"),  # quotes only come off around the whole value
    ],
)
def test_the_value_is_what_follows_the_equals_sign_without_its_quotes(value, raw):
    (item,) = assign(value).assignments

    assert (item.selector.text, item.raw) == (value.split("=", 1)[0].strip(), raw)


@pytest.mark.parametrize("assignment", ["firewall.alias.lan=x", "firewall.ipset.lan.entry[10.0.0.0/24]=x"])
def test_a_firewall_part_that_is_not_one_option_is_refused(assignment):
    with pytest.raises(SelectionError, match="an assignment sets one firewall option"):
        configured(assignment, with_alias_and_ipset())


def test_a_comma_in_quotes_does_not_separate_items():
    selection = assign("description='a,b',memory.dedicated=1024")

    assert [item.raw for item in selection.assignments] == ["a,b", "1024"]
    assert [selector.text for selector in selection.selectors] == []
    assert [item.text for item in selection.assignments] == ["description='a,b'", "memory.dedicated=1024"]


def test_a_json_list_keeps_its_commas():
    (item,) = assign('tags=["a","b,c"]').assignments

    assert item.raw == '["a","b,c"]'


def test_an_equals_sign_inside_brackets_belongs_to_the_path():
    selection = assign("network[a=b].bridge=vmbr1")

    assert selection.assignments[0].selector.text == "network[a=b].bridge"
    assert selection.assignments[0].raw == "vmbr1"


def test_a_quote_inside_a_word_is_an_ordinary_character():
    # U4: an apostrophe in a description, or in a label in brackets, is not the start of a quoted part
    assert assign("description=it's fine").assignments[0].raw == "it's fine"
    assert assign('description="it\'s fine"').assignments[0].raw == "it's fine"
    (item,) = Selection.parse(["mount_point[/srv/it's].size=2G"]).assignments
    assert (item.selector.text, item.raw) == ("mount_point[/srv/it's].size", "2G")
    (item,) = Selection.parse(['mount_point["/srv/it\'s"].size=2G']).assignments
    assert (item.selector.text, item.raw) == ('mount_point["/srv/it\'s"].size', "2G")


def test_a_mount_point_label_with_an_apostrophe_is_selected_and_assigned():
    # U4: the label is /srv/it's; the selector and the assignment both name it
    desired = {"mount_points": {"/srv/it's": {"size": "4G"}}}
    changes = [Change("mount_point[/srv/it's].size", OP_CHANGE, "2G", "4G")]

    assert paths(pick("mount_point[/srv/it's].size").split(changes, desired, {})[0]) == ["mount_point[/srv/it's].size"]
    (item,) = assign("mount_point[/srv/it's].size=8G").assignments
    assert (item.selector.text, item.raw) == ("mount_point[/srv/it's].size", "8G")


def test_a_quoted_value_with_a_separator_and_a_stray_quote_inside_the_list_is_not_a_bracket_error():
    # the value of a list is checked by its option; a stray quote there is a value error, not a bracket one
    (item,) = assign('tags=["a",b"]').assignments

    assert item.raw == '["a",b"]'


@pytest.mark.parametrize(
    ("values", "message"),
    [
        (["=web"], "is not a path"),
        (["hostname=web,"], "empty selector"),
        (["description='a,b"], "unbalanced quotes"),
        (["tags=[a,b=1"], "unbalanced brackets"),
    ],
)
def test_a_malformed_assignment_is_refused(values, message):
    with pytest.raises(SelectionError, match=message):
        Selection.parse(values)


# --- the value, typed by the option ------------------------------------------------------------


@pytest.mark.parametrize(
    ("assignment", "expected"),
    [
        ("hostname=web", "web"),
        ("hostname='web'", "web"),
        ("description='x'", "x"),
        ("memory.dedicated=1024", 1024),
        ("memory.swap=0", 0),
        ("start_on_boot=true", True),
        ("start_on_boot=false", False),
        ("cpu.limit=2", 2),
        ("cpu.limit=1.5", 1.5),
        ('tags=["b","a"]', ["a", "b"]),
        ("tags=solo", ["solo"]),
        ('dns.domain="example.com"', "example.com"),  # one name stays a string, as in the file
        ('environment={"A":"1"}', {"A": "1"}),
    ],
)
def test_a_value_takes_the_type_of_its_option(assignment, expected):
    result = canonical(assignment)
    name = assignment.split("=", 1)[0]
    if "." in name:
        block, option = name.split(".")
        assert result[block][option] == expected
    else:
        assert result[name] == expected


@pytest.mark.parametrize(
    ("assignment", "message"),
    [
        ("memory.dedicated=1.5", "is not a whole number"),
        ("memory.dedicated=lots", "is not a whole number"),
        ("start_on_boot=yes", "is not a boolean: true or false"),
        ("cpu.limit=fast", "is not a number"),
        ("tags=[1,]", "is not JSON"),
        ("tags=[1,", "unbalanced brackets"),
        ("environment=[1]", "a map is written as JSON"),
        ("environment=KEY", "is not JSON"),
    ],
)
def test_a_value_that_does_not_fit_its_option_is_refused(assignment, message):
    with pytest.raises(SelectionError, match=message):
        configured(assignment)


# --- the option an assignment names -------------------------------------------------------------


@pytest.mark.parametrize(
    ("assignment", "config", "check"),
    [
        ("network.net0.bridge=vmbr9", None, lambda c: c["networks"]["net0"]["bridge"] == "vmbr9"),
        ("network.eth1.bridge=vmbr9", None, lambda c: c["networks"]["net1"]["bridge"] == "vmbr9"),
        ("network[net1].firewall=false", None, lambda c: c["networks"]["net1"]["firewall"] is False),
        ("mount_point[/data.v1].size=2G", with_dotted_label(), lambda c: c["mount_points"]["/data.v1"]["size"] == "2G"),
        ("mount_point[/srv].size=2G", None, lambda c: c["mount_points"]["/srv"]["size"] == "2G"),
        ("mount_point[/srv].backup=false", None, lambda c: c["mount_points"]["/srv"]["backup"] is False),
        ("rootfs.size=4G", None, lambda c: c["rootfs"]["size"] == "4G"),
        ("device[/dev/fuse].deny_write=true", with_device(), lambda c: c["devices"]["/dev/fuse"]["deny_write"] is True),
        ("firewall.policy_in=DROP", None, lambda c: c["firewall"]["options"]["policy_in"] == "DROP"),
        ("firewall.enable=false", None, lambda c: c["firewall"]["options"]["enable"] is False),
        (
            "firewall.alias.lan.cidr=10.1.0.0/16",
            with_alias_and_ipset(),
            lambda c: c["firewall"]["aliases"]["lan"]["cidr"] == "10.1.0.0/16",
        ),
        (
            "firewall.alias.LAN.comment=branch",
            with_alias_and_ipset(),
            lambda c: c["firewall"]["aliases"]["lan"]["comment"] == "branch",
        ),
        (
            "firewall.ipset.lan.comment=lab",
            with_alias_and_ipset(),
            lambda c: c["firewall"]["ipsets"]["lan"]["comment"] == "lab",
        ),
        ("memory.dedicated=1024", None, lambda c: c["memory"]["dedicated"] == 1024),
        ("hostname=web", None, lambda c: c["hostname"] == "web"),
    ],
)
def test_an_assignment_sets_the_option_it_names(assignment, config, check):
    result = canonical(assignment, config)

    assert check(result)


def test_the_option_is_set_in_the_file_shape_and_the_rest_of_the_file_is_kept():
    result = configured("network.net0.bridge=vmbr9")

    assert result["network"][0]["net0"]["bridge"] == "vmbr9"
    assert result["network"][0]["net0"]["name"] == "eth0"  # the rest of net0 stays
    assert result["network"][1]["net1"]["bridge"] == "vmbr1"  # and the other networks
    assert result["hostname"] == "alma" and result["vmid"] == 100


def test_the_configuration_given_is_not_changed():
    config = with_alias_and_ipset()
    before = copy.deepcopy(config)

    assign("hostname=web,network.net0.bridge=vmbr9,firewall.alias.lan.cidr=1.2.3.4/32").apply_assignments(config)

    assert config == before


def test_several_assignments_on_the_same_block_all_apply():
    result = canonical("memory.dedicated=1024,memory.swap=256")

    assert result["memory"] == {"dedicated": 1024, "swap": 256}


def test_an_assignment_can_change_the_vmid_to_the_one_given_only_by_the_caller():
    result = assign("hostname=web").apply_assignments(alma_config(), vmid=101)

    assert result["vmid"] == 101


@pytest.mark.parametrize(
    ("assignment", "message"),
    [
        ("vmid=5", "vmid names the CT"),
        ("password=secret", "a password is not given on the command line"),
        ("lxc.cgroup2.devices_allow=x", "raw LXC options cannot be assigned"),
        ("bootstrap.chroot=x", "bootstrap scripts cannot be assigned"),
        ("nope=1", "unknown option 'nope'"),
        ("memory.nope=1", "unknown option 'nope'"),
        ("memory=5", "memory is a block: assign one of its options, like memory.dedicated"),
        ("network=5", "an assignment sets one option of one item"),
        ("network.net9.bridge=x", "there is no network 'net9'"),
        ("network.bridge=x", "an assignment sets one option of one item"),
        ("firewall=5", "an assignment sets one firewall option"),
        ("firewall.options=5", "an assignment sets one firewall option"),
        ("firewall.rule[2].action=DROP", "firewall rules cannot be assigned"),
        ("firewall.rule.action=DROP", "firewall rules cannot be assigned"),
        ("firewall.alias.nope.cidr=1.2.3.4/32", "there is no firewall alias 'nope'"),
        ("firewall.policy_in.x=1", "an assignment sets one firewall option"),
        ("network.net0.name[x]=1", "an assignment sets one option of one item"),
    ],
)
def test_an_assignment_that_names_no_option_is_refused(assignment, message):
    with pytest.raises(SelectionError, match=message):
        configured(assignment)


def test_an_alias_that_does_not_exist_is_refused_and_an_existing_one_is_named():
    with pytest.raises(SelectionError, match=r"there is no firewall alias 'nope' \(known: lan\)"):
        configured("firewall.alias.nope.cidr=1.2.3.4/32", with_alias_and_ipset())


def test_a_value_the_configuration_rejects_is_refused_with_the_reason():
    with pytest.raises(SelectionError, match=r"the configuration with these values is not valid: .*hostname"):
        configured("hostname='not valid!'")


def test_the_result_is_validated_as_a_whole():
    with pytest.raises(SelectionError, match="is not valid"):
        configured("memory.dedicated=-5")


def test_the_selection_of_an_assignment_is_the_option_and_the_items_and_blocks_around_it():
    from plan_samples import build, drifted_responses

    plan, _ = build(drifted_responses())
    config = configured("network.net1.bridge=vmbr9")
    desired = canonicalize(config)
    selection = assign("network.net1.bridge=vmbr9")
    changes = plan.changes

    selected, left = selection.split(changes, desired, plan.prior or {})

    assert all(change.path.startswith("network[net1]") for change in selected)
    assert "network[net1]" in [change.path for change in selected]
    assert len(selected) + len(left) == len(changes)


def test_an_assignment_on_a_path_with_no_change_selects_nothing_and_is_not_unmatched():
    from plan_samples import build, drifted_responses

    plan, _ = build(drifted_responses())
    desired = canonicalize(configured("hostname=alma"))

    assert assign("hostname=alma").unmatched(plan.changes, desired, plan.prior or {}) == []
    assert assign("tags").unmatched(plan.changes, desired, plan.prior or {}) == ["tags"]


def test_a_selector_next_to_an_assignment_is_still_checked_against_the_changes():
    from plan_samples import build, drifted_responses

    plan, _ = build(drifted_responses())
    desired = canonicalize(configured("memory.dedicated=1024"))
    selection = assign("memory.swap,tags,memory.dedicated=1024")

    assert selection.unmatched(plan.changes, desired, plan.prior or {}) == ["tags"]
