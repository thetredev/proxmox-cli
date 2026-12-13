from proxmox.firewall import FIREWALL_STEP_SHAPES, complete_firewall, firewall_digests, firewall_steps

LIVE = {
    "options": {"enable": True, "policy_in": "DROP", "macfilter": True},
    "rules": [{"type": "in", "action": "ACCEPT"}],
    "aliases": {"lan": {"name": "lan", "cidr": "10.0.0.0/8"}},
    "ipsets": {},
}


def test_what_the_configuration_leaves_out_of_the_firewall_is_reset_or_removed():
    wanted = {"options": {"enable": True}}

    completed = complete_firewall(wanted, LIVE)

    assert completed == {
        "options": {"enable": True, "policy_in": None},  # policy_in is removed, macfilter is at its default
        "rules": [],
        "aliases": {},
    }
    assert wanted == {"options": {"enable": True}}  # not changed itself


def test_a_live_firewall_with_nothing_set_needs_nothing():
    assert complete_firewall(None, {"options": {}, "rules": [], "aliases": {}, "ipsets": {}}) == {}


def test_firewall_steps_are_below_the_guest_s_firewall():
    assert all(path.pattern.startswith("firewall/") for _, path, _ in FIREWALL_STEP_SHAPES)


# --- the digests of the firewall's objects ---------------------------------------------------------------------

BASE = "nodes/pve/lxc/100"
DESIRED = {
    "firewall": {
        "options": {"enable": True, "policy_in": "ACCEPT"},
        "rules": [{"type": "in", "action": "DROP", "enable": True}],
        "aliases": {"lan": {"name": "lan", "cidr": "10.1.0.0/16", "comment": "new"}},
        "ipsets": {
            "trusted": {"name": "trusted", "comment": "new", "entries": [{"cidr": "10.0.0.1", "comment": "x"}]},
        },
    }
}
CURRENT = {
    "options": {"enable": True, "policy_in": "DROP"},
    "rules": [{"type": "in", "action": "ACCEPT", "enable": True}],
    "aliases": {"lan": {"name": "lan", "cidr": "10.0.0.0/8", "comment": ""}},
    "ipsets": {
        "trusted": {"name": "trusted", "comment": "old", "entries": [{"cidr": "10.0.0.1", "comment": "old"}]},
        "gone": {"name": "gone", "comment": "", "entries": [{"cidr": "192.0.2.0/24", "comment": ""}]},
    },
}
DIGESTS = {
    "options": "opt-digest",
    "rules": ["rule-0-digest"],
    "aliases": {"lan": "lan-digest", "old": "old-alias-digest"},
    "ipsets": {
        "trusted": {"entries": {"10.0.0.1": "entry-digest"}},
        "gone": {"entries": {"192.0.2.0/24": "gone-entry-digest"}},
    },
}
CURRENT_FOR_REMOVAL = {
    **CURRENT,
    "aliases": {**CURRENT["aliases"], "old": {"name": "old", "cidr": "10.9.0.0/16", "comment": ""}},
}


def test_firewall_digests_gives_each_object_the_digest_proxmox_answered():
    options = {"enable": 1, "digest": "opt-digest"}
    rules = [{"type": "in", "digest": "rule-0-digest"}, {"type": "out"}]
    aliases = [{"name": "LAN", "digest": "lan-digest"}]
    ipsets = {"Trusted": ({"name": "Trusted"}, [{"cidr": "10.0.0.1", "digest": "entry-digest"}])}

    digests = firewall_digests(options, rules, aliases, ipsets)

    assert digests == {
        "options": "opt-digest",
        "rules": ["rule-0-digest", None],
        "aliases": {"lan": "lan-digest"},
        "ipsets": {"trusted": {"entries": {"10.0.0.1": "entry-digest"}}},
    }


def test_firewall_digests_of_an_empty_firewall_are_empty():
    assert firewall_digests({}, [], [], {}) == {"options": None, "rules": [], "aliases": {}, "ipsets": {}}


def test_writes_of_existing_objects_carry_their_digest():
    steps = firewall_steps(BASE, DESIRED, CURRENT, None, DIGESTS)
    by_path = {(step.method, step.path): step for step in steps}

    assert by_path[("PUT", f"{BASE}/options")].params["digest"] == "opt-digest"
    assert by_path[("PUT", f"{BASE}/rules/0")].params["digest"] == "rule-0-digest"
    assert by_path[("PUT", f"{BASE}/aliases/lan")].params["digest"] == "lan-digest"
    assert by_path[("PUT", f"{BASE}/ipset/trusted/10.0.0.1")].params["digest"] == "entry-digest"


def test_deletes_of_existing_objects_carry_their_digest():
    steps = firewall_steps(BASE, DESIRED, CURRENT_FOR_REMOVAL, None, DIGESTS)
    by_path = {(step.method, step.path): step for step in steps}

    assert by_path[("DELETE", f"{BASE}/aliases/old")].params == {"digest": "old-alias-digest"}
    assert by_path[("DELETE", f"{BASE}/ipset/gone")].params == {"force": 1}  # the whole set; no digest in the schema


def test_removing_an_entry_of_an_ipset_carries_the_entry_digest():
    desired = {"firewall": {"ipsets": {"trusted": {"name": "trusted", "comment": "old", "entries": []}}}}
    current = {"ipsets": {"trusted": {"name": "trusted", "comment": "old", "entries": [{"cidr": "10.0.0.1"}]}}}

    steps = firewall_steps(BASE, desired, current, None, DIGESTS)

    assert [(step.method, step.path, step.params) for step in steps] == [
        ("DELETE", f"{BASE}/ipset/trusted/10.0.0.1", {"digest": "entry-digest"})
    ]


def test_posts_carry_no_digest_and_neither_does_a_step_without_digests():
    steps = firewall_steps(BASE, DESIRED, CURRENT_FOR_REMOVAL, None, DIGESTS)
    posts = [step for step in steps if step.method == "POST"]
    assert posts and all("digest" not in step.params for step in posts)

    without = firewall_steps(BASE, DESIRED, CURRENT_FOR_REMOVAL, None, None)
    assert without and all("digest" not in step.params for step in without)


def test_an_object_without_a_digest_in_the_answer_is_written_without_one():
    steps = firewall_steps(BASE, DESIRED, CURRENT, None, {"options": None, "rules": [], "aliases": {}})
    by_path = {(step.method, step.path): step for step in steps}

    assert "digest" not in by_path[("PUT", f"{BASE}/options")].params
    assert "digest" not in by_path[("PUT", f"{BASE}/rules/0")].params
    assert "digest" not in by_path[("PUT", f"{BASE}/aliases/lan")].params


def test_an_ipset_rename_is_a_post_without_digest():
    desired = {"firewall": {"ipsets": {"trusted": {"name": "trusted", "comment": "new", "entries": []}}}}
    current = {"ipsets": {"trusted": {"name": "trusted", "comment": "old", "entries": []}}}

    steps = firewall_steps(BASE, desired, current, None, DIGESTS)

    assert [(step.method, step.path, step.params) for step in steps] == [
        ("POST", f"{BASE}/ipset", {"name": "trusted", "rename": "trusted", "comment": "new"})
    ]


def test_an_option_write_for_changed_options_only_carries_the_option_digest():
    steps = firewall_steps(BASE, DESIRED, CURRENT, {"policy_in"}, DIGESTS)

    assert [(step.path, step.params) for step in steps if step.path.endswith("/options")] == [
        (f"{BASE}/options", {"policy_in": "ACCEPT", "digest": "opt-digest"})
    ]
