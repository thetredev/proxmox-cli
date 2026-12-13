import copy
from typing import Any

import pytest

from fake_pve import ALMA_CONFIG, TEMPLATE, FakeApi, forbidden, node_responses
from hcl_helpers import canon
from proxmox.ct_checks import Probe, Unavailable, run_checks
from proxmox.ct_model import complete_with_defaults, config_from_api, diff_config
from proxmox.ct_state import PveReader
from proxmox.plan_model import CHECK_FAILED, CHECK_OK, CHECK_UNCHECKED

BASE = 'hostname = "alma"\nrootfs {\n  storage = "ct"\n  size = "8G"\n}\n'
CREATE = f'ostemplate = "{TEMPLATE}"\n'


def checks_for(extra: str, responses=None, *, base: str = BASE, create: bool = True):
    """Run all checks for creating (or, if ``create`` is False, updating) a CT."""
    desired = canon(extra, base=base)
    api = FakeApi(node_responses() if responses is None else responses)
    current: dict[str, Any] = {} if create else config_from_api(copy.deepcopy(ALMA_CONFIG))[0]
    changes = diff_config(desired, current, existing=not create)
    checks = run_checks(desired, current, changes, Probe(PveReader(api), "pve"), create=create)
    return {check.subject: check for check in checks}, api


def status(checks: dict, subject: str) -> str:
    return checks[subject].status


# --- the Probe -------------------------------------------------------------------------


def test_probe_caches_answers_and_failures():
    api = FakeApi({**node_responses(), "pools": forbidden("pools")})
    probe = Probe(PveReader(api), "pve")

    assert probe.storages() == probe.storages()
    for _ in range(2):
        with pytest.raises(Unavailable, match="403 Forbidden"):
            probe.pools()

    assert [path for _, path, _ in api.requests].count("nodes/pve/storage") == 1
    assert [path for _, path, _ in api.requests].count("pools") == 1


def test_probe_lookups():
    responses = {
        **node_responses(),
        "cluster/sdn/vnets": [{"vnet": "vnet1"}],
        "cluster/firewall/aliases": [{"name": "LAN"}],
        "cluster/firewall/ipset": [{"name": "Trusted"}],
    }
    probe = Probe(PveReader(FakeApi(responses)), "pve")

    assert set(probe.storages()) == {"local", "ct"}
    assert probe.volumes("local", "vztmpl") == {TEMPLATE}
    assert probe.bridges() == {"vmbr0", "vmbr1"}  # a plain interface is not a bridge
    assert probe.vnets() == {"vnet1"}
    assert probe.pools() == {"prod"}
    assert probe.groups() == {"http"}
    assert probe.cluster_aliases() == {"lan"}
    assert probe.cluster_ipsets() == {"trusted"}


# --- ostemplate ------------------------------------------------------------------------


def test_ostemplate_exists():
    checks, _ = checks_for(CREATE)

    assert status(checks, "ostemplate") == CHECK_OK
    assert "exists" in checks["ostemplate"].detail


def test_ostemplate_is_required_to_create():
    checks, _ = checks_for("")

    assert status(checks, "ostemplate") == CHECK_FAILED
    assert "required" in checks["ostemplate"].detail


def test_ostemplate_missing_on_the_storage():
    checks, _ = checks_for('ostemplate = "local:vztmpl/other_1_amd64.tar.xz"\n')

    assert status(checks, "ostemplate") == CHECK_FAILED
    assert "pveam list local" in checks["ostemplate"].detail


def test_ostemplate_storage_does_not_exist():
    checks, _ = checks_for('ostemplate = "nowhere:vztmpl/x.tar.xz"\n')

    assert status(checks, "ostemplate") == CHECK_FAILED
    assert "'nowhere' does not exist" in checks["ostemplate"].detail


def test_ostemplate_storage_does_not_allow_templates():
    checks, _ = checks_for('ostemplate = "ct:vztmpl/x.tar.xz"\n')

    assert status(checks, "ostemplate") == CHECK_FAILED
    assert "does not allow container templates" in checks["ostemplate"].detail


def test_ostemplate_absolute_path_cannot_be_checked_through_the_api():
    checks, _ = checks_for('ostemplate = "/var/lib/vz/template/cache/x.tar.zst"\n')

    assert status(checks, "ostemplate") == CHECK_UNCHECKED
    assert "shell access" in checks["ostemplate"].detail


def test_ostemplate_check_reports_a_missing_permission_as_unchecked():
    responses = node_responses()
    responses["nodes/pve/storage"] = forbidden("storage")

    checks, _ = checks_for(CREATE, responses)

    assert status(checks, "ostemplate") == CHECK_UNCHECKED
    assert "403 Forbidden" in checks["ostemplate"].detail


# --- storages and volumes --------------------------------------------------------------


def test_rootfs_and_mount_point_storage_allow_container_volumes():
    checks, _ = checks_for(CREATE + 'mount_point "/srv" {\n  storage = "ct"\n  size = "1G"\n}\n')

    assert status(checks, "rootfs.storage") == CHECK_OK
    assert status(checks, "mount_point[/srv].storage") == CHECK_OK


def test_storage_without_rootdir_content_fails():
    checks, _ = checks_for(CREATE, base='hostname = "a"\nrootfs {\n  storage = "local"\n  size = "8G"\n}\n')

    assert status(checks, "rootfs.storage") == CHECK_FAILED
    assert "does not allow container volumes" in checks["rootfs.storage"].detail


def test_unknown_storage_fails():
    checks, _ = checks_for(CREATE, base='hostname = "a"\nrootfs {\n  storage = "nope"\n  size = "8G"\n}\n')

    assert status(checks, "rootfs.storage") == CHECK_FAILED
    assert "cannot see it" in checks["rootfs.storage"].detail


def test_existing_volume_must_exist():
    checks, _ = checks_for(
        CREATE + 'mount_point "/a" {\n  volume = "ct:subvol-100-disk-1"\n}\n'
        'mount_point "/b" {\n  volume = "ct:subvol-100-disk-9"\n}\n'
        'mount_point "/c" {\n  volume = "nope:vol"\n}\n'
    )

    assert status(checks, "mount_point[/a].volume") == CHECK_OK
    assert status(checks, "mount_point[/b].volume") == CHECK_FAILED
    assert status(checks, "mount_point[/c].volume") == CHECK_FAILED


def test_bind_mounts_cannot_be_checked_through_the_api():
    checks, _ = checks_for(CREATE + 'mount_point "/media" {\n  volume = "/srv/media"\n}\n')

    assert status(checks, "mount_point[/media].volume") == CHECK_UNCHECKED
    assert "shell access" in checks["mount_point[/media].volume"].detail


def test_forbidden_storage_listing_is_unchecked():
    responses = node_responses()
    responses["nodes/pve/storage"] = forbidden("storage")

    checks, _ = checks_for(CREATE, responses)

    assert status(checks, "rootfs.storage") == CHECK_UNCHECKED


# --- devices, bridges, pool, hookscript, timezone -----------------------------------


def test_devices_cannot_be_checked_through_the_api():
    checks, _ = checks_for(CREATE + 'devices = ["/dev/net/tun"]\n')

    assert status(checks, "device[/dev/net/tun]") == CHECK_UNCHECKED
    assert "shell access" in checks["device[/dev/net/tun]"].detail


NET = 'network "net0" {\n  name = "eth0"\n  bridge = "%s"\n}\n'


def test_bridge_exists():
    checks, _ = checks_for(CREATE + NET % "vmbr0")

    assert status(checks, "network[net0].bridge") == CHECK_OK


def test_bridge_missing_fails():
    checks, _ = checks_for(CREATE + NET % "vmbr9")

    assert status(checks, "network[net0].bridge") == CHECK_FAILED


def test_sdn_vnet_counts_as_a_bridge():
    responses = {**node_responses(), "cluster/sdn/vnets": [{"vnet": "vnet1"}]}

    checks, _ = checks_for(CREATE + NET % "vnet1", responses)

    assert status(checks, "network[net0].bridge") == CHECK_OK
    assert "SDN" in checks["network[net0].bridge"].detail


def test_bridge_missing_when_sdn_cannot_be_listed_still_fails():
    responses = {**node_responses(), "cluster/sdn/vnets": forbidden("sdn")}

    checks, _ = checks_for(CREATE + NET % "vmbr9", responses)

    assert status(checks, "network[net0].bridge") == CHECK_FAILED


def test_network_listing_forbidden_is_unchecked():
    responses = {**node_responses(), "nodes/pve/network": forbidden("network")}

    checks, _ = checks_for(CREATE + NET % "vmbr0", responses)

    assert status(checks, "network[net0].bridge") == CHECK_UNCHECKED


def test_pool():
    ok, _ = checks_for(CREATE + 'pool = "prod"\n')
    missing, _ = checks_for(CREATE + 'pool = "other"\n')
    hidden, _ = checks_for(CREATE + 'pool = "prod"\n', {**node_responses(), "pools": forbidden()})

    assert status(ok, "pool") == CHECK_OK
    assert status(missing, "pool") == CHECK_FAILED
    assert status(hidden, "pool") == CHECK_UNCHECKED


def test_hookscript():
    responses = node_responses()
    responses["nodes/pve/storage/local/content"] = lambda content=None: (
        [{"volid": "local:snippets/hook.pl"}] if content == "snippets" else []
    )

    ok, _ = checks_for(CREATE + 'hookscript = "local:snippets/hook.pl"\n', responses)
    missing, _ = checks_for(CREATE + 'hookscript = "local:snippets/other.pl"\n', responses)
    no_storage, _ = checks_for(CREATE + 'hookscript = "nope:snippets/x.pl"\n', responses)

    assert status(ok, "hookscript") == CHECK_OK
    assert status(missing, "hookscript") == CHECK_FAILED
    assert status(no_storage, "hookscript") == CHECK_FAILED


def test_timezone_is_only_checked_for_zones_other_than_host_and_utc():
    zone, _ = checks_for(CREATE + 'timezone = "Europe/Berlin"\n')
    host, _ = checks_for(CREATE + 'timezone = "host"\n')
    utc, _ = checks_for(CREATE + 'timezone = "UTC"\n')

    assert status(zone, "timezone") == CHECK_UNCHECKED
    assert "timezone" not in host and "timezone" not in utc


def test_removing_a_hookscript_or_a_timezone_checks_nothing():
    """A CT that has them, and a file that leaves them out: the options are reset, there is no value to look up."""
    live = {**ALMA_CONFIG, "hookscript": "local:snippets/hook.pl", "timezone": "Europe/Berlin"}
    current = config_from_api(copy.deepcopy(live))[0]
    desired = complete_with_defaults(canon(), current)
    changes = diff_config(desired, current, existing=True)
    api = FakeApi(node_responses())

    checks = run_checks(desired, current, changes, Probe(PveReader(api), "pve"), create=False)

    assert {"hookscript", "timezone"} <= {change.path for change in changes}
    assert not any(check.subject in ("hookscript", "timezone") for check in checks)


# --- the firewall ----------------------------------------------------------------------


def firewall(rules: str, extra: str = "") -> str:
    return CREATE + NET % "vmbr0" + "firewall {\n" + extra + rules + "}\n"


def rule(**fields: str) -> str:
    return "  rule {\n" + "".join(f'    {k} = "{v}"\n' for k, v in fields.items()) + "  }\n"


def test_security_groups_must_exist():
    ok, _ = checks_for(firewall(rule(type="group", action="http")))
    missing, _ = checks_for(firewall(rule(type="group", action="nothere")))
    hidden, _ = checks_for(
        firewall(rule(type="group", action="http")),
        {**node_responses(), "cluster/firewall/groups": forbidden()},
    )

    assert status(ok, "firewall.rule[0].action") == CHECK_OK
    assert status(missing, "firewall.rule[0].action") == CHECK_FAILED
    assert status(hidden, "firewall.rule[0].action") == CHECK_UNCHECKED


def test_alias_and_ipset_references():
    responses = {
        **node_responses(),
        "cluster/firewall/aliases": [{"name": "dcalias"}],
        "cluster/firewall/ipset": [{"name": "dcset"}],
    }
    aliases = '  alias "mine" {\n    cidr = "192.0.2.0/24"\n  }\n  ipset "myset" {\n  }\n'
    rules = (
        rule(type="in", action="ACCEPT", source="mine", dest="dcalias")
        + rule(type="in", action="ACCEPT", source="+myset", dest="+dcset")
        + rule(type="in", action="ACCEPT", source="guest/mine", dest="dc/dcalias")
        + rule(type="in", action="ACCEPT", source="+sdn/vnetset")
        + rule(type="in", action="ACCEPT", source="nothere", dest="+nothere")
        + rule(type="in", action="ACCEPT", source="guest/dcalias", dest="192.0.2.1")
    )

    checks, _ = checks_for(firewall(rules, aliases), responses)

    assert status(checks, "firewall.rule[0].source") == CHECK_OK
    assert status(checks, "firewall.rule[0].dest") == CHECK_OK
    assert status(checks, "firewall.rule[1].source") == CHECK_OK
    assert status(checks, "firewall.rule[1].dest") == CHECK_OK
    assert status(checks, "firewall.rule[2].source") == CHECK_OK
    assert status(checks, "firewall.rule[2].dest") == CHECK_OK
    assert status(checks, "firewall.rule[3].source") == CHECK_UNCHECKED
    assert status(checks, "firewall.rule[4].source") == CHECK_FAILED
    assert status(checks, "firewall.rule[4].dest") == CHECK_FAILED
    assert status(checks, "firewall.rule[5].source") == CHECK_FAILED  # guest scope: not in this CT
    assert "firewall.rule[5].dest" not in checks  # a plain address is not a reference


def test_references_to_the_datacenter_are_unchecked_without_permission():
    responses = {**node_responses(), "cluster/firewall/aliases": forbidden()}

    checks, _ = checks_for(firewall(rule(type="in", action="ACCEPT", source="dcalias")), responses)

    assert status(checks, "firewall.rule[0].source") == CHECK_UNCHECKED


def test_references_are_found_among_the_aliases_already_on_the_ct():
    desired = canon(
        'firewall {\n  rule {\n    type = "in"\n    action = "ACCEPT"\n    source = "lan"\n  }\n}\n',
        base=BASE + NET % "vmbr0",
    )
    current, _ = config_from_api(copy.deepcopy(ALMA_CONFIG))
    current["firewall"] = {"aliases": {"lan": {"name": "lan", "cidr": "192.0.2.0/24"}}}
    changes = diff_config(desired, current, existing=True)
    probe = Probe(PveReader(FakeApi(node_responses())), "pve")

    checks = run_checks(desired, current, changes, probe, create=False)

    assert [(c.subject, c.status) for c in checks] == [("firewall.rule[0].source", CHECK_OK)]


# --- updating a CT: what is checked, what cannot change --------------------------------

ALMA = 'hostname = "alma"\n'


def update_checks(extra: str, responses=None):
    return checks_for(extra, responses, base=ALMA + 'rootfs {\n  storage = "ct"\n  size = "8G"\n}\n', create=False)


def test_an_unchanged_update_checks_nothing():
    checks, api = update_checks("")

    assert checks == {} and api.requests == []


def test_update_checks_only_new_mount_points_and_changed_bridges():
    extra = (
        'mount_point "/srv" {\n  storage = "ct"\n  size = "1G"\n}\n'
        'mount_point "/new" {\n  storage = "ct"\n  size = "1G"\n}\n'
        'network "net0" {\n  name = "eth0"\n  bridge = "vmbr1"\n}\n'
        'network "net1" {\n  name = "eth1"\n  bridge = "vmbr1"\n}\n'
        'network "net2" {\n  name = "eth2"\n  bridge = "vmbr0"\n}\n'
        'devices = ["/dev/net/tun", "/dev/fuse"]\n'
    )

    checks, _ = update_checks(extra)

    assert sorted(checks) == [
        "device[/dev/fuse]",
        "mount_point[/new].storage",
        "network[net0].bridge",
        "network[net2].bridge",
    ]


def test_update_cannot_change_unprivileged():
    checks, _ = update_checks("unprivileged = false\n")

    assert status(checks, "unprivileged") == CHECK_FAILED


def test_update_cannot_move_or_replace_volumes():
    checks, _ = update_checks(
        'mount_point "/srv" {\n  storage = "vm"\n  size = "1G"\n}\n',
    )
    rootfs, _ = checks_for("", base=ALMA + 'rootfs {\n  storage = "vm"\n  size = "8G"\n}\n', create=False)
    replaced, _ = checks_for(
        "",
        base=ALMA + 'rootfs {\n  volume = "ct:subvol-100-disk-5"\n}\n',
        create=False,
    )

    assert status(checks, "mount_point[/srv].storage") == CHECK_FAILED
    assert status(rootfs, "rootfs.storage") == CHECK_FAILED
    assert status(replaced, "rootfs.volume") == CHECK_FAILED


def test_update_can_grow_but_not_shrink_a_disk():
    grow, _ = checks_for("", base=ALMA + 'rootfs {\n  storage = "ct"\n  size = "16G"\n}\n', create=False)
    shrink, _ = checks_for("", base=ALMA + 'rootfs {\n  storage = "ct"\n  size = "4G"\n}\n', create=False)
    shrink_mp, _ = update_checks('mount_point "/srv" {\n  storage = "ct"\n  size = "512M"\n}\n')

    assert status(grow, "rootfs.size") == CHECK_OK
    assert "grows from 8G to 16G" in grow["rootfs.size"].detail
    assert status(shrink, "rootfs.size") == CHECK_FAILED
    assert status(shrink_mp, "mount_point[/srv].size") == CHECK_FAILED


def test_update_does_not_check_the_bridge_when_only_another_network_option_changes():
    checks, api = update_checks('network "net0" {\n  name = "eth0"\n  bridge = "vmbr0"\n  firewall = false\n}\n')

    assert checks == {} and api.requests == []
