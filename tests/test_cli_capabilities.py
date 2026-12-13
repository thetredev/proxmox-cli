"""The options of apply, diff and plan follow the capabilities of the kind of guest, not the kind itself."""

import argparse
from dataclasses import replace
from pathlib import Path

import pytest

from proxmox.cli.parser import _add_apply_options, build_parser
from proxmox.configure import DEFAULT_WAIT_TIMEOUT, INTERNET_HOST
from proxmox.guest_types import CT_TYPE, Capabilities

NONE = Capabilities(bootstrap=False, configure=False, selection=False, raw_options=False, removed_disks_destroyed=False)


def apply_parser(capabilities: Capabilities) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="apply")
    _add_apply_options(parser, capabilities)
    return parser


def test_without_a_capability_its_options_are_absent_and_the_defaults_apply_reads_are_set():
    parser = apply_parser(NONE)

    args = parser.parse_args([])

    assert (args.bootstrap, args.bootstrap_internet, args.configure) == (False, None, None)
    assert (args.ping, args.wait_timeout, args.accept_new_host_key, args.hcl) == (
        INTERNET_HOST,
        DEFAULT_WAIT_TIMEOUT,
        False,
        None,
    )
    for argv in (["--bootstrap"], ["-I"], ["-i", "infra"], ["--wait-timeout", "5"], ["--accept-new-host-key"]):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)
    with pytest.raises(SystemExit):
        parser.parse_args(["--hcl", "network.net0"])


def test_the_selection_capability_alone_offers_hcl():
    parser = apply_parser(replace(NONE, selection=True))

    assert parser.parse_args(["--hcl", "network.net0"]).hcl == ["network.net0"]
    with pytest.raises(SystemExit):
        parser.parse_args(["--bootstrap"])


def test_the_bootstrap_capability_alone_offers_ping_but_not_configure():
    parser = apply_parser(replace(NONE, bootstrap=True))

    assert parser.parse_args(["-p", "example.com", "-N"]).ping == "example.com"
    with pytest.raises(SystemExit):
        parser.parse_args(["-i", "infra"])


def test_the_configure_capability_alone_offers_ping_the_wait_and_the_host_key_option():
    parser = apply_parser(replace(NONE, configure=True))

    args = parser.parse_args(["-i", "infra", "--wait-timeout", "5", "--accept-new-host-key", "-p", "example.com"])

    assert (args.configure, args.wait_timeout, args.accept_new_host_key, args.ping) == (
        Path("infra"),
        5,
        True,
        "example.com",
    )
    with pytest.raises(SystemExit):
        parser.parse_args(["--bootstrap"])


def test_a_kind_with_every_capability_gets_every_option():
    args = apply_parser(CT_TYPE.capabilities).parse_args(["--bootstrap", "-N", "-i", "infra", "--hcl", "x"])

    assert args.bootstrap is True
    assert args.bootstrap_internet is False
    assert args.configure == Path("infra")
    assert args.hcl == ["x"]


def test_in_the_full_tree_only_a_ct_has_hcl_on_diff_and_the_destroy_flag_on_plan():
    parser = build_parser()

    assert parser.parse_args(["ct", "diff", "plan.bin", "--hcl", "network.net0"]).hcl == ["network.net0"]
    assert parser.parse_args(["ct", "plan", "ct.hcl", "--destroy-removed-disks"]).destroy_removed_disks is True
    for argv in (
        ["vm", "diff", "plan.bin", "--hcl", "disk[scsi0]"],
        ["vm", "plan", "vm.hcl", "--destroy-removed-disks"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)
