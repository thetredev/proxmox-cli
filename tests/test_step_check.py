"""``step_problem`` of both kinds: path tricks in every call's path, and the shared check (``step_check``).

A plan file is untrusted (security finding 1). A dot segment that the server or an HTTP client would turn into
another path (``..``, ``%2e%2e``, ...) must be refused wherever a call's path has a free segment, because the call
could otherwise reach the guest or the node itself.
"""

import re

import pytest

from proxmox import ct_params, vm_params
from proxmox.ct_state import KIND_CT, KIND_VM
from proxmox.plan_model import Step
from proxmox.step_check import StepSpec, check_step, plain_segments

# one call of each kind of guest with a free segment in its path (the shapes of the step tables), with an
# example value in each free place
CALLS = [
    ("PUT", "firewall/options"),
    ("POST", "firewall/rules"),
    ("PUT", "firewall/rules/0"),
    ("DELETE", "firewall/rules/0"),
    ("POST", "firewall/aliases"),
    ("PUT", "firewall/aliases/lan"),
    ("DELETE", "firewall/aliases/lan"),
    ("POST", "firewall/ipset"),
    ("DELETE", "firewall/ipset/lan"),
    ("POST", "firewall/ipset/lan"),
    ("PUT", "firewall/ipset/lan/10.0.0.0/24"),
    ("PUT", "config"),
    ("PUT", "resize"),
]
# a VM's config may also be changed by a POST (the task that allocates disks); a CT's may not
VM_CALLS = [*CALLS, ("POST", "config")]

TRICKS = ["..", "%2e%2e", "%2E%2E", ".%2e", "%2e.", ".", "%2f..", "..%2f..", "%5c..", "", "a/../b"]

CT_CALLS = [(KIND_CT, 100, method, below) for method, below in CALLS]
VM_CALLS_WITH_KIND = [(KIND_VM, 200, method, below) for method, below in VM_CALLS]


def step_problem_of(kind: str):
    return ct_params.step_problem if kind == KIND_CT else vm_params.step_problem


def tricked(below: str, trick: str) -> list[str]:
    """``below`` with ``trick`` inserted at every position of its path (the last one too)."""
    segments = below.split("/")
    return ["/".join([*segments[:index], trick, *segments[index:]]) for index in range(len(segments) + 1)]


@pytest.mark.parametrize(("kind", "vmid", "method", "below"), [*CT_CALLS, *VM_CALLS_WITH_KIND])
def test_a_call_with_a_dot_segment_in_its_path_is_refused_in_every_place(kind, vmid, method, below):
    check = step_problem_of(kind)
    for trick in TRICKS:
        for path in tricked(below, trick):
            found = check(Step(method, f"nodes/pve/{kind}/{vmid}/{path}", {}, "x"), "pve", vmid)
            assert found is not None and found.startswith("unexpected API path"), (trick, path, found)


@pytest.mark.parametrize(("kind", "vmid", "method", "below"), [*CT_CALLS, *VM_CALLS_WITH_KIND])
def test_the_example_path_itself_is_accepted(kind, vmid, method, below):
    found = step_problem_of(kind)(Step(method, f"nodes/pve/{kind}/{vmid}/{below}", {}, "x"), "pve", vmid)
    assert found is None or not found.startswith("unexpected API path"), found


@pytest.mark.parametrize(
    "below", ["%2e%2e", "%2E%2E", ".%2e", "..", "a/..", "a/%2e%2e/b", "a/%2f..", "a/%5c..", "a//b"]
)
def test_a_path_with_a_dot_or_empty_or_slashed_segment_is_not_plain(below):
    assert not plain_segments(below)


@pytest.mark.parametrize("below", ["firewall/aliases/lan", "firewall/ipset/lan/10.0.0.0/24", "config", "a%20b", "x.y"])
def test_plain_segments_are_plain(below):
    assert plain_segments(below)


def test_a_secret_password_is_only_for_a_new_ct():
    secret = {"env": "ROOT_PASSWORD"}
    create_ct = Step("POST", "nodes/pve/lxc", {"vmid": 100, "password": secret}, "create")
    create_vm = Step("POST", "nodes/pve/qemu", {"vmid": 200, "password": secret}, "create")

    assert ct_params.step_problem(create_ct, "pve", 100) is None
    assert "password" in str(vm_params.step_problem(create_vm, "pve", 200))


def test_the_shared_check_refuses_a_secret_where_the_spec_has_none():
    spec = StepSpec(KIND_CT, ct_params._STEP_SHAPES, re.compile("x"), re.compile("y"), secret_password=False)
    step = Step("POST", "nodes/pve/lxc", {"vmid": 100, "password": {"env": "X"}}, "create")

    assert check_step(step, "pve", 100, spec) == "parameter 'password' for POST nodes/pve/lxc must be text or a number"


def test_a_path_of_another_guest_is_refused_before_any_shape_is_tried():
    spec = StepSpec(KIND_CT, ct_params._STEP_SHAPES, re.compile("x"), re.compile("y"))

    assert check_step(Step("PUT", "nodes/pve/lxc/101/config", {}, "x"), "pve", 100, spec) == (
        "unexpected API path 'nodes/pve/lxc/101/config'"
    )
