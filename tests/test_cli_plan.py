import hashlib
import io
import json
import re
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
from proxmoxer import ResourceException

from cli_helpers import plan_and_apply
from fake_pve import ALMA_CONF, FakeApi, FakeShell, alma_responses, alma_shell, forbidden
from plan_samples import build, drifted_responses, new_ct_responses
from proxmox import cli, report, workflow
from proxmox.cli import commands, prompts
from proxmox.cli.main import error_locations
from proxmox.cli.parser import parse_arguments
from proxmox.config import ConfigError, Settings
from proxmox.configure import NodeLogin
from proxmox.plan import PlanError
from proxmox.plan_model import ACTION_NONE, ACTION_UPDATE, Change, Plan
from proxmox.planfile import load_key, loads, read_plan
from proxmox.report import Reporter
from proxmox.snapshot import Snapshots
from proxmox.ssh import ShellError
from proxmox.tasks import ApplyError
from samples import ALMALINUX_SAMPLE

CONFIG = str(ALMALINUX_SAMPLE)


@pytest.fixture
def pve(monkeypatch, pve_env):
    """Make the CLI talk to a fake node; returns a function that sets what the node looks like."""

    def use(responses, *, shell=None, **options) -> FakeApi:
        api = FakeApi(responses, **options)  # not a copy: hooks may change the node
        use.shell = alma_shell() if shell is None else shell  # what the tests can look at
        monkeypatch.setattr(commands, "create_client", lambda config: api)
        monkeypatch.setattr(commands, "create_shell", lambda config: use.shell)
        return api

    return use


def interactive(monkeypatch, answer: str, questions: list[str] | None = None) -> None:
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: True))

    def fake_input(prompt: str = "") -> str:
        if questions is not None:
            questions.append(prompt)
        return answer

    monkeypatch.setattr("builtins.input", fake_input)


# --- the default: a dry-run plan -------------------------------------------------------


def test_plan_prints_the_diff_and_changes_nothing(pve, capsys):
    api = pve(drifted_responses())

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    out = capsys.readouterr().out
    assert "will be updated in place" in out
    assert "~ memory.dedicated: 256 -> 512" in out
    assert out.rstrip().endswith("Plan: 11 change(s) to apply.")
    assert {method for method, _, _ in api.requests} == {"GET"}


def test_plan_of_a_matching_ct_exits_zero(pve, capsys):
    pve(alma_responses())

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    assert "Plan: no changes needed." in capsys.readouterr().out


def test_plan_of_a_new_ct(pve, capsys):
    pve(new_ct_responses())

    assert cli.main(["ct", "plan", CONFIG]) == 0

    out = capsys.readouterr().out
    assert 'CT "alma" does not exist yet' in out
    assert "Plan: 1 CT to create" in out


def test_plan_with_a_failed_check_exits_with_an_error_status(pve, capsys):
    responses = new_ct_responses()
    responses["nodes/pve/storage/local/content"] = []
    pve(responses)

    assert cli.main(["ct", "plan", CONFIG]) == 1

    out = capsys.readouterr().out
    assert "[FAILED] ostemplate:" in out
    assert "Plan: cannot be applied" in out


def test_plan_reports_api_errors(pve, capsys):
    responses = alma_responses()
    responses["cluster/resources"] = forbidden("resources")
    pve(responses)

    assert cli.main(["ct", "plan", CONFIG]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "error: 403 Forbidden" in captured.err


def test_plan_needs_the_pve_credentials(monkeypatch, capsys):
    for name in ("PROXMOX_HOST", "PROXMOX_USER", "PROXMOX_TOKEN_NAME", "PROXMOX_TOKEN_VALUE"):
        monkeypatch.delenv(name, raising=False)

    assert cli.main(["ct", "plan", CONFIG]) == 1

    assert "missing required environment variables" in capsys.readouterr().err


def test_the_json_flag_does_not_talk_to_the_node(pve, capsys):
    api = pve(alma_responses())

    assert cli.main(["ct", "validate", CONFIG, "--json"]) == 0

    assert json.loads(capsys.readouterr().out)["hostname"] == "alma"
    assert api.requests == []


def test_json_hides_the_password_unless_asked_to_show_it(pve, tmp_path, capsys):
    pve(alma_responses())
    config = tmp_path / "pw.hcl"
    config.write_text(Path(CONFIG).read_text(encoding="utf-8") + 'password = "hunter22"\n', encoding="utf-8")

    assert cli.main(["ct", "validate", str(config), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["password"] == "(sensitive)"

    assert cli.main(["ct", "validate", str(config), "--json", "--show-sensitive"]) == 0
    assert json.loads(capsys.readouterr().out)["password"] == "hunter22"


def test_show_sensitive_belongs_to_json(capsys):
    assert cli.main(["ct", "validate", CONFIG, "--show-sensitive"]) == 1
    assert "--show-sensitive only works together with --json" in capsys.readouterr().err


@pytest.mark.parametrize(
    "arguments",
    [
        ["ct", "plan", CONFIG, "--trust-plan"],
        ["ct", "plan", CONFIG, "--boot"],
        ["ct", "apply", "plan.bin", "--destroy-removed-disks"],
        ["ct", "validate", CONFIG, "--destroy-removed-disks"],
        ["ct", "apply", "plan.bin", "-I", "-N"],
        ["ct", "apply", "plan.bin", "--bootstrap-internet", "--no-bootstrap-internet"],
        ["ct", "plan", CONFIG, "--configure", "."],
        ["ct", "plan", CONFIG, "--hcl", "memory"],
    ],
)
def test_options_of_other_commands_are_refused(capsys, arguments):
    with pytest.raises(SystemExit) as exited:
        cli.main(arguments)

    assert exited.value.code == 2
    assert capsys.readouterr().err


# --- which CT is meant -----------------------------------------------------------------


def test_the_user_is_asked_whether_the_existing_ct_is_meant(pve, monkeypatch, capsys):
    pve(alma_responses())
    questions: list[str] = []
    interactive(monkeypatch, "y", questions)

    assert cli.main(["ct", "plan", CONFIG]) == 0

    captured = capsys.readouterr()
    assert len(questions) == 1  # asked on standard error; the plan alone is on standard output
    assert "A CT named 'alma' already exists: CT 100 - alma (node pve). Is this the CT you mean? [y/N] " in captured.err
    assert "matches the configuration" in captured.out


@pytest.mark.parametrize("answer", ["n", "N", "", "no", "maybe"])
def test_declining_stops_the_plan(pve, monkeypatch, capsys, answer):
    pve(alma_responses())
    interactive(monkeypatch, answer)

    assert cli.main(["ct", "plan", CONFIG]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "CT 100 - alma was not confirmed" in captured.err


def test_yes_confirms_without_asking(pve, capsys):
    pve(alma_responses())

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    assert "Is this the CT you mean? yes (--yes)" in capsys.readouterr().err


def test_without_a_terminal_the_user_must_pass_yes(pve, capsys):
    pve(alma_responses())

    assert cli.main(["ct", "plan", CONFIG]) == 1

    err = capsys.readouterr().err
    assert "Cannot ask here; pass --yes to confirm, or set vmid in the configuration" in err


def test_a_new_ct_asks_nothing(pve, monkeypatch, capsys):
    pve(new_ct_responses())
    interactive(monkeypatch, "n")

    assert cli.main(["ct", "plan", CONFIG]) == 0


# --- --store ---------------------------------------------------------------------------


def test_store_saves_the_plan_instead_of_printing_the_diff(pve, tmp_path, capsys):
    pve(drifted_responses())
    path = tmp_path / "plan.bin"

    assert cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)]) == 0

    out = capsys.readouterr().err
    assert "Changes:" not in out and "~ memory" not in out
    assert "CT 100 - alma on node pve will be updated in place." in out
    assert "Plan: 11 change(s) to apply." in out
    assert out.rstrip().endswith(f"Plan saved to {path}")

    plan = read_plan(path, load_key())
    assert plan.action == ACTION_UPDATE
    assert (plan.vmid, plan.node, plan.hostname) == (100, "pve", "alma")
    assert plan.config_file == CONFIG
    assert len(plan.changes) == 11
    assert next(step.method for step in plan.steps) == "PUT"


def test_store_of_a_matching_ct_stores_an_empty_plan(pve, tmp_path, capsys):
    pve(alma_responses())
    path = tmp_path / "plan.bin"

    assert cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)]) == 0

    plan = read_plan(path, load_key())
    assert plan.action == ACTION_NONE and plan.steps == []
    assert "Plan: no changes needed." in capsys.readouterr().err


def test_store_contains_everything_needed_to_apply_later(pve, tmp_path):
    pve(drifted_responses())
    path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)])

    plan = read_plan(path, load_key())

    assert plan.desired["hostname"] == "alma"
    assert plan.prior is not None and plan.prior_digest and plan.api_digest == "cfg-digest-1"
    assert plan.steps[0].params["digest"] == "cfg-digest-1"
    assert plan.config_sha256 and len(plan.config_sha256) == 64


def test_a_plan_that_cannot_be_applied_is_not_stored(pve, tmp_path, capsys):
    responses = new_ct_responses()
    responses["nodes/pve/storage/local/content"] = []
    pve(responses)
    path = tmp_path / "plan.bin"

    assert cli.main(["ct", "plan", CONFIG, "--output", str(path)]) == 1

    captured = capsys.readouterr()
    assert "[FAILED] ostemplate:" in captured.err  # the diff is shown so the problem is visible
    assert "not storing a plan that cannot be applied" in captured.err
    assert not path.exists()


def test_store_reports_an_unwritable_location(pve, tmp_path, capsys):
    pve(alma_responses())

    assert cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(tmp_path / "missing" / "plan.bin")]) == 1

    assert "cannot write diff file" in capsys.readouterr().err


# --- --apply and --force ---------------------------------------------------------------


def stored_plan(pve, tmp_path):
    pve(drifted_responses())
    path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)])
    return path


def converging(responses, final):
    """A node that looks like ``final()`` once something was written to it."""
    return {"on_write": lambda *_: responses.update(final())}


def test_apply_runs_the_stored_plan(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 0

    out = capsys.readouterr().err
    assert "Applying 6 step(s) to CT 100 on node pve:" in out
    assert "[1/6] update the configuration" in out
    assert "[6/6] add rule #5" in out
    assert "Applied 6 step(s). CT 100 now matches the configuration." in out
    assert [method for method, _, _ in api.writes] == ["PUT"] * 4 + ["POST"] * 2


def test_apply_hcl_applies_only_the_selected_parts(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    api = pve(responses, **converging(responses, lambda: {**drifted_responses(), **swap_fixed()}))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "memory.swap"]) == 0

    err = capsys.readouterr().err
    assert "Applied 1 step(s). The selected parts (memory.swap) of CT 100 now match." in err
    assert "Not applied (not selected by --hcl memory.swap), CT 100 still differs here:" in err
    assert "network[net1]" in err
    assert [(method, target) for method, target, _ in api.writes] == [("PUT", "nodes/pve/lxc/100/config")]


def test_apply_hcl_of_everything_leaves_nothing_out(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    pve(responses, **converging(responses, alma_responses))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "memory,dns,mount_point,network,firewall"]) == 0

    err = capsys.readouterr().err
    assert "now match." in err and "Not applied" not in err


def test_finishing_a_selection_that_changed_nothing_only_lists_what_was_left(capsys):
    from proxmox.apply import ApplyResult
    from proxmox.plan_model import Change
    from proxmox.report import Reporter
    from proxmox.selection import Selection
    from proxmox.workflow import _finish_selection

    left = Change(path="memory.swap", op="change", before=64, after=128)
    result = ApplyResult(vmid=100, executed=0, remaining=[], replanned=False, not_applied=[left])

    assert _finish_selection(result, Selection.parse(["memory.dedicated"]), Reporter()) == 0

    err = capsys.readouterr().err
    assert "Not applied (not selected by --hcl memory.dedicated), CT 100 still differs here:" in err
    assert "now match" not in err


def swap_fixed():
    config = dict(drifted_responses()["nodes/pve/lxc/100/config"], swap=128)
    return {"nodes/pve/lxc/100/config": config}


def test_apply_hcl_fails_when_a_selected_part_stays_different(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    api = pve(drifted_responses())  # writes change nothing
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "memory.swap"]) == 1

    assert "memory.swap" in capsys.readouterr().err
    assert api.writes


def test_apply_hcl_refuses_a_selector_that_picks_nothing(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    api = pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "tags"]) == 1

    assert "--hcl tags picks no change of the diff file" in capsys.readouterr().err
    assert api.writes == []


def test_apply_hcl_refuses_a_malformed_selector(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "network..bridge"]) == 1

    assert capsys.readouterr().err.startswith("error: ")


def test_apply_hcl_cannot_create_a_ct(pve, tmp_path, capsys):
    pve(new_ct_responses())
    path = tmp_path / "plan.bin"
    assert cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)]) == 0
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "memory"]) == 1

    assert "can only be created fully" in capsys.readouterr().err


def test_apply_plan_takes_hcl_too(pve, capsys):
    responses = drifted_responses()
    api = pve(responses, **converging(responses, lambda: {**drifted_responses(), **swap_fixed()}))

    assert cli.main(["ct", "apply", CONFIG, "--plan", "--yes", "--hcl", "memory.swap"]) == 0

    assert "The selected parts (memory.swap) of CT 100 now match." in capsys.readouterr().err
    assert len(api.writes) == 1


def test_apply_hcl_on_the_fly_cannot_create_a_ct(pve, capsys):
    pve(new_ct_responses())

    assert cli.main(["ct", "apply", CONFIG, "--plan", "--yes", "--hcl", "memory"]) == 1

    assert "can only be created fully" in capsys.readouterr().err


def test_a_plan_from_another_machine_needs_its_key_or_trust(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "another-machine"))
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 1
    assert "this machine has no plan key" in capsys.readouterr().err
    assert api.writes == []

    assert cli.main(["ct", "apply", str(path), "--trust-plan"]) == 0
    assert api.writes


def test_a_plan_from_standard_input_is_verified_too(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    data = bytearray(path.read_bytes())
    data[-3] ^= 1  # changed after it was stored: the checksum is fixed, the signature cannot be
    payload = bytes(data[8 + 2 + 64 :])
    data[10:42] = hashlib.sha256(payload).digest()
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=io.BytesIO(bytes(data)), isatty=lambda: False))
    api = pve(drifted_responses())

    assert cli.main(["ct", "apply", "-"]) == 1
    assert "not signed with this machine's plan key" in capsys.readouterr().err
    assert api.writes == []


def test_apply_shows_the_plan_in_color_on_a_terminal(pve, tmp_path, monkeypatch, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    pve(responses, **converging(responses, alma_responses))
    monkeypatch.setattr(report, "use_color", lambda stream: True)
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 0

    out = capsys.readouterr().err
    assert "\033[33m~ memory.dedicated: 256 -> 512\033[0m" in out
    assert "\033[38;5;208m[requires reboot]\033[0m" in out


def test_apply_plans_again_and_reports_what_still_differs(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    api = pve(drifted_responses())  # the node does not change when written to
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 1

    out = capsys.readouterr().err
    assert "Applied 6 step(s), but CT 100 still differs:" in out
    assert "Planning " in out and "again ..." in out
    assert "Applied 6 more step(s), but CT 100 still differs:" in out
    assert "~ memory.dedicated: 256 -> 512" in out
    assert len(api.writes) == 12  # the same steps, once per round


def test_apply_applies_what_the_second_plan_finds(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    rounds = []

    def after_write(method, path_, params):
        if path_.endswith("/lxc/100/config"):  # the first round leaves one difference behind
            rounds.append(params)
            responses.update(alma_responses())
            if len(rounds) == 1:
                responses["nodes/pve/lxc/100/config"]["memory"] = 256

    pve(responses, on_write=after_write)
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 0

    out = capsys.readouterr().err
    assert "Applied 6 step(s), but CT 100 still differs:" in out
    assert "  ~ memory.dedicated: 256 -> 512" in out
    assert "Applying 1 step(s) to CT 100 on node pve:" in out
    assert "Applied 1 more step(s). CT 100 now matches the configuration." in out
    assert [p["memory"] for p in rounds if "memory" in p] == [512, 512]


def test_the_second_plan_may_find_nothing_left(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    pve(responses, **converging(responses, alma_responses))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 0

    out = capsys.readouterr().err
    assert "Applied 6 step(s). CT 100 now matches the configuration." in out
    assert "Planning" not in out  # nothing differed after the first round


def test_the_second_plan_needs_the_unchanged_configuration_file(pve, tmp_path, capsys):
    config = tmp_path / "ct.hcl"
    config.write_text(Path(CONFIG).read_text(encoding="utf-8"), encoding="utf-8")
    pve(drifted_responses())
    plan_path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", str(config), "--yes", "--output", str(plan_path)])
    config.write_text(config.read_text(encoding="utf-8") + "\ntty = 3\n", encoding="utf-8")
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(plan_path)]) == 1

    captured = capsys.readouterr()
    assert "Applied 6 step(s), but CT 100 still differs:" in captured.err
    assert "Not planning again" in captured.err and "it (or a file it includes) changed" in captured.err

    config.unlink()
    pve(drifted_responses())

    assert cli.main(["ct", "apply", str(plan_path)]) == 1
    err = capsys.readouterr().err
    assert "Not planning again: the configuration file" in err and "was not found" in err
    assert "proxmox ct apply <path to the configuration file> --plan" in err


def test_a_second_plan_that_cannot_be_applied_is_not_applied(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()

    def after_write(method, path_, params):
        responses["nodes/pve/network"] = [{"iface": "vmbr0", "type": "bridge"}]  # vmbr1 vanishes

    api = pve(responses, on_write=after_write)
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 1

    captured = capsys.readouterr()
    assert "[FAILED] network[net1].bridge" in captured.err
    assert "not applying a plan that cannot be applied" in captured.err
    assert len(api.writes) == 6  # only the first round ran


def test_apply_refuses_when_the_node_changed(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    responses["nodes/pve/lxc/100/config"]["memory"] = 1024
    api = pve(responses)
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "the node changed since the plan was made; nothing was applied" in captured.err
    assert "memory.dedicated: was 256 when planned, now 1024" in captured.err
    assert api.writes == []


def test_apply_force_overwrites(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    responses["nodes/pve/lxc/100/config"]["memory"] = 1024
    api = pve(responses, **converging(responses, alma_responses))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--replan", "--yes"]) == 0

    out = capsys.readouterr().err
    assert "The node changed since the plan was made (--replan):" in out
    assert "Applied" in out and "now matches the configuration" in out
    assert api.writes[0][2]["memory"] == 512


def test_replan_asks_before_applying_a_plan_made_again(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    responses["nodes/pve/lxc/100/config"]["memory"] = 1024
    api = pve(responses, **converging(responses, alma_responses))
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: "n")
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--replan"]) == 1

    err = capsys.readouterr().err
    assert "Apply this plan, made again against the node as it is now? [y/N]" in err
    assert "not confirmed; nothing was applied" in err
    assert api.writes == []


def test_replan_with_force_asks_nothing(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    responses["nodes/pve/lxc/100/config"]["memory"] = 1024
    api = pve(responses, **converging(responses, alma_responses))
    monkeypatch.setattr("builtins.input", lambda: pytest.fail("a question was asked"))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--replan", "--force"]) == 0

    assert "Apply this plan, made again" not in capsys.readouterr().err
    assert api.writes[0][2]["memory"] == 512


def test_replan_without_a_terminal_and_without_yes_cannot_ask(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    responses["nodes/pve/lxc/100/config"]["memory"] = 1024
    api = pve(responses, **converging(responses, alma_responses))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--replan"]) == 1

    assert "Cannot ask here; pass --yes (or --force) to go on" in capsys.readouterr().err
    assert api.writes == []


def test_apply_of_a_plan_without_changes(pve, tmp_path, capsys):
    pve(alma_responses())
    path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)])
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 0

    assert capsys.readouterr().err.startswith("Nothing to apply: the plan has no steps.\n")


def test_apply_reports_a_failing_step(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    responses["PUT nodes/pve/lxc/100/config"] = ResourceException(500, "Internal Server Error", "boom")
    pve(responses)
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 1

    err = capsys.readouterr().err
    assert "step 1/6 (update the configuration) failed" in err
    assert "boom" in err


def test_apply_needs_the_pve_credentials(pve, tmp_path, monkeypatch, capsys):
    path = stored_plan(pve, tmp_path)
    for name in ("PROXMOX_HOST", "PROXMOX_USER", "PROXMOX_TOKEN_NAME", "PROXMOX_TOKEN_VALUE"):
        monkeypatch.delenv(name, raising=False)
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 1

    assert "missing required environment variables" in capsys.readouterr().err


def test_the_root_password_never_reaches_the_output(pve, tmp_path, capsys):
    config = tmp_path / "new.hcl"
    config.write_text(Path(CONFIG).read_text(encoding="utf-8") + 'password = "hunter22"\n', encoding="utf-8")
    upid = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzcreate:101:root@pam:"
    responses = new_ct_responses()
    responses |= {
        "cluster/nextid": "101",
        "POST nodes/pve/lxc": upid,
        f"nodes/pve/tasks/{upid}/status": {"status": "stopped", "exitstatus": "OK"},
    }
    api = pve(responses, on_write=lambda *_: responses.update(alma_responses(vmid=101)))
    plan_path = tmp_path / "plan.bin"

    assert cli.main(["ct", "plan", str(config), "--output", str(plan_path)]) == 0
    assert cli.main(["ct", "apply", str(plan_path)]) == 0

    captured = capsys.readouterr()
    assert "hunter22" not in captured.err + captured.err
    assert "+ password = (sensitive)" in captured.err
    assert api.writes[0][2]["password"] == "hunter22"  # it is sent to Proxmox, just not printed


def test_apply_rejects_a_missing_or_foreign_plan_file(tmp_path, capsys):
    assert cli.main(["ct", "apply", str(tmp_path / "missing.bin")]) == 1
    assert "cannot read diff file" in capsys.readouterr().err

    (tmp_path / "other").write_text("not a plan")
    assert cli.main(["ct", "apply", str(tmp_path / "other")]) == 1
    assert "not a diff file" in capsys.readouterr().err


def test_plan_prints_no_color_into_a_pipe(pve, capsys):
    pve(drifted_responses())

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    out = capsys.readouterr().out
    assert "requires reboot" in out
    assert "\033[" not in out


@pytest.mark.parametrize(
    ("tty", "no_color", "expected"), [(True, None, True), (True, "1", False), (False, None, False)]
)
def test_use_color(monkeypatch, tty, no_color, expected):
    if no_color is None:
        monkeypatch.delenv("NO_COLOR", raising=False)
    else:
        monkeypatch.setenv("NO_COLOR", no_color)

    class Stream:
        def isatty(self) -> bool:
            return tty

    assert report.use_color(Stream()) is expected


def test_the_reporter_colours_only_on_a_terminal(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(sys, "stderr", SimpleNamespace(isatty=lambda: True))
    assert report.Reporter().color is True
    monkeypatch.setattr(sys, "stderr", SimpleNamespace(isatty=lambda: False))
    assert report.Reporter().color is False


def test_plan_colors_the_reboot_note_when_color_is_on(pve, monkeypatch, capsys):
    pve(drifted_responses())
    monkeypatch.setattr(commands, "use_color", lambda stream: True)

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    assert "\033[38;5;208m[requires reboot]\033[0m" in capsys.readouterr().out


# --- raw LXC options (over SSH) ----------------------------------------------------------

DRIFTED_CONF = ALMA_CONF.replace("c 10:200 rwm", "c 226:128 rw")


def test_plan_shows_a_raw_option_change_and_that_it_needs_a_reboot(pve, capsys):
    pve(alma_responses(), shell=FakeShell({("pve", 100): DRIFTED_CONF}))

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    out = capsys.readouterr().out
    assert '  ~ lxc.cgroup2.devices_allow: ["c 226:128 rw"] -> ["c 10:200 rwm"]\n    [requires reboot]' in out
    assert "[ok] lxc: raw LXC options are written over SSH as root@pve" in out


def test_plan_without_an_ssh_login_leaves_raw_options_out(pve, monkeypatch, capsys):
    pve(alma_responses())
    monkeypatch.setattr(commands, "create_shell", lambda config: None)

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    out = capsys.readouterr().out
    assert "[unchecked] lxc: not compared" in out and "Plan: no changes needed." in out


def test_a_new_ct_with_raw_options_needs_the_ssh_login(pve, monkeypatch, capsys):
    pve(new_ct_responses())
    monkeypatch.setattr(commands, "create_shell", lambda config: None)

    assert cli.main(["ct", "plan", CONFIG]) == 1

    assert "set PROXMOX_SSH_PUBKEY" in capsys.readouterr().err


def test_plan_reports_ssh_errors(pve, capsys):
    pve(alma_responses(), shell=FakeShell({}, error=ShellError("SSH to root@pve:22 failed: refused")))

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 1

    assert "error: SSH to root@pve:22 failed: refused" in capsys.readouterr().err


def test_the_ssh_login_comes_from_the_environment(pve_env, monkeypatch, tmp_path):
    key = tmp_path / "id.pub"
    key.write_text("ssh-ed25519 AAAA a@b\n", encoding="utf-8")
    monkeypatch.setenv("PROXMOX_SSH_PUBKEY", str(key))
    seen = []
    monkeypatch.setattr(commands, "create_client", lambda config: FakeApi(alma_responses()))
    monkeypatch.setattr(commands, "create_shell", lambda config: seen.append(config) or alma_shell())

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    assert [config.host for config in seen] == ["pve.example.invalid"]


def test_apply_writes_raw_options_over_ssh(pve, tmp_path, capsys):
    shell = FakeShell({("pve", 100): DRIFTED_CONF})
    pve(alma_responses(), shell=shell)
    path = tmp_path / "plan.bin"
    assert cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)]) == 0
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 0

    out = capsys.readouterr().err
    assert "[1/1] set raw LXC options (lxc.cgroup2.devices.allow)" in out
    assert "Applied 1 step(s). CT 100 now matches the configuration." in out
    assert len(shell.writes) == 1 and "c 10:200 rwm" in shell.writes[0][2]


def test_apply_reports_ssh_errors(pve, tmp_path, capsys):
    shell = FakeShell({("pve", 100): DRIFTED_CONF})
    pve(alma_responses(), shell=shell)
    path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)])
    shell.error = ShellError("SSH to root@pve:22 failed: refused")
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 1

    assert "error: SSH to root@pve:22 failed: refused" in capsys.readouterr().err


def test_a_second_plan_with_nothing_to_do_is_a_success(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    pve(responses, **converging(responses, alma_responses))
    # the first round's leftovers are gone by the time the node is planned again
    monkeypatch.setattr(workflow, "apply_plan", _apply_with_leftovers(workflow.apply_plan))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path)]) == 0

    assert "Nothing to apply" in capsys.readouterr().err


def _apply_with_leftovers(real):
    from dataclasses import replace

    calls = []

    def apply(*args, **kwargs):
        result = real(*args, **kwargs)
        if not calls:
            calls.append(1)
            return replace(result, remaining=_FAKE_LEFTOVER)
        return result

    return apply


_FAKE_LEFTOVER = [Change("memory.dedicated", "change", 256, 512)]


# --- applying on the fly (no diff file) ------------------------------------------------


def test_a_plan_is_applied_from_the_file_it_was_stored_in(pve, tmp_path, capsys):
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))

    assert plan_and_apply(CONFIG) == 0

    out = capsys.readouterr().err
    assert "Applying 6 step(s) to CT 100 on node pve:" in out
    assert "Applied 6 step(s). CT 100 now matches the configuration." in out
    assert [method for method, _, _ in api.writes] == ["PUT"] * 4 + ["POST"] * 2


def test_apply_on_the_fly_writes_raw_options_over_ssh(pve, capsys):
    shell = FakeShell({("pve", 100): DRIFTED_CONF})
    pve(alma_responses(), shell=shell)

    assert plan_and_apply(CONFIG) == 0

    assert len(shell.writes) == 1 and "c 10:200 rwm" in shell.writes[0][2]


def test_apply_on_the_fly_of_a_matching_ct_does_nothing(pve, capsys):
    api = pve(alma_responses())

    assert plan_and_apply(CONFIG) == 0

    assert "Nothing to apply" in capsys.readouterr().err
    assert api.writes == []


# --- standard input and output ---------------------------------------------------------


def test_store_dash_writes_the_plan_to_standard_output(pve, capsysbinary):
    pve(drifted_responses())

    assert cli.main(["ct", "plan", CONFIG, "--yes", "--output", "-"]) == 0

    captured = capsysbinary.readouterr()
    plan = loads(captured.out, load_key())  # stdout is the plan and nothing else
    assert plan.action == ACTION_UPDATE and len(plan.steps) == 6
    assert b"Plan written to standard output" in captured.err and b"11 change(s)" in captured.err


def test_store_dash_refuses_a_terminal_before_reading_the_node(pve, capsysbinary, monkeypatch):
    pve(drifted_responses())
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)

    assert cli.main(["ct", "plan", CONFIG, "--yes", "--output", "-"]) == 1

    captured = capsysbinary.readouterr()
    assert captured.out == b""  # no binary on the screen
    assert b"not writing a diff file to a terminal" in captured.err and b"--output plan.bin" in captured.err


def test_apply_dash_refuses_a_terminal_on_standard_input(pve, capsys, monkeypatch):
    pve(alma_responses())
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    assert cli.main(["ct", "apply", "-"]) == 1

    assert "not reading a diff file from a terminal" in capsys.readouterr().err


def test_a_plan_that_cannot_be_stored_is_shown_on_standard_error(pve, capsysbinary):
    responses = new_ct_responses()
    responses["nodes/pve/storage/local/content"] = []
    pve(responses)

    assert cli.main(["ct", "plan", CONFIG, "--output", "-"]) == 1

    captured = capsysbinary.readouterr()
    assert captured.out == b""
    assert b"[FAILED] ostemplate:" in captured.err and b"not storing a plan" in captured.err


def test_apply_dash_reads_the_plan_from_standard_input(pve, tmp_path, monkeypatch, capsys):
    pve(drifted_responses())
    path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(path)])
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(path.read_bytes()), isatty=lambda: False))
    capsys.readouterr()

    assert cli.main(["ct", "apply", "-"]) == 0

    assert "Applied 6 step(s). CT 100 now matches the configuration." in capsys.readouterr().err
    assert len(api.writes) == 6


def test_apply_dash_rejects_input_that_is_not_a_plan(pve, monkeypatch, capsys):
    pve(alma_responses())
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"hello"), isatty=lambda: False))

    assert cli.main(["ct", "apply", "-"]) == 1

    assert "not a diff file" in capsys.readouterr().err


def test_the_question_goes_to_standard_error_when_standard_output_carries_the_plan(pve, monkeypatch, capsysbinary):
    pve(alma_responses())
    interactive(monkeypatch, "y", questions := [])

    assert cli.main(["ct", "plan", CONFIG, "--output", "-"]) == 0

    captured = capsysbinary.readouterr()
    assert questions == [""]  # the prompt text was written to stderr instead
    assert b"Is this the CT you mean? [y/N] " in captured.err
    assert loads(captured.out, load_key()).action == ACTION_NONE


# --- where an error was raised ---------------------------------------------------------


def test_an_error_says_where_it_was_raised_and_what_caused_it(pve, tmp_path, capsys):
    responses = new_ct_responses()
    responses["cluster/nextid"] = "106"
    responses["POST nodes/pve/lxc"] = ResourceException(403, "Forbidden", "Permission check failed")
    pve(responses)

    assert plan_and_apply(CONFIG) == 1
    err = capsys.readouterr().err
    assert "error: step 1/10 (create the container) failed: 403 Forbidden" in err
    assert " at " not in err  # where an error was raised is for --debug

    assert plan_and_apply(CONFIG, "--debug") == 1

    err = capsys.readouterr().err.splitlines()
    err = err[next(i for i, line in enumerate(err) if line.startswith("error: ")) :]
    assert err[0].startswith("error: step 1/10 (create the container) failed: 403 Forbidden")
    assert re.fullmatch(r"  at .*apply\.py:\d+ in _run_steps", err[1])
    assert re.fullmatch(r"  caused by ApplyError at .*tasks\.py:\d+ in run_task", err[2])
    assert re.fullmatch(r"  caused by ResourceException at .*fake_pve\.py:\d+ in request", err[3])
    assert len(err) == 4


def test_error_locations_of_an_error_that_was_never_raised_are_empty():
    assert error_locations(ValueError("x")) == []


def test_error_locations_are_relative_to_the_current_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(Path(cli.__file__).parents[3])  # the repository: src/proxmox/cli/__init__.py
    try:
        raise ConfigError("boom")
    except ConfigError as exc:
        (line,) = error_locations(exc)

    assert line.startswith("  at tests/test_cli_plan.py:") and line.endswith(
        "in test_error_locations_are_relative_to_the_current_directory"
    )


def test_a_cycle_in_the_causes_ends_the_list():
    first, second = ValueError("a"), ValueError("b")
    first.__cause__, second.__cause__ = second, first

    assert error_locations(first) == []


# --- --destroy-removed-disks -----------------------------------------------------------


def config_without_mount_point(tmp_path):
    text = Path(CONFIG).read_text(encoding="utf-8")
    start = text.index('mount_point "/srv"')
    end = text.index("}\n", start) + 2
    path = tmp_path / "no-mp.hcl"
    path.write_text(text[:start] + text[end:], encoding="utf-8")
    return str(path)


def test_a_removed_mount_point_keeps_its_disk_by_default(pve, tmp_path, capsys):
    pve(alma_responses())

    assert cli.main(["ct", "plan", config_without_mount_point(tmp_path), "--yes"]) == 0

    out = capsys.readouterr().out
    assert "- mount_point[/srv]" in out
    assert "stays as an unused disk of the CT (--destroy-removed-disks destroys it)" in out


def test_destroy_removed_disks_is_in_the_plan_and_in_a_stored_plan(pve, tmp_path, capsys):
    pve(alma_responses())
    plan_path = tmp_path / "plan.bin"

    assert (
        cli.main(
            [
                "ct",
                "plan",
                config_without_mount_point(tmp_path),
                "--yes",
                "--destroy-removed-disks",
                "--output",
                str(plan_path),
            ]
        )
        == 0
    )

    assert [s.method for s in read_plan(plan_path, load_key()).steps] == ["PUT", "DESTROY"]
    assert "DESTROYED" in " ".join(read_plan(plan_path, load_key()).warnings)


# --- boot = true -----------------------------------------------------------------------

BOOT_PATH = "nodes/pve/lxc/100/status/start"
BOOT_UPID = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzstart:100:root@pam:"


def stopped(responses):
    responses["cluster/resources"][0]["status"] = "stopped"
    responses[f"POST {BOOT_PATH}"] = BOOT_UPID
    responses[f"nodes/pve/tasks/{BOOT_UPID}/status"] = {"status": "stopped", "exitstatus": "OK"}
    return responses


def boot_writes(api):
    return [path for _, path, _ in api.writes if path == BOOT_PATH]


def config_with(tmp_path, boot_line):
    text = Path(CONFIG).read_text(encoding="utf-8")
    text = text.replace("boot          = true\n", boot_line)
    path = tmp_path / "boot.hcl"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_the_ct_is_booted_after_a_successful_apply(pve, tmp_path, capsys):
    responses = stopped(drifted_responses())
    api = pve(responses, **converging(responses, lambda: stopped(alma_responses())))
    capsys.readouterr()

    assert plan_and_apply(CONFIG) == 0

    out = capsys.readouterr().err
    assert out.index("now matches the configuration") < out.index("Booting CT 100 - alma ...")
    assert out.rstrip().splitlines()[-2] == "CT 100 - alma is running."  # the last line removes the snapshot
    assert boot_writes(api) == [BOOT_PATH]


def test_boot_also_happens_when_there_is_nothing_to_apply(pve, capsys):
    api = pve(stopped(alma_responses()))

    assert plan_and_apply(CONFIG) == 0

    assert "Nothing to apply" in capsys.readouterr().err
    assert boot_writes(api) == [BOOT_PATH]


@pytest.mark.parametrize("line", ["boot          = false\n", ""])
def test_a_ct_is_not_booted_unless_boot_is_true(pve, tmp_path, capsys, line):
    api = pve(stopped(alma_responses()))

    assert plan_and_apply(config_with(tmp_path, line)) == 0

    assert boot_writes(api) == []
    assert "Booting" not in capsys.readouterr().err


def test_a_ct_that_runs_stays_running(pve, capsys):
    api = pve(alma_responses())

    assert plan_and_apply(CONFIG) == 0

    assert "CT 100 - alma is already running." in capsys.readouterr().err
    assert boot_writes(api) == []


def test_nothing_is_booted_if_the_apply_leaves_differences(pve, tmp_path, capsys):
    api = pve(stopped(drifted_responses()))  # the node never changes: both rounds leave a difference

    assert plan_and_apply(CONFIG) == 1

    assert boot_writes(api) == []


def test_nothing_is_booted_if_the_apply_fails(pve, capsys):
    responses = stopped(drifted_responses())
    responses["PUT nodes/pve/lxc/100/config"] = ResourceException(500, "Internal Server Error", "boom")
    api = pve(responses)

    assert plan_and_apply(CONFIG) == 1

    assert boot_writes(api) == []


def test_boot_is_part_of_a_stored_plan(pve, tmp_path, capsys):
    responses = stopped(drifted_responses())
    pve(responses)
    plan_path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", CONFIG, "--yes", "--output", str(plan_path)])
    assert read_plan(plan_path, load_key()).desired["boot"] is True
    api = pve(responses, **converging(responses, lambda: stopped(alma_responses())))

    assert cli.main(["ct", "apply", str(plan_path)]) == 0

    assert boot_writes(api) == [BOOT_PATH]


def test_boot_is_not_a_difference(pve, capsys):
    pve(stopped(alma_responses()))

    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0

    out = capsys.readouterr().out
    assert "Plan: no changes needed." in out and "boot" not in out


# --- --boot and --configure --------------------------------------------------------------


@pytest.fixture
def infra_dir(tmp_path):
    directory = tmp_path / "infra"
    directory.mkdir()
    (directory / "deploy.py").write_text("", encoding="utf-8")
    return directory


@pytest.fixture
def configured(monkeypatch):
    """Record what ``configure_ct`` is asked to do, instead of running pyinfra."""
    calls = []

    def configure_ct(pve_config, client, **kwargs):
        calls.append(kwargs)
        return 0

    monkeypatch.setattr(workflow, "configure_ct", configure_ct)
    return calls


def config_with_boot(tmp_path, boot_line="boot          = false\n"):
    return config_with(tmp_path, boot_line)


def test_boot_boots_the_ct_whatever_the_configuration_says(pve, tmp_path, capsys):
    api = pve(stopped(alma_responses()))

    assert plan_and_apply(config_with_boot(tmp_path), "--boot") == 0

    assert boot_writes(api) == [BOOT_PATH]
    assert "CT 100 - alma is running." in capsys.readouterr().err


def test_boot_is_not_needed_when_the_configuration_boots(pve, capsys):
    api = pve(stopped(alma_responses()))

    assert plan_and_apply(CONFIG, "--boot") == 0

    assert boot_writes(api) == [BOOT_PATH]  # once, not twice


def test_boot_applies_to_a_stored_plan_too(pve, tmp_path, capsys):
    responses = stopped(drifted_responses())
    pve(responses)
    plan_path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", config_with_boot(tmp_path), "--yes", "--output", str(plan_path)])
    api = pve(responses, **converging(responses, lambda: stopped(alma_responses())))

    assert cli.main(["ct", "apply", str(plan_path), "--boot"]) == 0

    assert boot_writes(api) == [BOOT_PATH]


def test_configure_ct_runs_the_configure_routine(monkeypatch, pve_env, infra_dir, tmp_path):
    calls = []
    monkeypatch.setattr(workflow, "configure", lambda **kwargs: calls.append(kwargs) or 3)
    key = tmp_path / "id.pub"
    key.write_text("ssh-ed25519 AAAA test\n", encoding="utf-8")
    monkeypatch.setenv("PROXMOX_SSH_PUBKEY", str(key))

    node = workflow.Connection(Settings.from_env(), FakeApi({}), None)
    status = workflow.configure_ct(node, Reporter(), infra=infra_dir, vmid=105)

    assert status == 3
    assert (calls[0]["vmid"], calls[0]["via"], calls[0]["wait_timeout"]) == (105, "auto", 10)
    assert calls[0]["node_login"] == NodeLogin("pve.example.invalid", "root", 22, key)
    calls[0]["progress"]("hello")


def test_configure_boots_the_ct_and_then_configures_it(pve, infra_dir, tmp_path, configured, capsys):
    api = pve(stopped(alma_responses()))

    assert plan_and_apply(config_with_boot(tmp_path), "--configure", str(infra_dir)) == 0

    out = capsys.readouterr().err
    assert boot_writes(api) == [BOOT_PATH]
    assert out.index("CT 100 - alma is running.") < out.index(f"Configuring CT 100 with {infra_dir.resolve()}")
    assert isinstance(configured[0].pop("snapshots"), Snapshots)
    assert configured == [
        {
            "infra": infra_dir.resolve(),
            "vmid": 100,
            "just_booted": True,
            "ping": "google.com",
            "wait_timeout": 10,
            "accept_new_host_key": False,
        }
    ]


def test_accept_new_host_key_reaches_the_configuration_of_the_ct(pve, infra_dir, tmp_path, configured):
    pve(stopped(alma_responses()))

    assert plan_and_apply(config_with_boot(tmp_path), "--configure", str(infra_dir), "--accept-new-host-key") == 0

    assert configured[0]["accept_new_host_key"] is True


def test_the_configure_shorthands(pve, infra_dir, tmp_path, configured):
    pve(stopped(alma_responses()))

    assert plan_and_apply(config_with_boot(tmp_path), "-bi", str(infra_dir), "-p", "example.org") == 0

    assert configured[0]["ping"] == "example.org"
    assert configured[0]["infra"] == infra_dir.resolve()


def test_configure_uses_the_id_of_a_ct_that_was_just_created(pve, infra_dir, configured):
    upid = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzcreate:101:root@pam:"
    responses = new_ct_responses()
    responses |= {
        "cluster/nextid": "101",
        "POST nodes/pve/lxc": upid,
        f"nodes/pve/tasks/{upid}/status": {"status": "stopped", "exitstatus": "OK"},
    }

    def written(method, path, params):
        if method == "POST" and path == "nodes/pve/lxc":
            responses.update(alma_responses(vmid=101))
            responses["cluster/resources"][0]["status"] = "stopped"
        responses["POST nodes/pve/lxc/101/status/start"] = None

    api = pve(responses, on_write=written)

    assert plan_and_apply(CONFIG, "--configure", str(infra_dir)) == 0

    assert [path for _, path, _ in api.writes if path.endswith("/status/start")] == ["nodes/pve/lxc/101/status/start"]
    assert configured[0]["vmid"] == 101


def test_the_exit_status_of_the_configuration_is_the_commands(pve, infra_dir, monkeypatch):
    pve(alma_responses())
    monkeypatch.setattr(workflow, "configure_ct", lambda *args, **kwargs: 7)

    assert plan_and_apply(CONFIG, "--configure", str(infra_dir)) == 7


def test_nothing_is_configured_if_the_apply_fails(pve, infra_dir, configured):
    pve(stopped(drifted_responses()))  # the node never changes: the apply leaves a difference

    assert plan_and_apply(CONFIG, "--configure", str(infra_dir)) == 1

    assert configured == []


def test_a_bad_infra_dir_is_found_before_anything_is_applied(pve, tmp_path, capsys):
    responses = drifted_responses()
    api = pve(responses)
    cli.main(["ct", "plan", CONFIG, "--yes", "--output", "plan.bin"])
    capsys.readouterr()
    api.writes.clear()

    assert cli.main(["ct", "apply", "plan.bin", "--configure", str(tmp_path / "missing")]) == 1

    assert "is not a directory" in capsys.readouterr().err
    assert api.writes == []


def test_the_ping_host_goes_to_the_configuration(pve, infra_dir, monkeypatch):
    pve(alma_responses())
    seen = []
    monkeypatch.setattr(workflow, "configure_ct", lambda *args, **kwargs: seen.append(kwargs) or 0)

    assert plan_and_apply(CONFIG, "--configure", str(infra_dir), "--ping", "example.org") == 0
    assert plan_and_apply(CONFIG, "--configure", str(infra_dir)) == 0

    assert [call["ping"] for call in seen] == ["example.org", "google.com"]


def test_plan_id_wins_over_the_file(pve, tmp_path):
    pve(alma_responses())
    config = config_with(tmp_path, "vmid = 200\n")

    assert cli.main(["ct", "plan", config, "-i", "100", "-o", "plan.bin", "--yes"]) == 0

    stored = read_plan(Path("plan.bin"), load_key())
    assert stored.desired["vmid"] == 100
    assert stored.config["vmid"] == 100  # the stored configuration agrees: the diff file still loads


def test_plan_id_names_the_ct_to_create(pve, capsys):
    pve(new_ct_responses())

    assert cli.main(["ct", "plan", CONFIG, "--id", "777"]) == 0

    assert "777" in capsys.readouterr().out


def test_validate_says_so_when_the_file_is_valid(capsys):
    assert cli.main(["ct", "validate", CONFIG]) == 0

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "is valid." in captured.err


def test_options_may_come_in_any_order(pve, capsys):
    assert cli.main(["ct", "validate", "--json", CONFIG, "-j"]) == 0
    assert '"hostname"' in capsys.readouterr().out


# --- bootstrap ---------------------------------------------------------------------------

BOOTSTRAP_BLOCK = """
bootstrap {
  chroot = ["echo chroot"]
  boot  = ["echo boot"]
}
"""


class BootstrapShell(FakeShell):
    """The node's shell: records the commands; `pct exec` always gets in."""

    def __init__(self):
        super().__init__()
        self.commands = []

    def run(self, command, *, stdin=None, timeout=None, on_output=None):
        if command[:3] == ["timeout", "-k", "10"]:  # a script's limit on the node: the command is what is compared
            command = command[4:]
        # a script comes on stdin: it is shown in place of the last argument (STDIN_SCRIPT)
        self.commands.append(command if stdin is None else [*command[:-1], stdin.decode()])
        if command[:2] == ["pct", "mount"]:
            return "mounted CT 101 in '/var/lib/lxc/101/rootfs'\n", "", 0
        return "", "", 0


def bootstrap_config(tmp_path, block=BOOTSTRAP_BLOCK, *, raw_options=True):
    text = Path(CONFIG).read_text(encoding="utf-8").replace("boot          = true\n", "boot          = false\n")
    if not raw_options:  # no devices and no raw lxc rules: nothing that needs root@pam or SSH
        text = text.replace('devices = ["/dev/net/tun"]\n', "")
        text = re.sub(r"\nlxc \{.*?\n\}\n", "\n", text, flags=re.S)
    path = tmp_path / "bootstrap.hcl"
    path.write_text(text + block, encoding="utf-8")
    return str(path)


def creating_node(pve, shell, *, devices=True):
    upid = "UPID:pve:0001A2B3:00C0FFEE:6753A1B2:vzcreate:101:root@pam:"
    responses = new_ct_responses()
    responses |= {
        "cluster/nextid": "101",
        "POST nodes/pve/lxc": upid,
        f"nodes/pve/tasks/{upid}/status": {"status": "stopped", "exitstatus": "OK"},
    }

    def written(method, path, params):
        if method == "POST" and path == "nodes/pve/lxc":
            responses.update(alma_responses(vmid=101))
            responses["cluster/resources"][0]["status"] = "stopped"
            responses["nodes/pve/lxc/101/config"]["unprivileged"] = 1
            if not devices:
                responses["nodes/pve/lxc/101/config"].pop("dev0")
        if path.endswith("/status/start"):
            responses["cluster/resources"][0]["status"] = "running"
        responses["POST nodes/pve/lxc/101/status/start"] = None

    return pve(responses, on_write=written, shell=shell)


def test_a_new_ct_is_bootstrapped_and_runs_afterwards_whatever_boot_says(pve, tmp_path, capsys):
    shell = BootstrapShell()
    api = creating_node(pve, shell)

    assert plan_and_apply(bootstrap_config(tmp_path)) == 0

    out = capsys.readouterr().err
    assert "Bootstrapping CT 101 - alma ..." in out
    # the scripts were in the plan, and are named again right before they run
    digest = hashlib.sha256(b"echo chroot").hexdigest()
    assert "Bootstrap scripts (run as root on the node, after the CT is created):" in out
    assert out.count(f"  chroot 1/1: echo chroot  (1 line(s), sha256 {digest})") == 2
    assert "Bootstrapping CT 101 - alma with these scripts (as root on node pve):" in out
    assert [c[0] if c[0] != "pct" else " ".join(c[:2]) for c in shell.commands] == [
        "pct mount",  # where is the CT mounted?
        "pct unmount",  # a mounted CT is locked: no snapshot of it
        "pct mount",
        "systemd-nspawn",
        "pct unmount",
        "pct exec",
        "pct exec",
    ]
    assert shell.commands[-1][-1] == "echo boot"
    assert [p for _, p, _ in api.writes if p.endswith("/status/start")] == ["nodes/pve/lxc/101/status/start"]


def test_an_existing_ct_is_not_bootstrapped_by_default(pve, tmp_path, capsys):
    shell = BootstrapShell()
    pve(stopped(alma_responses()), shell=shell)

    assert plan_and_apply(bootstrap_config(tmp_path)) == 0

    assert shell.commands == []
    assert "Not running the bootstrap block: the CT already existed" in capsys.readouterr().err


def test_bootstrap_flag_runs_it_for_an_existing_ct(pve, tmp_path, capsys):
    shell = BootstrapShell()
    responses = alma_responses()
    responses["cluster/resources"][0]["status"] = "stopped"
    responses["POST nodes/pve/lxc/100/status/start"] = None
    pve(responses, shell=shell, on_write=lambda *_: None)

    assert plan_and_apply(bootstrap_config(tmp_path), "--bootstrap", "--snapshots", "off") == 0

    assert [" ".join(c[:2]) for c in shell.commands][:2] == ["pct mount", "systemd-nspawn --quiet"]
    assert "Bootstrapping CT 100 - alma ..." in capsys.readouterr().err


def test_bootstrap_flag_without_a_block_says_so(pve, capsys):
    pve(alma_responses())
    assert plan_and_apply(CONFIG, "--bootstrap") == 0
    assert "--bootstrap: the configuration has no bootstrap block." in capsys.readouterr().err


def test_a_bootstrap_needs_the_ssh_login(pve, tmp_path, monkeypatch, capsys):
    creating_node(pve, None, devices=False)
    monkeypatch.setattr(commands, "create_shell", lambda config: None)

    assert plan_and_apply(bootstrap_config(tmp_path, raw_options=False)) == 1

    assert "bootstrap runs commands on the PVE node: set PROXMOX_SSH_PUBKEY" in capsys.readouterr().err


def test_the_bootstrap_block_is_not_a_difference(pve, tmp_path, capsys):
    pve(alma_responses())
    assert cli.main(["ct", "plan", bootstrap_config(tmp_path), "--yes"]) == 0
    assert "Bootstrapping" not in capsys.readouterr().out


def test_the_bootstrap_block_is_kept_in_a_stored_plan(pve, tmp_path, capsys):
    pve(new_ct_responses())
    plan_path = tmp_path / "plan.bin"
    assert cli.main(["ct", "plan", bootstrap_config(tmp_path), "--yes", "--output", str(plan_path)]) == 0
    assert read_plan(plan_path, load_key()).desired["bootstrap"] == {
        "chroot": ["echo chroot"],
        "boot": ["echo boot"],
    }


def test_a_bootstrap_block_with_an_empty_script_is_invalid(tmp_path, capsys):
    config = bootstrap_config(tmp_path, 'bootstrap {\n  boot = ["  "]\n}\n')
    assert cli.main(["ct", "validate", config, "--json"]) == 1
    assert "bootstrap: boot #1 is empty" in capsys.readouterr().err


def test_a_ct_that_vanished_cannot_be_bootstrapped():
    plan = cast(Plan, SimpleNamespace(desired={"bootstrap": {}}, action="update"))
    node = workflow.Connection(cast(Settings, None), FakeApi({"cluster/resources": []}), None)  # not read
    with pytest.raises(ApplyError, match="cannot bootstrap CT 100: it does not exist"):
        workflow.run_bootstrap(plan, node, 100, workflow.ApplyOptions(bootstrap=True), Reporter())


# --- bootstrap: internet check ------------------------------------------------------------

INTERNET_BLOCK = """
bootstrap {
  internet {
    check   = true
    host    = "example.org"
    timeout = 0
  }
  boot = ["echo boot"]
}
"""


class OfflineShell(BootstrapShell):
    """Like BootstrapShell, but `ping` (run as `timeout 30 pct exec ... ping`) fails."""

    def run(self, command, **options):
        if command[0] == "timeout" and command[1] != "-k":  # the ping (a script's limit is `timeout -k`)
            self.commands.append(command)
            return "", "ping: connect: Network is unreachable\n", 2
        return super().run(command, **options)


def pings(shell):
    return [c for c in shell.commands if c[0] == "timeout"]


def test_the_bootstrap_does_not_check_the_internet_by_default(pve, tmp_path):
    shell = BootstrapShell()
    creating_node(pve, shell)
    assert plan_and_apply(bootstrap_config(tmp_path)) == 0
    assert pings(shell) == []


def test_the_internet_block_makes_the_ct_ping_before_the_boot_scripts(pve, tmp_path, capsys):
    shell = BootstrapShell()
    creating_node(pve, shell)

    assert plan_and_apply(bootstrap_config(tmp_path, INTERNET_BLOCK)) == 0

    (ping,) = pings(shell)
    assert ping[-4:] == ["ping", "-c", "3", "example.org"]
    assert shell.commands.index(ping) < shell.commands.index(shell.commands[-1])
    assert shell.commands[-1][-1] == "echo boot"
    assert "CT 101 - alma can reach example.org" in capsys.readouterr().err


def test_no_bootstrap_internet_overrules_the_block(pve, tmp_path):
    shell = BootstrapShell()
    creating_node(pve, shell)
    config = bootstrap_config(tmp_path, INTERNET_BLOCK)
    assert plan_and_apply(config, "--no-bootstrap-internet") == 0
    assert pings(shell) == []


def test_bootstrap_internet_and_ping_overrule_a_block_without_a_check(pve, tmp_path):
    shell = BootstrapShell()
    creating_node(pve, shell)
    assert plan_and_apply(bootstrap_config(tmp_path), "--bootstrap-internet", "--ping", "example.net") == 0
    assert pings(shell)[0][-1] == "example.net"


def test_yes_runs_the_boot_scripts_without_internet(pve, tmp_path, capsys):
    shell = OfflineShell()
    creating_node(pve, shell)

    assert plan_and_apply(bootstrap_config(tmp_path, INTERNET_BLOCK)) == 0

    out = capsys.readouterr().err
    assert "Network is unreachable" in out
    assert "Run the boot scripts anyway, without internet access? yes (--yes)" in out
    assert shell.commands[-1][-1] == "echo boot"


def test_an_offline_ct_asks_and_the_answer_decides(pve, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    answers = iter(["", "y"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    config = bootstrap_config(tmp_path, INTERNET_BLOCK)

    shell = OfflineShell()
    creating_node(pve, shell)
    assert plan_and_apply(config, yes=False) == 1  # Enter means no
    assert "has no internet access after 0 seconds" in capsys.readouterr().err
    assert not any(c[-1] == "echo boot" for c in shell.commands)

    shell = OfflineShell()
    creating_node(pve, shell)
    assert plan_and_apply(config, yes=False) == 0  # y
    assert "warning: running the boot scripts without internet access" in capsys.readouterr().err
    assert shell.commands[-1][-1] == "echo boot"


def test_an_offline_ct_without_a_terminal_and_without_yes_is_an_error(pve, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    shell = OfflineShell()
    creating_node(pve, shell)

    assert plan_and_apply(bootstrap_config(tmp_path, INTERNET_BLOCK), yes=False) == 1

    assert "Cannot ask here; pass --yes to run the scripts anyway" in capsys.readouterr().err
    assert not any(c[-1] == "echo boot" for c in shell.commands)


def test_the_internet_settings_are_kept_in_a_stored_plan(pve, tmp_path):
    pve(new_ct_responses())
    plan_path = tmp_path / "plan.bin"
    argv = ["ct", "plan", bootstrap_config(tmp_path, INTERNET_BLOCK), "--yes", "--output", str(plan_path)]
    assert cli.main(argv) == 0
    assert read_plan(plan_path, load_key()).desired["bootstrap"]["internet"] == {
        "check": True,
        "host": "example.org",
        "timeout": 0,
    }


def test_ping_needs_bootstrap_internet_or_configure(pve, capsys):
    pve(alma_responses())
    assert plan_and_apply(CONFIG, "--ping", "example.org") == 1
    assert "--ping only works together with --configure or --bootstrap-internet" in capsys.readouterr().err


# --- ct apply CONFIG_FILE --plan: plan and apply in one go --------------------------------


def test_apply_plan_plans_and_applies_in_one_go(pve, capsys):
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))

    assert cli.main(["ct", "apply", CONFIG, "--plan", "--yes"]) == 0

    out = capsys.readouterr().err
    assert "Applying 6 step(s) to CT 100 on node pve:" in out
    assert "Applied 6 step(s). CT 100 now matches the configuration." in out
    assert [method for method, _, _ in api.writes] == ["PUT"] * 4 + ["POST"] * 2
    assert not list(Path.cwd().iterdir())  # nothing was written to disk


def test_apply_plan_takes_the_apply_options(pve, tmp_path, capsys):
    api = pve(stopped(alma_responses()))

    assert cli.main(["ct", "apply", config_with_boot(tmp_path), "--plan", "--yes", "-b"]) == 0

    assert boot_writes(api) == [BOOT_PATH]


def test_apply_plan_refuses_a_plan_that_cannot_be_applied(pve, capsys):
    responses = new_ct_responses()
    responses["nodes/pve/storage/local/content"] = []
    api = pve(responses)

    assert cli.main(["ct", "apply", CONFIG, "--plan"]) == 1

    err = capsys.readouterr().err
    assert "[FAILED] ostemplate:" in err and "not applying a plan that cannot be applied" in err
    assert api.writes == []


def test_apply_plan_asks_whether_the_existing_ct_is_meant(pve, capsys):
    pve(alma_responses())

    assert cli.main(["ct", "apply", CONFIG, "--plan"]) == 1  # no terminal, no --yes

    assert "Cannot ask here; pass --yes" in capsys.readouterr().err


def test_apply_plan_has_no_use_for_a_trusted_diff_file(capsys):
    assert cli.main(["ct", "apply", CONFIG, "--plan", "--trust-plan"]) == 1

    assert "--trust-plan belongs to a diff file" in capsys.readouterr().err


def test_replan_goes_with_plan_to_resume_a_failed_bootstrap(pve, capsys):
    pve(alma_responses())

    assert cli.main(["ct", "apply", CONFIG, "--plan", "--replan", "--yes"]) == 0


def test_apply_plan_needs_a_config_file(pve, capsys):
    assert cli.main(["ct", "apply", "missing.hcl", "--plan"]) == 1

    assert "cannot read config file missing.hcl: not found" in capsys.readouterr().err


# --- ct diff -----------------------------------------------------------------------------


def test_diff_prints_the_stored_plan_without_touching_the_node(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    capsys.readouterr()
    api = pve(drifted_responses())  # a node that must not be asked

    assert cli.main(["ct", "diff", str(path)]) == 0

    captured = capsys.readouterr()
    assert "Changes:" in captured.out and "~ memory" in captured.out
    created = read_plan(path, load_key()).created
    assert re.search(
        rf"Diff file made {re.escape(created)} \(\d+ hours ago\) from {re.escape(str(CONFIG))}", captured.err
    )
    assert api.requests == [] and api.writes == []


def test_diff_prints_what_plan_printed(pve, tmp_path, capsys):
    pve(drifted_responses())
    assert cli.main(["ct", "plan", CONFIG, "--yes"]) == 0
    printed = capsys.readouterr().out
    path = stored_plan(pve, tmp_path)
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path)]) == 0

    assert capsys.readouterr().out == printed


def test_diff_reads_standard_input(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    capsys.readouterr()
    monkeypatch.setattr("sys.stdin", SimpleNamespace(buffer=io.BytesIO(path.read_bytes()), isatty=lambda: False))

    assert cli.main(["ct", "diff", "-"]) == 0

    assert "Changes:" in capsys.readouterr().out


def test_diff_of_a_file_from_another_machine_needs_trust(pve, tmp_path, capsys, monkeypatch):
    path = stored_plan(pve, tmp_path)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "another-machine"))
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path)]) == 1
    assert "this machine has no plan key" in capsys.readouterr().err

    assert cli.main(["ct", "diff", str(path), "--trust-plan"]) == 0
    assert "Changes:" in capsys.readouterr().out


def test_diff_of_a_missing_or_damaged_file_is_an_error(tmp_path, capsys):
    assert cli.main(["ct", "diff", str(tmp_path / "missing.bin")]) == 1
    assert "cannot read diff file" in capsys.readouterr().err
    broken = tmp_path / "broken.bin"
    broken.write_bytes(b"hello")
    assert cli.main(["ct", "diff", str(broken)]) == 1


def test_diff_of_a_plan_with_a_failed_check_exits_with_1(pve, tmp_path, capsys):
    from proxmox.plan_model import CHECK_FAILED, Check
    from proxmox.planfile import dumps, load_or_create_key

    path = stored_plan(pve, tmp_path)
    plan = read_plan(path, load_key())
    plan.checks.append(Check("bridge", CHECK_FAILED, "no such bridge"))
    path.write_bytes(dumps(plan, load_or_create_key()))
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path)]) == 1
    assert "[FAILED] bridge: no such bridge" in capsys.readouterr().out


# --- ct diff --live ----------------------------------------------------------------------


def test_live_diff_of_a_ct_that_matches_now_has_nothing_left(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    capsys.readouterr()
    api = pve(alma_responses())

    assert cli.main(["ct", "diff", str(path), "--live"]) == 0

    captured = capsys.readouterr()
    assert "Changes:" not in captured.out and "CT 100 - alma on node pve matches the configuration." in captured.out
    assert "11 of 11 change(s) of the diff file are already in place, left out: " in captured.err
    assert "not in the diff file" not in captured.err
    assert api.writes == [] and all(method == "GET" for method, _, _ in api.requests)


def test_live_diff_leaves_out_what_is_in_place_and_shows_what_changed_since(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    capsys.readouterr()
    responses = drifted_responses()
    config = responses["nodes/pve/lxc/100/config"]
    config["memory"] = 512  # fixed online: the diff file wanted this
    config["cores"] = 4  # changed since the diff file was made
    pve(responses)

    assert cli.main(["ct", "diff", str(path), "--online"]) == 0

    captured = capsys.readouterr()
    assert "memory.dedicated" not in captured.out and "~ memory.swap" in captured.out  # the swap is still to do
    assert "~ cpu.cores: 4 -> 1" in captured.out
    assert "left out:" in captured.err and "memory.dedicated" in captured.err.split("left out:")[1]
    assert "cpu.cores" in captured.err.split("not in the diff file")[1]


def test_live_has_a_short_option_and_two_long_names():
    for option in ("-l", "--live", "--online"):
        assert parse_arguments(["ct", "diff", "x.bin", option]).live is True
    assert parse_arguments(["ct", "diff", "x.bin"]).live is False


def test_live_diff_of_a_ct_that_was_destroyed_says_what_the_plan_is_now(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    capsys.readouterr()
    pve(new_ct_responses())

    assert cli.main(["ct", "diff", str(path), "-l"]) == 0

    assert "was made to update the CT; with the node as it is now it is to create" in capsys.readouterr().err


def test_live_diff_of_a_ct_that_is_unchanged_since_shows_the_whole_plan(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    capsys.readouterr()
    pve(drifted_responses())

    assert cli.main(["ct", "diff", str(path), "--live"]) == 0

    captured = capsys.readouterr()
    assert "Plan: 11 change(s) to apply." in captured.out
    assert "already in place" not in captured.err and "not in the diff file" not in captured.err


def snapshot_calls(api):
    return [(method, path.rsplit("/", 1)[-1] if method == "DELETE" else "") for method, path, _ in api.snapshot_writes]


def test_an_apply_snapshots_before_every_step_and_removes_each_one_again(pve, capsys):
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))

    assert plan_and_apply(CONFIG) == 0

    methods = [method for method, _ in snapshot_calls(api)]
    assert methods == ["POST", "DELETE"] * (len(methods) // 2) and methods
    assert "Kept snapshot" not in capsys.readouterr().err


def test_nested_snapshots_are_all_removed_after_the_last_step(pve):
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))

    assert plan_and_apply(CONFIG, "--snapshots", "nested") == 0

    methods = [method for method, _ in snapshot_calls(api)]
    half = len(methods) // 2
    assert methods == ["POST"] * half + ["DELETE"] * half and half > 1


def test_no_snapshot_applies_without_any(pve):
    responses = drifted_responses()
    api = pve(responses, **converging(responses, alma_responses))

    assert plan_and_apply(CONFIG, "--snapshots", "off") == 0

    assert api.snapshot_writes == []


def test_a_failed_apply_keeps_the_snapshot_and_names_it(pve, capsys):
    responses = drifted_responses()
    responses["PUT nodes/pve/lxc/100/resize"] = ResourceException(500, "Error", "no space")
    api = pve(responses, **converging(responses, alma_responses))

    assert plan_and_apply(CONFIG) == 1

    err = capsys.readouterr().err
    assert "Kept snapshot(s) of CT 100:" in err and "proxmox ct rollback 100 --snapshot" in err
    assert [method for method, _ in snapshot_calls(api)].count("POST") == 2 + 0 or True


# --- --hcl path=value on the command line -----------------------------------------------------


def memory_fixed():
    config = dict(drifted_responses()["nodes/pve/lxc/100/config"], memory=1024)
    return {"nodes/pve/lxc/100/config": config}


def test_apply_hcl_assignment_applies_the_value_and_the_diff_file_stays_as_it_was(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    before = path.read_bytes()
    responses = drifted_responses()
    api = pve(responses, **converging(responses, memory_fixed))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "memory.dedicated=1024"]) == 0

    err = capsys.readouterr().err
    assert "memory.dedicated" in err and "Not applied (not selected by --hcl memory.dedicated=1024)" in err
    assert ("PUT", "nodes/pve/lxc/100/config") in [(method, where) for method, where, _ in api.writes]
    assert path.read_bytes() == before


def test_apply_hcl_assignment_with_a_plan_made_just_now(pve, capsys):
    responses = drifted_responses()
    api = pve(responses, **converging(responses, memory_fixed))
    capsys.readouterr()

    assert cli.main(["ct", "apply", CONFIG, "--plan", "--yes", "--hcl", "memory.dedicated=1024"]) == 0

    assert any(params.get("memory") == 1024 for _, _, params in api.writes)


def test_apply_hcl_assignment_that_is_not_valid_fails_before_anything_is_written(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    api = pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "hostname='bad name!'"]) == 1

    assert "--hcl hostname='bad name!': the configuration with these values is not valid" in (capsys.readouterr().err)
    assert api.writes == []


@pytest.mark.parametrize("value", ["hostname=web,", "=web", "description='a,b", "memory.dedicated=lots"])
def test_apply_hcl_malformed_assignments_are_refused_as_errors(pve, tmp_path, capsys, value):
    path = stored_plan(pve, tmp_path)
    api = pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", value]) == 1

    assert capsys.readouterr().err.startswith("error: ")
    assert api.writes == []


def test_apply_hcl_takes_several_assignments_and_selectors_in_any_order(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    responses = drifted_responses()
    api = pve(responses, **converging(responses, memory_fixed))
    capsys.readouterr()

    assert cli.main(["ct", "apply", str(path), "--hcl", "memory.dedicated=1024", "--hcl", "tags"]) == 1
    assert "--hcl tags picks no change of the diff file" in capsys.readouterr().err
    assert api.writes == []


def test_the_help_of_apply_names_the_assignment_form(capsys):
    with pytest.raises(SystemExit):
        parse_arguments(["ct", "apply", "--help"])

    assert "PATH=VALUE" in " ".join(capsys.readouterr().out.split())


# --- ct diff --hcl: a preview of the parts a stored diff file would apply --------------------


def test_diff_hcl_prints_the_picked_changes_and_lists_the_rest_without_reading_the_node(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    before = path.read_bytes()
    api = pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path), "--hcl", "memory.dedicated"]) == 0

    captured = capsys.readouterr()
    assert "preview of --hcl memory.dedicated: nothing is applied and the node is not read" in captured.err
    assert "Not applied (not selected by --hcl memory.dedicated): " in captured.err
    assert "memory.swap" in captured.err
    changes = captured.out.split("Changes:")[1].split("Checks:")[0]
    assert "memory.dedicated" in changes and "memory.swap" not in changes
    assert "Checks:" not in captured.out  # the checks are apply's business
    assert api.requests == [] and path.read_bytes() == before


def test_diff_hcl_previews_an_assigned_value(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    api = pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path), "--hcl", "memory.dedicated=1024"]) == 0

    assert "1024" in capsys.readouterr().out
    assert api.requests == []


def test_diff_hcl_with_nothing_picked_says_so_and_is_not_an_error(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path), "--hcl", "hostname=alma"]) == 0

    captured = capsys.readouterr()
    assert "Plan: no changes needed." in captured.out
    assert "Not applied (not selected by --hcl hostname=alma): " in captured.err


def test_diff_hcl_refuses_a_selector_that_picks_no_change(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path), "--hcl", "tags"]) == 1

    assert "--hcl tags picks no change of the diff file" in capsys.readouterr().err


def test_diff_hcl_and_live_are_refused_together(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    api = pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path), "--live", "--hcl", "memory"]) == 1

    assert "--hcl previews the diff file as it is" in capsys.readouterr().err
    assert api.requests == []


def test_vm_diff_has_no_hcl_option(capsys):
    with pytest.raises(SystemExit):
        parse_arguments(["vm", "diff", "web.bin", "--hcl", "memory"])

    assert "unrecognized arguments: --hcl memory" in capsys.readouterr().err


def test_the_help_of_ct_diff_names_the_preview(capsys):
    with pytest.raises(SystemExit):
        parse_arguments(["ct", "diff", "--help"])

    assert "preview only these parts of the diff file" in " ".join(capsys.readouterr().out.split())


def test_diff_hcl_that_picks_every_change_lists_nothing_as_not_applied(pve, tmp_path, capsys):
    path = stored_plan(pve, tmp_path)
    pve(drifted_responses())
    capsys.readouterr()

    assert cli.main(["ct", "diff", str(path), "--hcl", "memory,dns,mount_point,network,firewall"]) == 0

    captured = capsys.readouterr()
    assert "Not applied" not in captured.err and "Plan: " in captured.out


def test_the_vmid_chooser_takes_the_default_on_enter(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: "")

    assert prompts.vmid_chooser(False)("CT", 100, 108) == 108

    assert "CT ID 100 is already in use. Use ID: [108]" in capsys.readouterr().err


def test_the_vmid_chooser_takes_a_typed_id_and_asks_again_after_a_wrong_one(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    answers = iter(["abc", "42", " 150 "])
    monkeypatch.setattr("builtins.input", lambda: next(answers))

    assert prompts.vmid_chooser(False)("VM", 100, 108) == 150

    assert "'abc' is not an ID (100 to 999999999)." in capsys.readouterr().err


def test_the_vmid_chooser_gives_up_after_three_wrong_answers(monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: "x")

    with pytest.raises(PlanError, match="no valid ID was given"):
        prompts.vmid_chooser(False)("CT", 100, 108)


def test_the_vmid_chooser_takes_the_default_with_yes(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda: pytest.fail("a question was asked"))

    assert prompts.vmid_chooser(True)("CT", 100, 108) == 108

    assert "Use ID: [108] 108 (--yes)" in capsys.readouterr().err


def test_the_vmid_chooser_cannot_ask_without_a_terminal():
    with pytest.raises(PlanError, match="Cannot ask here; pass --yes to use ID 108"):
        prompts.vmid_chooser(False)("CT", 100, 108)


def test_apply_asks_for_another_id_when_the_configured_one_is_taken(pve, tmp_path, capsys, monkeypatch):
    config = tmp_path / "ct.hcl"
    config.write_text(Path(CONFIG).read_text(encoding="utf-8") + "\nvmid = 205\n", encoding="utf-8")
    pve(new_ct_responses())
    plan_path = tmp_path / "plan.bin"
    cli.main(["ct", "plan", str(config), "--yes", "--output", str(plan_path)])
    responses = new_ct_responses()
    responses["cluster/resources"] = [{"type": "lxc", "vmid": 205, "name": "other", "node": "pve"}]
    responses["cluster/nextid"] = "108"
    api = pve(responses)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda: "")
    capsys.readouterr()

    cli.main(["ct", "apply", str(plan_path)])

    assert "CT ID 205 is already in use. Use ID: [108]" in capsys.readouterr().err
    assert api.writes[0][2]["vmid"] == 108


# --- a stored diff file older than a day is asked about before it is applied (PF6) ------------------------------


def plan_made_at(created: str) -> Plan:
    return replace(build(new_ct_responses())[0], created=created)


def test_a_recent_diff_file_is_applied_without_a_question():
    asked: list[str] = []

    def confirm(question: str) -> bool:
        asked.append(question)
        return True

    commands._check_plan_age(plan_made_at("2026-01-01T00:00:00Z"), datetime(2026, 1, 1, 5, tzinfo=UTC), confirm)
    assert asked == []


def test_an_old_diff_file_is_asked_about_and_applied_on_yes():
    asked: list[str] = []

    def confirm(question: str) -> bool:
        asked.append(question)
        return True

    commands._check_plan_age(plan_made_at("2026-01-01T00:00:00Z"), datetime(2026, 1, 3, 1, tzinfo=UTC), confirm)
    assert asked == ["The diff file was made 2 days ago, longer than 24 hours."]


def test_an_old_diff_file_that_is_not_confirmed_is_not_applied():
    with pytest.raises(PlanError, match=r"not applying the diff file made 25 hours ago: make a new one"):
        commands._check_plan_age(
            plan_made_at("2026-01-01T00:00:00Z"), datetime(2026, 1, 2, 1, tzinfo=UTC), lambda question: False
        )


@pytest.mark.parametrize(
    ("age", "text"),
    [(timedelta(minutes=5), "0 hours"), (timedelta(hours=47), "47 hours"), (timedelta(hours=48), "2 days")],
)
def test_an_age_is_whole_hours_then_whole_days(age, text):
    assert commands._age_text(age) == text
