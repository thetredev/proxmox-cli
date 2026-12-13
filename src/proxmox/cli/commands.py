"""The commands: each turns its parsed arguments into settings, a connection and options.

This is the only place that reads the environment (``Settings.from_env``, once per command)
and creates the API client and the SSH shell, so tests replace ``create_client`` and
``create_shell`` here.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from importlib.metadata import version as installed_version
from pathlib import Path
from typing import Any

lazy from proxmoxer import ResourceException

from proxmox.apply import replan
from proxmox.cli.parser import STDIO
from proxmox.cli.prompts import (
    ask_how_to_stop,
    confirm_destroy,
    confirm_rollback,
    confirm_start,
    confirmer,
    offline_confirmer,
    replan_confirmer,
    vmid_chooser,
)
from proxmox.config import ConfigError, Settings
from proxmox.configure import VIA_PCT, NodeLogin, check_infra_dir, find_ct
from proxmox.ct import load_ct_config
from proxmox.ct_hcl import Rendered
from proxmox.ct_model import canonicalize
from proxmox.ct_state import KIND_CT, Guest, GuestKind, GuestStatus, PveReader
from proxmox.destroy import destroy_ct, referenced_disks
from proxmox.guest_types import CT_TYPE, GuestType, guest_type
from proxmox.lab import (
    ENV_AGENT,
    LabConfig,
    LabError,
    LabVm,
    e2e_environment,
    prerequisites,
    tool_environment,
    unclean_shutdown_message,
)
from proxmox.manpage import combined_page, page_files
from proxmox.manual import install_pages
from proxmox.plan import Confirm, Plan, PlanError, build_plan, find_target, preview_selection
from proxmox.plan_model import ACTION_NONE, ACTION_UPDATE, CHECK_FAILED, Check
from proxmox.plan_render import headline, render_checks, render_plan, summary
from proxmox.planfile import (
    MAX_PLAN_AGE,
    dumps,
    load_key,
    load_or_create_key,
    plan_age,
    read_plan,
    read_plan_stream,
    write_plan,
)
from proxmox.power import SHUTDOWN, START, STOP, power_ct, stop_ct
from proxmox.pve import create_client, get_version
from proxmox.remote import run_in_ct
from proxmox.report import Reporter, hide_secrets, sanitize, use_color
from proxmox.scaffold import create_file, scaffold_ct, scaffold_vm
from proxmox.selection import Selection
from proxmox.selfcheck import check_setup, lab_facts, openssh_probe, sshd_journal
from proxmox.snapshot import SnapshotOptions, Snapshots, describe, snapshot_detail
from proxmox.ssh import create_shell
from proxmox.tasks import ApplyError, api_errors
from proxmox.workflow import ApplyOptions, Connection, apply_and_report, configure_ct

Command = Callable[[argparse.Namespace, Reporter], int]


def tool_version() -> str:
    """The version of the installed ``proxmox-cli`` distribution (from git, see ``versioning.py``)."""
    return installed_version("proxmox-cli")


def connect(settings: Settings, *, with_shell: bool) -> Connection:
    """The API client and (if wanted and configured) the SSH shell; nothing connects yet."""
    shell = create_shell(settings.ssh) if with_shell else None
    return Connection(settings, create_client(settings.pve), shell)


def print_tool_version(_args: argparse.Namespace, _reporter: Reporter) -> int:
    """Print the version of this tool, as ``pyproject.toml`` says (the installed metadata)."""
    print(tool_version())
    return 0


def print_pve_version(_args: argparse.Namespace, _reporter: Reporter) -> int:
    """Print the running Proxmox VE version of the configured node."""
    print(get_version(connect(Settings.from_env(), with_shell=False).client))
    return 0


def run_check(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox check``: try the login(s) of the setup and print what works; 1 if something fails.

    ``--prepare-e2e``: the same against the lab VM of the end-to-end tests (see ``run_check_in_lab``).
    """
    if args.prepare_e2e:
        return run_check_in_lab(reporter, software=args.software)
    return print_checks(check_setup(Settings.from_env, create_client, create_shell), reporter)


def run_check_in_lab(reporter: Reporter, *, software: bool = False) -> int:
    """``proxmox check --prepare-e2e``: boot the lab VM as the end-to-end tests do, check the setup against it with
    the ``PROXMOX_E2E_*`` settings, and stop the VM (``LabVm.shutdown``). 1 if the VM does not stop cleanly.
    ``software``: without KVM (``--software``, see ``LabConfig.software``)."""
    e2e = e2e_environment()
    config = LabConfig.from_env(e2e, software=software)
    problems = prerequisites(config, keyscan=False)
    if problems:
        raise ConfigError("the lab VM cannot be started:\n" + "\n".join(f"  {problem}" for problem in problems))
    environ = tool_environment(e2e, config, agent=os.environ.get(ENV_AGENT))
    vm = LabVm(config)
    try:
        checks = _check_running_lab(vm, environ, reporter)
    except LabError as exc:
        raise ConfigError(str(exc)) from exc
    finally:
        clean = vm.shutdown()
        if not clean:
            reporter(unclean_shutdown_message(vm.pid))
    status = print_checks(checks, reporter)
    return status if clean else 1


def _check_running_lab(vm: LabVm, environ: dict[str, str], reporter: Reporter) -> list[Check]:
    """Start the lab VM, wait until its API and SSH port answer, and run the checks against it."""
    reporter(f"starting the lab VM from {vm.config.image} ...")
    vm.start()
    vm.wait_until_listening()
    reporter("the lab VM answers; checking the setup against it")
    # the lab's host key changes with every boot: it is not checked (and not saved) for this login only
    checks = check_setup(
        lambda: Settings.from_env(environ, None),
        create_client,
        lambda ssh: create_shell(ssh, accept_unknown_host_keys=True),
        environ=environ,
    )
    if any(check.subject == "ssh login" and check.status == CHECK_FAILED for check in checks):
        _report_lab_sshd(environ, reporter)
    return checks


def _report_lab_sshd(environ: dict[str, str], reporter: Reporter) -> None:
    """After a refused login, on stderr: the OpenSSH client's try, the guest's clock and CPU, its journal."""
    try:
        settings = Settings.from_env(environ, None)
        ssh = settings.ssh
        if ssh is not None:
            reporter(f"the OpenSSH client against the same lab, with the same key:\n{openssh_probe(ssh)}")
        client = create_client(settings.pve)
    except ConfigError as exc:
        reporter(f"cannot diagnose the refused login: {exc}")
        return
    try:
        reporter("the lab guest, from the API:\n" + "\n".join(lab_facts(client)))
        lines = sshd_journal(client)
    except api_errors() as exc:
        reporter(f"cannot read the lab's journal through the API (does the token have Sys.Syslog?): {exc}")
    else:
        shown = "\n".join(lines[-40:]) or "(no sshd or PAM lines)"
        reporter(f"the lab's journal, sshd and PAM lines (newest last):\n{shown}")


def print_checks(checks: list[Check], reporter: Reporter) -> int:
    """Print every check (the results on standard output, the failures again on standard error); 1 if one failed."""
    print(render_checks(checks, color=use_color(sys.stdout)))
    failed = [check for check in checks if check.status == CHECK_FAILED]
    if not failed:
        reporter("Everything that could be checked works.")
        return 0
    reporter(f"{len(failed)} check(s) failed:\n{render_checks(failed, color=reporter.color)}")
    return 1


def run_man(args: argparse.Namespace, _reporter: Reporter) -> int:
    """``proxmox man [cli|ct|vm]``: show a manual page with ``man``; without a page all three, combined. Its status."""
    man = shutil.which("man")
    if man is None:
        raise ConfigError("`man` is not installed; the manual pages are in " + str(page_files()["cli"].parent))
    if args.page is None:
        pages = page_files()
        texts = {kind: path.read_text(encoding="utf-8") for kind, path in pages.items()}
        return subprocess.run([man, "-l", "-"], input=combined_page(texts), text=True, check=False).returncode
    return subprocess.run([man, "-l", str(page_files()[args.page])], check=False).returncode


def run_man_install(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox man install [--path PATH]``: copy all three manual pages where ``man`` searches, or to ``PATH``."""
    for target in install_pages(list(page_files().values()), args.path):
        shown = "" if args.path else f"; `man {target.name.removesuffix('.1')}` shows it"
        reporter(f"Installed the manual page as {target}{shown}.")
    return 0


def _assume_yes(args: argparse.Namespace) -> bool:
    """``--yes`` or ``--force``: yes/no questions are answered yes."""
    return args.yes or args.force


def _require_file(path: Path) -> None:
    if not path.exists():
        raise ConfigError(f"cannot read config file {path.as_posix()}: not found")


def run_init(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct init`` / ``vm init``: write ``NAME.hcl`` (and a CT's ``infra/deploy.py``) into the directory."""
    command = GuestKind(args.kind).command
    args.dir.mkdir(parents=True, exist_ok=True)
    for created in (scaffold_ct if args.kind == KIND_CT else scaffold_vm)(args.name, args.dir):
        reporter(f"{'Kept (exists)' if created.kept else 'Created'} {created.path}")
    reporter(
        f"Next: edit the CHANGE lines of {args.dir / (args.name + '.hcl')}, then "
        f"`proxmox {command} validate`, `proxmox {command} plan` and `proxmox {command} apply --plan`."
    )
    return 0


def run_list(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct list`` / ``vm list``: the guests of that kind on the node, by ID."""
    client = connect(Settings.from_env(), with_shell=False).client
    guests = sorted((g for g in PveReader(client).guests() if g.kind == args.kind), key=lambda guest: guest.vmid)
    if args.json:
        rows = [{"id": g.vmid, "name": g.name, "status": g.status, "node": g.node} for g in guests]
        print(json.dumps(rows, indent=2))
    elif guests:
        table = [("ID", "NAME", "STATUS", "NODE")] + [
            (str(g.vmid), sanitize(g.name or "-"), sanitize(g.status or "-"), sanitize(g.node)) for g in guests
        ]
        widths = [max(len(row[column]) for row in table) for column in range(4)]
        for row in table:
            print("  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip())
    else:
        reporter("No containers." if args.kind == KIND_CT else "No virtual machines.")
    return 0


def _options_note(args: argparse.Namespace) -> list[str]:
    """The header lines that say what ``--unique`` and ``--with-defaults`` did (or would do)."""
    unique = (
        "No MAC addresses, and new volumes (storage, size) instead of the existing ones (--unique)."
        if args.unique
        else "MAC addresses and the existing volumes are written; --unique leaves them out."
    )
    defaults = (
        "Options at their Proxmox default are written too (--with-defaults)."
        if args.with_defaults
        else "Options at their Proxmox default are left out; --with-defaults writes them."
    )
    return [unique, defaults]


def _live_definition(args: argparse.Namespace, reporter: Reporter) -> tuple[Guest, Rendered]:
    """The CT or VM of ``args.guest`` as HCL2 text; what could not be read or written is reported as a warning."""
    kind = _kind(args)
    node = connect(Settings.from_env(), with_shell=kind.capabilities.raw_options)  # raw lxc options are read over SSH
    reader = PveReader(node.client, node.shell)
    guest = _the_guest(args, reader)
    with_lxc = node.shell is not None
    try:
        current = kind.read_current(reader, guest, with_firewall=True, with_lxc=with_lxc)
    except ResourceException as exc:  # a token without the right to see the firewall
        reporter(
            f"warning: the firewall could not be read ({exc.status_code} {exc.status_message}; does the token have "
            "VM.Audit?): it is not in the definition"
        )
        current = kind.read_current(reader, guest, with_firewall=False, with_lxc=with_lxc)
    if kind.capabilities.raw_options and not with_lxc:
        reporter("warning: raw lxc options are not in the definition: they are read over SSH (set PROXMOX_SSH_PUBKEY)")
    command = GuestKind(guest.kind).command
    missing = (
        "ostemplate, password, ssh_public_keys (a new CT from this file needs them)."
        if kind.kind == KIND_CT
        else "the image a disk was imported from (a new VM from this file needs a disk source)."
    )
    rendered = kind.render_hcl(
        current.canonical,
        vmid=guest.vmid,
        unique=args.unique,
        with_defaults=args.with_defaults,
        header=[
            f"{guest.label} on node {guest.node}, as `proxmox {command} show` / `{command} import` found it.",
            "",
            f"Review it before use. Not here, because the node does not report it: {missing}",
            *_options_note(args),
        ],
    )
    for item in rendered.skipped:
        reporter(f"warning: left out of the definition: {item}")
    return guest, rendered


def run_show(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct show`` / ``vm show``: the live CT or VM as an HCL2 definition on standard output."""
    print(_live_definition(args, reporter)[1].text, end="")
    return 0


_FILE_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")


def run_import(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct import`` / ``vm import``: the live CT or VM as an HCL2 file (never over an existing one)."""
    guest, rendered = _live_definition(args, reporter)
    command = GuestKind(guest.kind).command
    name = guest.name if guest.name and _FILE_SAFE_NAME.fullmatch(guest.name) else f"{command}-{guest.vmid}"
    path = args.output if args.output is not None else Path(f"{name}.hcl")
    if not create_file(path, rendered.text):
        raise ConfigError(f"{path} already exists and is not overwritten; choose another file with --output")
    reporter(
        f"Wrote {path} from {guest.label}. Check it with `proxmox {command} validate` and `proxmox {command} plan`."
    )
    return 0


def run_exec(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct exec`` / ``ct console``: run a command (or a shell) in the CT; its exit status."""
    if args.via == VIA_PCT and args.address is not None:
        raise ConfigError("--address has no meaning with --via pct")
    settings = Settings.from_env()
    node = connect(settings, with_shell=True)  # the shell only checks that the login reaches the CT's node
    reader = PveReader(node.client)
    reference = args.ct
    guest = find_ct(
        reader,
        vmid=reference if isinstance(reference, int) else None,
        hostname=None if isinstance(reference, int) else reference,
        node=None,
    )
    login = None
    if settings.ssh is not None:
        ssh = settings.ssh
        login = NodeLogin(ssh.host, ssh.user, ssh.port, ssh.public_key)
    return run_in_ct(
        reader,
        guest,
        args.command,
        via=args.via,
        address=args.address,
        ssh_user=args.ssh_user,
        ssh_port=args.ssh_port,
        wait_timeout=args.wait_timeout,
        node_login=login,
        progress=reporter,
        tty=sys.stdin.isatty() and sys.stdout.isatty(),
        check_node=node.shell.ensure_node if node.shell is not None else None,
    )


def _kind(args: argparse.Namespace) -> GuestType:
    """The kind of guest the command acts on: ``ct`` commands on CTs, ``vm`` commands on VMs."""
    return guest_type(args.kind)


def run_validate(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct|vm validate``: parse and check the file; with ``--json`` print the configuration."""
    if args.show_sensitive and not args.json:
        raise ConfigError("--show-sensitive only works together with --json")
    _require_file(args.config_file)
    config = _kind(args).load(args.config_file)[0]
    if args.json:
        print(json.dumps(config if args.show_sensitive else hide_secrets(config), indent=2))
    else:
        reporter(f"{args.config_file} is valid.")
    return 0


def make_plan(
    config_file: Path,
    *,
    confirm: Confirm,
    destroy_volumes: bool = False,
    vmid: int | None = None,
    kind: GuestType = CT_TYPE,
) -> tuple[Plan, Connection]:
    """Read ``config_file`` (a bad file is reported before anything connects), then plan it against the node.

    Returns the plan and the connection that planned it (planning only reads).
    """
    _require_file(config_file)
    config, sha256 = kind.load(config_file)  # one read of every file
    node = connect(Settings.from_env(), with_shell=True)
    plan = build_plan(
        config,
        PveReader(node.client, node.shell),
        config_path=str(config_file),
        config_sha256=sha256,
        confirm=confirm,
        destroy_volumes=destroy_volumes,
        vmid=vmid,
        guest_type=kind,
    )
    return plan, node


def run_plan(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct plan``: compare the file with the node; print the diff or store it as a diff file."""
    if args.output == STDIO and sys.stdout.isatty():
        raise PlanError(
            "not writing a diff file to a terminal: it is binary and would print on the screen. "
            "Redirect it to a file or a pipe, for example `--output plan.bin` or `--output - | ...`"
        )
    plan, _node = make_plan(
        args.config_file,
        confirm=confirmer(_assume_yes(args)),
        destroy_volumes=args.destroy_removed_disks,
        vmid=args.id,
        kind=_kind(args),
    )
    if args.output is None:
        print(render_plan(plan, color=use_color(sys.stdout)))  # the result: on standard output
        return 0 if plan.ok else 1

    # --output: save the plan instead of printing the diff; show the diff only if it cannot be saved
    if not plan.ok:
        reporter(render_plan(plan, color=reporter.color))
        raise PlanError(f"not storing a plan that cannot be applied: {args.output}")
    key = load_or_create_key()
    if args.output == STDIO:
        sys.stdout.buffer.write(dumps(plan, key))
        sys.stdout.buffer.flush()
    else:
        write_plan(plan, args.output, key)
    where = "Plan written to standard output" if args.output == STDIO else f"Plan saved to {args.output}"
    reporter(f"{headline(plan)}\n{summary(plan)}\n{where}")
    return 0


def read_diff_file(path: Path, *, trust: bool, kind: str = KIND_CT) -> Plan:
    """The plan in a diff file (``-``: standard input); its signature is checked unless ``trust``.

    The plan must be about a guest of ``kind``: ``ct`` commands read plans of CTs, ``vm`` commands of VMs.
    """
    key = load_key()
    if path == STDIO:
        if sys.stdin.isatty():
            raise PlanError(
                "not reading a diff file from a terminal: it is binary. Redirect it to the command, "
                "for example `ct apply - < plan.bin`"
            )
        return read_plan_stream(sys.stdin.buffer, key, trust=trust, kind=kind)
    return read_plan(path, key, trust=trust, kind=kind)


def _paths(plan: Plan) -> list[str]:
    return [change.path for change in plan.changes]


def _live_diff(plan: Plan, args: argparse.Namespace, reporter: Reporter) -> Plan:
    """The plan of the diff file merged with the live CT: the stored configuration planned against it now.

    What the diff file would change and the node already has is left out; what the CT got since is in.
    """
    node = connect(Settings.from_env(), with_shell=True)
    fresh = replan(plan, PveReader(node.client, node.shell), confirm=confirmer(_assume_yes(args)))
    stored, now = _paths(plan), _paths(fresh)
    noun = GuestKind(plan.kind).noun
    reporter(f"Diff file {_made_text(plan)} from {plan.config_file}; merged with the live {noun}, nothing is applied.")
    if plan.action != fresh.action:
        reporter(
            f"The diff file was made to {plan.action} the {noun}; with the node as it is now it is to {fresh.action}."
        )
    done = [path for path in stored if path not in now]
    if done:
        reporter(
            f"{len(done)} of {len(stored)} change(s) of the diff file are already in place, left out: {', '.join(done)}"
        )
    since = [path for path in now if path not in stored]
    if since:
        reporter(f"{len(since)} change(s) are not in the diff file (the {noun} changed since): {', '.join(since)}")
    return fresh


def run_diff(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct diff``: print a stored plan again; exit status 1 if it cannot be applied.

    With ``--live`` the plan is merged with the live CT first (the node is read, never written). With ``--hcl``
    only the parts ``apply --hcl`` would apply are printed (a preview: nothing is read from the node).
    """
    plan = read_diff_file(args.diff_file, trust=args.trust_plan, kind=args.kind)
    if args.hcl:
        if args.live:
            raise ConfigError("--hcl previews the diff file as it is; --live merges it with the node: use one of them")
        return _preview_selection(plan, Selection.parse(args.hcl), reporter)
    if args.live:
        plan = _live_diff(plan, args, reporter)
    else:
        reporter(f"Diff file {_made_text(plan)} from {plan.config_file}; it is not applied and the node is not read.")
    print(render_plan(plan, color=use_color(sys.stdout)))
    return 0 if plan.ok else 1


def _preview_selection(plan: Plan, select: Selection, reporter: Reporter) -> int:
    """``ct diff --hcl``: the changes of the selection, and what it leaves out; nothing is applied or read."""
    preview = preview_selection(plan, select)
    if preview.unmatched:
        have = ", ".join(change.path for change in [*preview.selected, *preview.left_out]) or "none"
        raise ApplyError(f"--hcl {', '.join(preview.unmatched)} picks no change of the diff file (changes: {have})")
    reporter(
        f"Diff file {_made_text(plan)} from {plan.config_file}; preview of --hcl {select}: nothing is applied and "
        "the node is not read. The checks are not shown: `ct apply` runs them."
    )
    shown = replace(
        plan,
        action=ACTION_UPDATE if preview.selected else ACTION_NONE,
        desired=preview.desired,
        changes=preview.selected,
        deselected=[],
        steps=[],
        checks=[],
        warnings=[],
    )
    print(render_plan(shown, color=use_color(sys.stdout)))
    if preview.left_out:
        paths = ", ".join(change.path for change in preview.left_out)
        reporter(f"Not applied (not selected by --hcl {select}): {paths}")
    return 0 if plan.ok else 1


def apply_options(args: argparse.Namespace) -> ApplyOptions:
    """The apply's options (and which options go with ``--plan``).

    The infra directory of ``--configure`` is checked now, so a typo does not surface after the
    CT was already changed.
    """
    if args.ping_given and args.configure is None and not args.bootstrap_internet:
        raise ConfigError("--ping only works together with --configure or --bootstrap-internet")
    if args.plan and args.trust_plan:
        raise ConfigError("--trust-plan belongs to a diff file; with --plan the plan is made just now")
    return ApplyOptions(
        replan=args.replan,
        confirm_replan=None if args.force else replan_confirmer(args.yes),
        choose_vmid=vmid_chooser(args.yes or args.force),
        boot=args.boot,
        bootstrap=args.bootstrap,
        bootstrap_internet=args.bootstrap_internet,
        configure=check_infra_dir(args.configure) if args.configure is not None else None,
        wait_timeout=args.wait_timeout,
        accept_new_host_key=args.accept_new_host_key,
        ping=args.ping if args.ping_given else None,  # None: the bootstrap block's host, else the default
        confirm=confirmer(_assume_yes(args)),
        confirm_offline=offline_confirmer(_assume_yes(args)),
        snapshot=snapshot_options(args),
        select=Selection.parse(args.hcl) if args.hcl else None,
    )


def snapshot_options(args: argparse.Namespace) -> SnapshotOptions:
    """``--snapshots off|atomic|nested``; nested snapshots are only ever the user's explicit wish."""
    return SnapshotOptions(enabled=args.snapshots != "off", nested=args.snapshots == "nested")


def run_apply(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct apply``: apply a diff file (``-``: from standard input), unless the node changed since."""
    options = apply_options(args)
    if args.plan:
        plan, node = make_plan(args.diff_file, confirm=options.confirm, kind=_kind(args))
        if not plan.ok:
            reporter(render_plan(plan, color=reporter.color))
            raise PlanError("not applying a plan that cannot be applied")
        return apply_and_report(plan, node, options, reporter)
    plan = read_diff_file(args.diff_file, trust=args.trust_plan, kind=args.kind)
    _check_plan_age(plan, datetime.now(UTC), replan_confirmer(args.yes))
    return apply_and_report(plan, connect(Settings.from_env(), with_shell=True), options, reporter)


def _check_plan_age(plan: Plan, now: datetime, confirm: Callable[[str], bool]) -> None:
    """Ask before applying a stored diff file older than ``MAX_PLAN_AGE`` (PF6): the node may have changed in
    ways the plan does not show. ``--yes`` (and ``--force``) answer yes; no answer is an error."""
    age = plan_age(plan, now)
    if age <= MAX_PLAN_AGE:
        return
    limit = int(MAX_PLAN_AGE.total_seconds() // 3600)
    if not confirm(f"The diff file was made {_age_text(age)} ago, longer than {limit} hours."):
        raise PlanError(f"not applying the diff file made {_age_text(age)} ago: make a new one with a plan")


def _age_text(age: timedelta) -> str:
    """An age as a reader says it: whole days from 48 hours on, else whole hours."""
    hours = int(age.total_seconds() // 3600)
    return f"{hours // 24} days" if hours >= 48 else f"{hours} hours"


def _made_text(plan: Plan) -> str:
    """When a diff file was made, and how long ago (``ct diff`` shows it: PF6)."""
    return f"made {plan.created} ({_age_text(plan_age(plan, datetime.now(UTC)))} ago)"


def run_destroy(args: argparse.Namespace, reporter: Reporter) -> int:
    """Destroy the CT or VM of ``--id``, of ``--hostname``, or that a configuration file describes.

    With ``--id`` or ``--hostname`` the file is not read; the file only needs ``vmid`` or the name (``hostname`` of
    a CT, ``name`` of a VM).
    """
    kind = _kind(args)
    noun = kind.noun
    if args.id is not None:
        desired, source = {"vmid": args.id}, f"ID {args.id}"
    elif args.hostname is not None:
        desired, source = {kind.name_option: args.hostname}, f"{kind.name_option} {args.hostname!r}"
    elif args.config_file is None:
        raise ConfigError(f"say which {noun} to destroy: give a CONFIG_FILE, or --id, or --hostname")
    else:
        _require_file(args.config_file)
        desired, source = kind.canonicalize(kind.load(args.config_file)[0]), str(args.config_file)
    client = connect(Settings.from_env(), with_shell=False).client
    reader = PveReader(client)

    guest = find_target(desired, reader.guests(), confirmer(_assume_yes(args)), kind=kind.kind)
    if guest is None:
        reporter(f"No {noun} matches {source}; nothing to destroy.")
        return 0
    if desired.get("node") not in (None, guest.node):
        raise PlanError(
            f"{noun} {guest.vmid} is on node {guest.node!r}, but the configuration says {desired['node']!r}"
        )
    guest = reader.with_current_status(guest)  # the cluster list lags behind a power change

    disks = referenced_disks(reader.get(guest.path("config")), guest.kind)
    reporter(f"{guest.label} on node {guest.node} ({guest.status}) will be DESTROYED.")
    reporter("Its disks are destroyed with it:")
    reporter("\n".join(f"  {key}: {volume}" for key, volume in disks) or "  (none)")
    reporter(
        "Also purged from job configurations, with its unreferenced disks (--prune)."
        if args.prune
        else "Job configurations and unreferenced disks are left alone (--prune includes them)."
    )
    # --id is the ID typed on the command line: asking for it again would confirm nothing new
    if not confirm_destroy(guest, args.force or args.id is not None):
        raise PlanError("not confirmed; nothing was destroyed")
    if guest.status == GuestStatus.RUNNING:
        how = ask_how_to_stop(guest, _assume_yes(args))
        if how is None:
            raise PlanError(f"the {noun} is running; nothing was stopped or destroyed")
        guest = stop_ct(client, guest, force=how == STOP, progress=reporter, kind=guest.kind)
    # the disks were shown before the question: a disk added since then would go with the guest unasked
    if sorted(referenced_disks(reader.get(guest.path("config")), guest.kind)) != sorted(disks):
        raise PlanError(
            f"the disks of {guest.label} changed after they were shown; nothing was destroyed. Run destroy again."
        )
    destroy_ct(client, guest, prune=args.prune, progress=reporter, kind=guest.kind)
    return 0


def run_power(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct|vm start|shutdown|stop|restart <id>``."""
    options = snapshot_options(args)
    client = connect(Settings.from_env(), with_shell=False).client
    reader = PveReader(client)
    guest = reader.with_current_status(find_ct(reader, vmid=args.id, hostname=None, node=None, kind=args.kind))
    snapshots = Snapshots(client, options=options, progress=reporter, kind=guest.kind)
    snapshots.bind(guest.node, guest.vmid)

    shutdown_timeout = getattr(args, "timeout", None)  # ct shutdown / restart only

    def power() -> int:
        if _power_changes_nothing(guest, args.action):
            power_ct(client, guest, args.action, progress=reporter, kind=guest.kind)  # says nothing is to do
            return 0
        with snapshots.around(f"{args.action} of the {guest.noun}"):
            power_ct(client, guest, args.action, progress=reporter, shutdown_timeout=shutdown_timeout, kind=guest.kind)
        return 0

    return snapshots.run(power)


def _power_changes_nothing(guest: Guest, action: str) -> bool:
    """A guest that already is as the action wants it is not changed, so it gets no snapshot."""
    if action == START:
        return guest.status == GuestStatus.RUNNING
    return action in (SHUTDOWN, STOP) and guest.status == GuestStatus.STOPPED


def _the_guest(args: argparse.Namespace, reader: PveReader) -> Guest:
    """The CT or VM (by the command's kind) that ``args.guest`` names by ID or name."""
    reference = args.guest
    return find_ct(
        reader,
        vmid=reference if isinstance(reference, int) else None,
        hostname=None if isinstance(reference, int) else reference,
        node=None,
        kind=args.kind,
    )


def run_snapshot(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct snapshot`` / ``vm snapshot``: take a snapshot of the CT or VM."""
    client = connect(Settings.from_env(), with_shell=False).client
    guest = _the_guest(args, PveReader(client))
    snapshots = Snapshots(client, progress=reporter, kind=guest.kind)
    snapshots.bind(guest.node, guest.vmid)
    name = snapshots.create(args.description, args.name)
    back = f"proxmox {GuestKind(guest.kind).command} rollback {guest.vmid} -s {name}"
    reporter(f"Took snapshot {name} of {guest.label}. Go back to it with `{back}`.")
    return 0


def run_rollback(args: argparse.Namespace, reporter: Reporter) -> int:
    """``proxmox ct rollback`` / ``vm rollback``: put the guest back to a snapshot (the newest unless named)."""
    client = connect(Settings.from_env(), with_shell=False).client
    reader = PveReader(client)
    guest = _the_guest(args, reader)
    snapshots = Snapshots(client, progress=reporter, kind=guest.kind)
    snapshots.bind(guest.node, guest.vmid)
    found = snapshots.entries()
    if not found:
        raise PlanError(f"{guest.label} has no snapshots")
    names = [entry["name"] for entry in found]
    name = args.snapshot or names[-1]
    if name not in names:
        raise PlanError(f"{guest.label} has no snapshot {name!r}; it has: {', '.join(describe(e) for e in found)}")
    lock = reader.get(guest.path("config")).get("lock")
    if lock:  # Proxmox refuses it too; the message says why
        raise PlanError(f"{guest.label} is locked ({lock}); nothing was rolled back. Try again when it is unlocked.")
    entry = next(entry for entry in found if entry["name"] == name)
    detail = snapshot_detail(entry, time.time())
    if not confirm_rollback(guest, name, _assume_yes(args), detail):
        raise PlanError("not confirmed; nothing was rolled back")
    reporter(f"Rolling {guest.label} back to snapshot {name} ...")
    snapshots.rollback(name)
    reporter(f"{guest.label} is back at snapshot {name}.")
    return 0


def run_configure(args: argparse.Namespace, reporter: Reporter) -> int:
    """Configure the inside of a CT with pyinfra; pyinfra's exit status.

    With ``pct exec``, pyinfra opens its own SSH connection to the node (``PROXMOX_SSH_*``); this
    process only uses SSH for the internet check.
    """
    if args.via == VIA_PCT and args.address is not None:
        raise ConfigError("--address has no meaning with --via pct")
    options = snapshot_options(args)
    _require_file(args.config_file)
    desired = canonicalize(load_ct_config(args.config_file))
    node = connect(Settings.from_env(), with_shell=True)
    snapshots = Snapshots(node.client, options=options, progress=reporter)
    return snapshots.run(lambda: _configure(args, node, reporter, desired, snapshots))


def _configure(
    args: argparse.Namespace, node: Connection, reporter: Reporter, desired: dict[str, Any], snapshots: Snapshots
) -> int:
    vmid = desired.get("vmid")
    return configure_ct(
        node,
        reporter,
        infra=args.infra,
        vmid=vmid,
        hostname=None if vmid is not None else desired.get("hostname"),
        address=args.address,
        ssh_user=args.ssh_user,
        ssh_port=args.ssh_port,
        extra=args.pyinfra_args,
        wait_timeout=args.wait_timeout,
        via=args.via,
        start_stopped=(lambda guest: None) if args.boot else (lambda guest: confirm_start(guest, _assume_yes(args))),
        ping=args.ping,
        snapshots=snapshots,
        accept_new_host_key=args.accept_new_host_key,
    )


# The `run` default of each parser -> the function (by name: looked up when it runs).
COMMANDS = {
    "check": "run_check",
    "man": "run_man",
    "man_install": "run_man_install",
    "version": "print_tool_version",
    "pve_version": "print_pve_version",
    "init": "run_init",
    "list": "run_list",
    "show": "run_show",
    "exec": "run_exec",
    "snapshot": "run_snapshot",
    "rollback": "run_rollback",
    "import": "run_import",
    "validate": "run_validate",
    "plan": "run_plan",
    "diff": "run_diff",
    "apply": "run_apply",
    "destroy": "run_destroy",
    "power": "run_power",
    "configure": "run_configure",
}
