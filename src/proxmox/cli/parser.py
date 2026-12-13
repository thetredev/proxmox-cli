"""The command line: arguments, options and which command they select.

The shape is ``proxmox [options] COMMAND [SUBCOMMAND] [arguments]``::

    proxmox version
    proxmox pve version
    proxmox ct init|list|show|import|exec|snapshot|rollback|validate|plan|diff|apply|configure|destroy ...
    proxmox ct start|shutdown|stop|restart ID
    proxmox vm init|list|show|import|snapshot|rollback|validate|plan|diff|apply|destroy ...
    proxmox vm start|shutdown|stop|restart ID

The options ``-v``/``--verbose``, ``-q``/``--quiet``, ``--debug``, ``--log-file PATH``,
``-f``/``--force`` and ``-y``/``--yes`` work with every command and anywhere before a ``--``
(``split_global_options`` takes them out before argparse sees the rest, so ``proxmox -fy ct plan``
and ``proxmox ct plan -fy x.hcl`` both work). Options and arguments of a command may come in any
order.
"""

import argparse
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from proxmox.configure import DEFAULT_WAIT_TIMEOUT, INTERNET_HOST, VIA_AUTO, VIA_CHOICES
from proxmox.ct_state import KIND_CT, KIND_VM, GuestKind
from proxmox.ct_validation import PING_HOST
from proxmox.guest_types import Capabilities, guest_type
from proxmox.power import ACTIONS as POWER_ACTIONS
from proxmox.power import CLEAN_SHUTDOWN_ACTIONS
from proxmox.report import DEBUG, NORMAL, QUIET, VERBOSE
from proxmox.snapshot import snapshot_name
from proxmox.validation_common import MAX_VMID, MIN_VMID

STDIO = Path("-")  # as an --output or diff file value: standard output / standard input (binary)


@dataclass(frozen=True, slots=True)
class GlobalOptions:
    """The global options taken out of the command line: verbosity, log file, force and yes."""

    verbosity: int = NORMAL
    log_file: Path | None = None
    force: bool = False  # ask nothing: confirmations that need an answer are taken as given
    yes: bool = False  # answer yes to every yes/no question

    @property
    def debug(self) -> bool:
        """Whether debug output (and a traceback of an internal error) was asked for."""
        return self.verbosity >= DEBUG


_VERBOSITY = {"-q": QUIET, "--quiet": QUIET, "-v": VERBOSE, "--verbose": VERBOSE, "--debug": DEBUG}
_SHORT_GLOBAL = {"f": "force", "y": "yes", "v": "verbose", "q": "quiet"}  # may be combined: -fy, -yf


def _is_short_cluster(argument: str) -> bool:
    """``-f``, ``-yf``, ``-fyv``: only global short options, so no option of a command is among them."""
    return len(argument) > 1 and argument[0] == "-" and argument[1] != "-" and set(argument[1:]) <= set(_SHORT_GLOBAL)


def split_global_options(arguments: Sequence[str]) -> tuple[GlobalOptions, list[str]]:
    """Take the options that every command has out of ``arguments`` (up to a ``--``)."""
    verbosity = NORMAL
    log_file: Path | None = None
    force = yes = False
    rest: list[str] = []
    items = iter(arguments)

    def louder(wanted: int) -> None:
        nonlocal verbosity
        verbosity = min(verbosity, wanted) if wanted == QUIET else max(verbosity, wanted)

    for argument in items:
        if argument == "--":
            rest += [argument, *items]
            break
        if argument in _VERBOSITY:
            louder(_VERBOSITY[argument])
        elif argument in ("--force", "--yes") or _is_short_cluster(argument):
            letters = {"--force": "f", "--yes": "y"}.get(argument, argument[1:])
            force |= "f" in letters
            yes |= "y" in letters
            for letter in letters:
                if letter in "vq":
                    louder(VERBOSE if letter == "v" else QUIET)
        elif argument == "--log-file" or argument.startswith("--log-file="):
            value = argument.partition("=")[2] if "=" in argument else next(items, "")
            if not value:
                raise SystemExit(_usage_error("--log-file needs a file name"))
            log_file = Path(value)
        else:
            rest.append(argument)
    return GlobalOptions(verbosity, log_file, force, yes), rest


def _usage_error(message: str) -> str:
    return f"proxmox: error: {message}"


_ALIAS_MARK = re.compile(r"\[\[(.+?)\]\]")  # [[man]] in a help text: shown like a command name (coloured on a terminal)


class _Formatter(argparse.HelpFormatter):
    """Help formatter of every parser: ``\\n`` in a help text starts a line, ``[[name]]`` is a command name."""

    def _split_lines(self, text: str, width: int) -> list[str]:
        theme = self._theme  # ty: ignore[missing-attribute]
        text = _ALIAS_MARK.sub(lambda mark: f"{theme.action}{mark[1]}{theme.reset}", text)
        lines: list[str] = []
        for paragraph in text.split("\n"):
            lines += super()._split_lines(paragraph, width)
        return lines


class _Parser(argparse.ArgumentParser):
    """Every parser of the tool: never has argparse's own ``-h`` (``add_global_options`` adds it, with the rest).

    ``add_subparsers`` makes its children of the same class, so no parser can forget this.
    """

    def __init__(self, *args, **kwargs):
        kwargs["add_help"] = False
        kwargs.setdefault("formatter_class", _Formatter)
        super().__init__(*args, **kwargs)


def _all_parsers(parser: argparse.ArgumentParser) -> list[argparse.ArgumentParser]:
    """The parser and every parser below it (``ct``, ``ct plan``, ...)."""
    found = [parser]
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for child in action.choices.values():
                if not any(child is known for known in found):  # an alias names the same parser again
                    found += _all_parsers(child)
    return found


def add_global_options(parser: argparse.ArgumentParser) -> None:
    """Give ``parser`` and every parser below it the options of every command, in one place.

    Called once, by ``build_parser``, after the whole tree exists: a command cannot forget them or
    list them differently. They are taken out of the arguments before parsing
    (``split_global_options``); this is what ``--help`` shows.
    """
    for each in _all_parsers(parser):
        _add_global_options(each)


def _add_global_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("options of every command")
    group.add_argument("-h", "--help", action="help", help="show this help message and exit")
    group.add_argument("-v", "--verbose", action="store_true", help="also show every API call and SSH command")
    group.add_argument("-q", "--quiet", action="store_true", help="only show warnings and errors (and results)")
    group.add_argument("--debug", action="store_true", help="like -v, and show where an error was raised")
    group.add_argument("--log-file", metavar="PATH", help="also write everything (debug level) to this file")
    group.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="never ask for confirmation, whatever the command; implies --yes",
    )
    group.add_argument("-y", "--yes", action="store_true", help="answer yes to every yes/no question")


def _hostname_short_option(arguments: list[str]) -> list[str]:
    """``ct|vm destroy -h NAME`` is ``--hostname NAME``; a bare ``-h`` (nothing or an option after it) is help."""
    out: list[str] = []
    for position, argument in enumerate(arguments):
        following = arguments[position + 1] if position + 1 < len(arguments) else "-"
        out.append("--hostname" if argument == "-h" and not following.startswith("-") else argument)
    return out


def parse_arguments(arguments: list[str]) -> argparse.Namespace:
    """The command and its arguments; argparse exits on a usage error, as usual.

    Everything after the first ``--`` of ``ct configure`` goes to pyinfra unchanged, of ``ct exec`` is the command.
    """
    extra: list[str] = []
    if arguments[:2] in (["ct", "destroy"], ["vm", "destroy"]):
        arguments = _hostname_short_option(arguments)
    if arguments[:2] in (["ct", "configure"], ["ct", "exec"], ["ct", "console"]) and "--" in arguments:
        cut = arguments.index("--")
        arguments, extra = arguments[:cut], arguments[cut + 1 :]
    args = build_parser().parse_args(arguments)
    if args.run == "configure":
        args.pyinfra_args = extra
    elif args.run == "exec":
        args.command = extra
    return args


def hostname_argument(text: str) -> str:
    """An argparse ``type`` for a host name or address to ping (never something like ``-f``)."""
    if not PING_HOST.fullmatch(text):
        raise argparse.ArgumentTypeError(f"not a host name: {text!r}")
    return text


def bounded_int(minimum: int, maximum: int | None = None) -> Callable[[str], int]:
    """An argparse ``type`` for an integer in ``minimum`` .. ``maximum`` (no upper bound: None)."""

    def parse(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
        if value < minimum or (maximum is not None and value > maximum):
            bounds = f"{minimum} - {maximum}" if maximum is not None else f">= {minimum}"
            raise argparse.ArgumentTypeError(f"{value} is out of range ({bounds})")
        return value

    return parse


VMID_ARG = bounded_int(MIN_VMID, MAX_VMID)  # an argparse type for a CT ID

POWER_HELP = {
    "start": "start a stopped {noun} and wait until it runs",
    "shutdown": "shut a {noun} down cleanly and wait until it is stopped",
    "stop": "stop a {noun} at once (like pulling the plug) and wait until it is stopped",
    "restart": "restart (reboot cleanly) a running {noun} and wait until it runs again",
}


class _GivenHost(argparse.Action):
    """Store the value and remember that it was given (``ping_given``), so a default is not mistaken for it."""

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        namespace.ping_given = True


_THING: dict[str, str] = {
    KIND_CT: "container",
    KIND_VM: "virtual machine",
}  # what a definition describes, in help texts


def kind_command(kind: str) -> str:
    """The command group of a kind of guest: ``ct`` or ``vm``."""
    return GuestKind(kind).command


_WAIT_TIMEOUT_HELP = (
    "how long to wait for the CT to be running and online, and then for an SSH server to answer on one of its "
    f"addresses (RFC 1918 / ULA first; a lone public interface only after that) (default: {DEFAULT_WAIT_TIMEOUT}; "
    "0: look once)"
)


def _leaf(
    subparsers: argparse._SubParsersAction, name: str, run: str, help_text: str, aliases: Sequence[str] = ()
) -> argparse.ArgumentParser:
    """A command that does something: its parser gets the options of every command and its ``run`` name."""
    summary = help_text.split(". ", maxsplit=1)[0].rstrip(".")
    if aliases:  # `doc (man)` would be the label; the name stands alone and the aliases get a line of their own
        summary += "\nAlias: " + ", ".join(f"[[{alias}]]" for alias in aliases)
    parser = subparsers.add_parser(name, aliases=aliases, help=summary, description=help_text)
    if aliases:
        subparsers._choices_actions[-1].metavar = name
    parser.set_defaults(run=run)
    return parser


def _add_man(subparsers: argparse._SubParsersAction) -> None:
    """``man`` (alias ``doc``): the manual pages; without a page all of them, combined."""
    man = _leaf(
        subparsers,
        "man",
        "man",
        "Show the manual pages with man: `man cli` (the command line), `man ct` and `man vm` (the definition files of "
        "a container and of a virtual machine), or without a page all three in one. The pages are part of the "
        "installation. `doc` is the same command.",
        aliases=["doc"],
    )
    man.set_defaults(page=None)
    pages = man.add_subparsers(dest="subcommand", metavar="PAGE")
    for page, summary in (
        ("cli", "The command line: options, commands, environment, files and exit status."),
        ("ct", "The definition file of a container (ct.hcl): every option."),
        ("vm", "The definition file of a virtual machine (vm.hcl): every option."),
    ):
        page_parser = _leaf(pages, page, "man", summary)
        page_parser.set_defaults(page=page)
    install = _leaf(
        pages,
        "install",
        "man_install",
        "Install all three manual pages (proxmox.1, proxmox.ct.1 and proxmox.vm.1) where man finds them, so that "
        "`man proxmox`, `man proxmox.ct` and `man proxmox.vm` work: into your own man directory if man searches "
        "one (usually ~/.local/share/man), else, run as root, into /usr/local/share/man. With --path they go "
        "there instead.",
    )
    install.set_defaults(page=None)
    install.add_argument(
        "--path",
        metavar="PATH",
        type=Path,
        default=None,
        help="install into this directory (made if missing) under the names proxmox.1, proxmox.ct.1 and "
        "proxmox.vm.1; or, if PATH ends in a section like .1, under that name: ~/test/proxmox-test.1 gives "
        "proxmox-test.1, proxmox-test.ct.1 and proxmox-test.vm.1. A section other than 1 or a name other than "
        "proxmox is used as given, with a warning",
    )


def _add_pve(subparsers: argparse._SubParsersAction) -> None:
    pve = subparsers.add_parser("pve", help="the Proxmox VE node: its version")
    commands = pve.add_subparsers(dest="subcommand", required=True, metavar="SUBCOMMAND")
    _leaf(commands, "version", "pve_version", "Print the running Proxmox VE version of the node.")


SNAPSHOT_MODES = ("off", "atomic", "nested")


def _snapshot_options(parser: argparse.ArgumentParser, kind: str = KIND_CT) -> None:
    """``--snapshots`` of every command that changes a CT or VM."""
    noun = GuestKind(kind).noun
    kept = f"to go back with `{GuestKind(kind).command} rollback`"
    parser.add_argument(
        "--snapshots",
        choices=SNAPSHOT_MODES,
        default="atomic",
        help=(
            f"off: take no snapshot. atomic: every change is preceded by a snapshot of the {noun}, removed again "
            f"once the change succeeded, so they are never nested; the one of a failed change is kept {kept}. "
            "nested: keep the snapshots of the changes until everything succeeded, one on top of the other, and "
            "remove them all at the end (default: atomic)"
        ),
    )


def _guest_reference_argument(parser: argparse.ArgumentParser, kind: str = KIND_CT) -> None:
    noun = GuestKind(kind).noun
    parser.add_argument(
        "guest",
        type=ct_reference,
        metavar="ID|HOSTNAME" if kind == KIND_CT else "ID|NAME",
        help=f"the {noun}: its ID, or its exact name on the cluster (a number from 100 up is taken as an ID)",
    )


def _add_snapshot(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun, command = GuestKind(kind).noun, kind_command(kind)
    parser = _leaf(
        commands,
        "snapshot",
        "snapshot",
        f"Take a snapshot of a {noun}, with the routine every change of a {noun} takes its safety snapshot with. "
        f"The snapshot stays until you remove it (in the Proxmox web interface); `{command} rollback` goes back to it.",
    )
    _guest_reference_argument(parser, kind)
    parser.add_argument(
        "-n", "--name", type=snapshot_name, metavar="NAME", help="the snapshot's name (default: proxmox-DATE-TIME-1)"
    )
    parser.add_argument(
        "-m", "--description", default=f"proxmox-cli: {command} snapshot", help="the snapshot's description"
    )


def _add_rollback(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun = GuestKind(kind).noun
    parser = _leaf(
        commands,
        "rollback",
        "rollback",
        f"Put a {noun} back to the state of a snapshot (the newest one unless --snapshot says which). Everything "
        f"the {noun} did since is lost, so it asks first (--yes answers yes). Proxmox decides whether a running "
        f"{noun} may be rolled back, and what happens to newer snapshots.",
    )
    _guest_reference_argument(parser, kind)
    parser.add_argument(
        "-s", "--snapshot", type=snapshot_name, metavar="NAME", help="the snapshot to go back to (default: the newest)"
    )


def _add_power(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun = GuestKind(kind).noun
    for action in POWER_ACTIONS:
        text = POWER_HELP[str(action)].format(noun=noun)
        parser = _leaf(commands, str(action), "power", f"{text[0].upper()}{text[1:]}.")
        parser.add_argument("id", type=VMID_ARG, metavar="ID", help=f"the {noun}'s ID")
        parser.set_defaults(action=str(action))
        _snapshot_options(parser, kind)
        if action in CLEAN_SHUTDOWN_ACTIONS:
            parser.add_argument(
                "--timeout",
                type=bounded_int(1),
                metavar="SECONDS",
                help=(
                    f"the seconds Proxmox gives the {noun} to shut down cleanly (also before a restart's boot); "
                    f"a {noun} that has not stopped by then makes the command fail, it is not killed "
                    "(default: Proxmox's own, 60)"
                ),
            )


def _config_argument(parser: argparse.ArgumentParser, kind: str = KIND_CT) -> None:
    parser.add_argument(
        "config_file", type=Path, metavar="CONFIG_FILE", help=f"the HCL2 definition of the {GuestKind(kind).noun}"
    )


def ct_reference(text: str) -> int | str:
    """An argparse ``type`` for a CT given by ID or by name: a number in the ID range is an ID, else a hostname."""
    if text.isdecimal() and MIN_VMID <= int(text) <= MAX_VMID:
        return int(text)
    if not text or text.startswith("-"):
        raise argparse.ArgumentTypeError(f"not a CT ID or hostname: {text!r}")
    return text


def _add_list(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    things, others = ("containers", "Virtual machines") if kind == KIND_CT else ("virtual machines", "Containers")
    parser = _leaf(
        commands,
        "list",
        "list",
        f"List the {things} of the node: ID, name, status and node (to look up an ID for --id). "
        f"{others} are not listed. Only reads.",
    )
    parser.add_argument("-j", "--json", action="store_true", help="print the list as JSON")


def _ct_argument(parser: argparse.ArgumentParser, kind: str = KIND_CT) -> None:
    noun = GuestKind(kind).noun
    _guest_reference_argument(parser, kind)
    parser.add_argument(
        "-u",
        "--unique",
        action="store_true",
        help=(
            f"leave out what makes the {noun} unique, like the unique option of a Proxmox restore: no MAC "
            "addresses, and storage and size (a new volume) instead of the volume that exists. Without it they "
            "are written"
        ),
    )
    parser.add_argument(
        "-d",
        "--with-defaults",
        action="store_true",
        help="also write the options that have their Proxmox default value (left out by default)",
    )


def _add_show(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun, command = GuestKind(kind).noun, kind_command(kind)
    rest = (
        "What the node does not report (ostemplate, password, ssh_public_keys) is not in it, values equal to the "
        "Proxmox default are left out, and raw lxc options need the SSH login (PROXMOX_SSH_PUBKEY)."
        if kind == KIND_CT
        else "What the node does not report (the image a disk was imported from) is not in it, and values equal "
        "to the Proxmox default are left out."
    )
    parser = _leaf(
        commands,
        "show",
        "show",
        f"Print the live configuration of a {noun} as an HCL2 definition (the reverse of `{command} plan`: "
        f"planning that text finds nothing to change). Only reads. {rest}",
    )
    _ct_argument(parser, kind)


def _add_exec(commands: argparse._SubParsersAction) -> None:
    parser = _leaf(
        commands,
        "exec",
        "exec",
        "Run a command in a running CT, or open a shell in it (no command), with the terminal handed to ssh: "
        "`proxmox ct exec 100 -- ls -l /etc`, `proxmox ct console alma`. Everything after -- is the command, "
        "and its exit status is the command's. The CT is reached like `ct configure` does: over SSH to the CT's "
        "address (an internal address first) or, if no SSH server answers there, with pct exec through SSH to "
        "the node. Never starts the CT.",
        aliases=["console"],
    )
    parser.add_argument(
        "ct",
        type=ct_reference,
        metavar="ID|HOSTNAME",
        help="the CT: its ID, or its exact name on the cluster (a number from 100 up is taken as an ID)",
    )
    parser.add_argument(
        "--via",
        choices=VIA_CHOICES,
        default=VIA_AUTO,
        help=(
            "ssh (to the CT), pct (pct exec through SSH to the node as PROXMOX_SSH_USER, root) or auto: ssh "
            "if an SSH server answers in the CT, else pct (default: auto)"
        ),
    )
    parser.add_argument("--address", metavar="HOST", help="connect to this host/IP instead of the CT's own address")
    parser.add_argument("--ssh-user", default="root", metavar="USER", help="SSH user in the CT (default: root)")
    parser.add_argument(
        "--ssh-port",
        type=bounded_int(1, 65535),
        default=22,
        metavar="PORT",
        help="SSH port of the CT (default: 22)",
    )
    parser.add_argument(
        "--wait-timeout", type=bounded_int(0), default=DEFAULT_WAIT_TIMEOUT, metavar="SECONDS", help=_WAIT_TIMEOUT_HELP
    )


def _add_import(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun, command = GuestKind(kind).noun, kind_command(kind)
    parser = _leaf(
        commands,
        "import",
        "import",
        f"Write the live configuration of a {noun} to an HCL2 file, to manage a {noun} that was made by hand "
        f"(the same text as `{command} show`). An existing file is refused, not overwritten (checked before "
        "the write). Only reads the node.",
    )
    _ct_argument(parser, kind)
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="FILE",
        help=(
            f"the file to write (default: {'the hostname' if kind == KIND_CT else 'the name'} as NAME.hcl in "
            f"the current directory, or {command}-ID.hcl when that is not a safe file name)"
        ),
    )


def _add_init(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    if kind == KIND_CT:
        text = (
            "Create a starting point for a new CT in DIR: NAME.hcl (a minimal definition that validates; the values "
            "that depend on your node are marked CHANGE) and infra/deploy.py (a minimal pyinfra deploy for "
            "`ct configure`). Existing files are not overwritten: an existing NAME.hcl is an error (checked before "
            "the write), an existing infra/deploy.py is kept. Needs no connection to the node."
        )
    else:
        text = (
            "Create a starting point for a new VM in DIR: NAME.hcl (a minimal definition that validates; the values "
            "that depend on your node are marked CHANGE). An existing NAME.hcl is refused, not overwritten. Needs no "
            "connection to the node."
        )
    parser = _leaf(commands, "init", "init", text)
    parser.add_argument(
        "-n",
        "--name",
        required=True,
        metavar="NAME",
        help=("the CT's hostname" if kind == KIND_CT else "the VM's name") + ", and the file's name",
    )
    parser.add_argument(
        "dir", nargs="?", type=Path, default=Path("."), metavar="DIR", help="where to create the files (default: .)"
    )


def _add_validate(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    parser = _leaf(
        commands,
        "validate",
        "validate",
        f"Parse and validate an HCL2 {_THING[kind]} definition. Needs no connection to the node.",
    )
    _config_argument(parser, kind)
    parser.add_argument(
        "-j", "--json", action="store_true", help="pretty print the parsed and validated configuration as JSON"
    )
    parser.add_argument(
        "--show-sensitive",
        action="store_true",
        help="with --json: print secrets (a password) as they are, instead of (sensitive)",
    )


def _add_plan(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun, option = GuestKind(kind).noun, GuestKind(kind).name_option
    parser = _leaf(
        commands,
        "plan",
        "plan",
        f"Compare a {_THING[kind]} definition with the node and print what would change (the diff). "
        f"This is always a dry run; it never changes anything on the node. The {noun} is found by --id, "
        f"else by the vmid of the file, else by its {option}.",
    )
    _config_argument(parser, kind)
    parser.add_argument(
        "-i", "--id", type=VMID_ARG, metavar="ID", help=f"the {noun}'s ID; wins over `vmid` and `{option}` of the file"
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        metavar="DIFF_FILE",
        help=(
            f"save the plan to a (binary, signed) diff file that `{kind_command(kind)} apply` uses, instead of "
            "printing it; '-' writes it to standard output"
        ),
    )
    if not guest_type(kind).capabilities.removed_disks_destroyed:  # a VM's removed disk is detached, not destroyed
        parser.set_defaults(destroy_removed_disks=False)
        return
    parser.add_argument(
        "--destroy-removed-disks",
        action="store_true",
        help=(
            "also DESTROY the disk of every mount point that the configuration removes (without "
            "this, Proxmox keeps it as an unused disk of the CT). A diff file carries the decision."
        ),
    )


def _add_diff(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun, command = GuestKind(kind).noun, kind_command(kind)
    parser = _leaf(
        commands,
        "diff",
        "diff",
        f"Print the plan stored in a diff file (made by `{command} plan --output`) again, as `{command} plan` "
        "printed it, without applying it: to review a diff file you got from somewhere else. The signature is "
        "checked (a file from another machine needs --trust-plan). It shows the state when the file was made; "
        f"nothing is read from the node, and `{command} apply` checks the node again. With --live the {noun} is "
        "read from the node and only what the diff file would still change is shown.",
    )
    parser.add_argument(
        "-l",
        "--live",
        "--online",
        dest="live",
        action="store_true",
        help=(
            f"read the {noun} from the node and show the diff file merged with it: the stored "
            f"configuration planned against the {noun} as it is now. Changes that are already in place are left "
            f"out; changes the {noun} got since are shown. Only reads the node"
        ),
    )
    parser.add_argument(
        "diff_file", type=Path, metavar="DIFF_FILE", help="the diff file; '-' reads it from standard input"
    )
    parser.add_argument(
        "--trust-plan",
        action="store_true",
        help="show a diff file that is not signed with this machine's plan key (~/.config/proxmox/plan.key)",
    )
    if guest_type(kind).capabilities.selection:
        parser.add_argument(
            "--hcl",
            action="append",
            metavar="PATHS",
            help=(
                "preview only these parts of the diff file, as `apply --hcl` would apply them (the same paths and "
                "PATH=VALUE assignments, comma separated or repeated): the picked changes are printed, the rest is "
                "listed as not applied. Nothing is applied and the node is not read; not together with --live"
            ),
        )
    else:
        parser.set_defaults(hcl=None)  # a VM has no parts to pick


def _add_accept_new_host_key(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--accept-new-host-key",
        action="store_true",
        help=(
            "with --configure, and when the CT is reached over SSH: accept a host key the CT has not shown before "
            "and save it to known_hosts (for a CT that was just created). Without it the key must already be known: "
            "a CT whose key is not in known_hosts is refused"
        ),
    )


def _add_apply_options(parser: argparse.ArgumentParser, capabilities: Capabilities) -> None:
    """The options of ``apply`` for the features the kind of guest has (``guest_types.Capabilities``).

    A feature the kind does not have gets the defaults that ``apply`` reads, and no option.
    """
    if capabilities.bootstrap:
        parser.add_argument(
            "--bootstrap",
            action="store_true",
            help=(
                "run the `bootstrap` block of the configuration even if the CT already exists (a running CT is "
                "shut down for it); it runs by default only for a CT that the apply created"
            ),
        )
        internet = parser.add_mutually_exclusive_group()
        internet.add_argument(
            "-I",
            "--bootstrap-internet",
            dest="bootstrap_internet",
            action="store_const",
            const=True,
            default=None,
            help=(
                "run the `boot` scripts of the bootstrap only once the CT can reach the internet (ping), whatever "
                "`bootstrap { internet { check } }` says. If it cannot, you are asked whether to run them anyway"
            ),
        )
        internet.add_argument(
            "-N",
            "--no-bootstrap-internet",
            dest="bootstrap_internet",
            action="store_const",
            const=False,
            help="run the `boot` scripts of the bootstrap without checking for internet access",
        )
    else:
        parser.set_defaults(bootstrap=False, bootstrap_internet=None)
    if capabilities.configure:
        parser.add_argument(
            "-i",
            "--configure",
            type=Path,
            metavar="INFRA_DIR",
            help=(
                "boot the CT afterwards (like --boot), then configure its inside with pyinfra, as "
                "`proxmox ct configure CONFIG_FILE --infra INFRA_DIR` does (the CT is the one that was applied, "
                "also a new one)"
            ),
        )
    else:
        parser.set_defaults(configure=None)
    if capabilities.ping:
        parser.add_argument(
            "-p",
            "--ping",
            action=_GivenHost,
            type=hostname_argument,
            default=INTERNET_HOST,
            metavar="FQDN",
            help=(
                "with --configure or --bootstrap-internet: the host the CT has to ping to prove internet access "
                f"(default: {INTERNET_HOST}; without --ping the bootstrap uses `internet {{ host }}` if it sets one)"
            ),
        )
    else:
        parser.set_defaults(ping=INTERNET_HOST)
    if capabilities.configure:
        parser.add_argument(
            "--wait-timeout",
            type=bounded_int(0),
            default=DEFAULT_WAIT_TIMEOUT,
            metavar="SECONDS",
            help=f"with --configure: {_WAIT_TIMEOUT_HELP}",
        )
        _add_accept_new_host_key(parser)
    else:
        parser.set_defaults(wait_timeout=DEFAULT_WAIT_TIMEOUT, accept_new_host_key=False)
    if capabilities.selection:
        parser.add_argument(
            "--hcl",
            action="append",
            metavar="PATHS",
            help=(
                "apply only these parts of the diff file, by their HCL path, comma separated (or repeat the option): "
                "a block (network, rootfs, firewall), one item (network.net0 or network.eth0, mount_point[/srv]) or "
                "one option (rootfs.size, network.net0.bridge, firewall.rule[2], firewall.alias.lan). An option can "
                "also be given a value for this apply, PATH=VALUE (hostname=web, network.net0.bridge='testbridge', "
                'tags=["a","b"]); the diff file itself is not changed, and the assigned option is applied with the '
                "selected parts. The rest of the diff file is not applied (and listed afterwards); the node still has"
                " to be as planned. Only for a CT that exists: a new CT can only be created fully. A label with a dot"
                " goes in brackets, network[eth0.100]; a value with a comma goes in quotes"
            ),
        )

    else:
        parser.set_defaults(hcl=None)


def _add_apply(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun, command = GuestKind(kind).noun, kind_command(kind)
    then = (
        "Then bootstrap a new CT and boot or configure it, if asked to."
        if kind == KIND_CT
        else "Then boot the VM, if asked to."
    )
    parser = _leaf(
        commands,
        "apply",
        "apply",
        f"Apply a diff file (made by `{command} plan --output`), unless the node changed since the "
        f"plan was made. {then}",
    )
    parser.set_defaults(ping_given=False)
    _snapshot_options(parser, kind)
    parser.add_argument(
        "diff_file",
        type=Path,
        metavar="DIFF_FILE",
        help="the diff file; '-' reads it from standard input (with --plan: the CONFIG_FILE to plan)",
    )
    parser.add_argument(
        "--plan",
        action="store_true",
        help=(
            "the argument is a CONFIG_FILE, not a diff file: plan it and apply that plan right away, with "
            f"nothing written to disk (like `{command} plan CONFIG_FILE --output - | {command} apply -`)"
        ),
    )
    parser.add_argument(
        "-b",
        "--boot",
        action="store_true",
        help=f"boot the {noun} afterwards, whatever `boot` in the configuration says",
    )
    _add_apply_options(parser, guest_type(kind).capabilities)
    parser.add_argument(
        "--replan",
        action="store_true",
        help=(
            "apply even if the node has changed since the plan was made: plan the configuration again (it is "
            "shown and you are asked, unless --force), and resume a failed bootstrap of an existing CT from the "
            "script that failed"
        ),
    )
    parser.add_argument(
        "--trust-plan",
        action="store_true",
        help=(
            "apply a plan that is not signed with this machine's plan key "
            "(~/.config/proxmox/plan.key), e.g. one stored elsewhere. Only for diff files you trust"
        ),
    )


def _add_configure(commands: argparse._SubParsersAction) -> None:
    parser = _leaf(
        commands,
        "configure",
        "configure",
        "Configure the inside of a CT with pyinfra: wait until the CT is running and online "
        "(a stopped CT is started with --boot, or if you say so), then run pyinfra on INFRA_DIR/deploy.py with "
        "INFRA_DIR/inventories/host.py, or a generated inventory that connects over SSH to the "
        "CT's address (or, if no SSH server answers there, runs pyinfra's commands with pct exec "
        "through SSH to the PVE node). The CT is the one the configuration file names (vmid, else hostname). "
        "Everything after -- is passed to pyinfra unchanged (e.g. -- --dry -vv).",
    )
    _config_argument(parser)
    _snapshot_options(parser)
    parser.add_argument(
        "-i", "--infra", type=Path, required=True, metavar="INFRA_DIR", help="the infra directory (contains deploy.py)"
    )
    parser.add_argument("-b", "--boot", action="store_true", help="start the CT first if it is stopped, without asking")
    parser.add_argument(
        "-p",
        "--ping",
        type=hostname_argument,
        default=INTERNET_HOST,
        metavar="FQDN",
        help=(
            "the host the CT has to ping (3 times, from inside the CT) before it counts as online "
            f"(default: {INTERNET_HOST})"
        ),
    )
    parser.add_argument(
        "--address",
        metavar="HOST",
        help="connect to this host/IP instead of the CT's discovered address (generated inventory only)",
    )
    parser.add_argument(
        "--via",
        choices=VIA_CHOICES,
        default=VIA_AUTO,
        help=(
            "how the generated inventory reaches the CT: ssh (to the CT), pct (pct exec through "
            "SSH to the node as PROXMOX_SSH_USER, root), or auto: ssh if an SSH server answers in "
            "the CT, else pct (default: auto). Ignored with INFRA_DIR/inventories/host.py"
        ),
    )
    parser.add_argument(
        "--ssh-user", default="root", metavar="USER", help="SSH user (generated inventory; default: root)"
    )
    parser.add_argument(
        "--ssh-port",
        type=bounded_int(1, 65535),
        default=22,
        metavar="PORT",
        help="SSH port (generated inventory; default: 22)",
    )
    _add_accept_new_host_key(parser)
    parser.add_argument(
        "--wait-timeout",
        type=bounded_int(0),
        default=DEFAULT_WAIT_TIMEOUT,
        metavar="SECONDS",
        help=_WAIT_TIMEOUT_HELP,
    )


def _add_destroy(commands: argparse._SubParsersAction, kind: str = KIND_CT) -> None:
    noun, option = GuestKind(kind).noun, GuestKind(kind).name_option
    disks = "the disks its config references" if kind == KIND_CT else "the disks of its config"
    parser = _leaf(
        commands,
        "destroy",
        "destroy",
        f"Destroy a {noun} with {disks}. The data is gone for good. The {noun} is "
        f"--id, or --hostname (exact match), or the one that CONFIG_FILE describes (its vmid, else its "
        f"{option}); with --id or --hostname the file is not read. "
        "-h NAME is --hostname NAME (a bare -h shows this help, as everywhere).",
    )
    parser.add_argument(
        "config_file",
        nargs="?",
        type=Path,
        metavar="CONFIG_FILE",
        help=f"the HCL2 definition of the {noun}; not needed with --id or --hostname",
    )
    which = parser.add_mutually_exclusive_group()
    which.add_argument("-i", "--id", type=VMID_ARG, metavar="ID", help=f"the {noun}'s ID")
    which.add_argument(
        "--hostname", metavar="NAME", help=f"the {noun}'s name on the cluster (exact match); `-h NAME` works too"
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help=(
            f"also purge the {noun} from job configurations (backup, replication, HA) and destroy the "
            "unreferenced disks it owns"
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the whole command tree, with the options of every command added once, to every parser."""
    parser = _Parser(
        prog="proxmox",
        description=(
            "proxmox-cli: manage Proxmox VE containers (CTs) from HCL2 definitions, like Terraform, "
            "and configure their inside with pyinfra."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    version = subparsers.add_parser(
        "version",
        help="print the version of this tool",
        description="Print the version of this tool, as pyproject.toml says.",
    )
    version.set_defaults(run="version")

    check = _leaf(
        subparsers,
        "check",
        "check",
        "Check that the setup works: the .env file / environment, the PVE API, the SSH agent and the SSH login "
        "to the node (a quick `echo`), and the tools the node and this machine need. Changes nothing. "
        "--prepare-e2e checks the lab VM of the end-to-end tests instead.",
    )
    check.add_argument(
        "--prepare-e2e",
        action="store_true",
        help="boot the lab VM of the end-to-end tests (QEMU, snapshot=on: the image is never written), check the "
        "setup against it with the PROXMOX_E2E_* settings instead of PROXMOX_*, and shut the VM down cleanly. "
        "Needs QEMU, KVM (unless --software) and the lab image (PROXMOX_E2E_IMAGE)",
    )
    check.add_argument(
        "--software",
        action="store_true",
        help="with --prepare-e2e: run the lab VM without KVM (-accel tcg -cpu max): the guest is emulated, so it is "
        "much slower, the boot and shutdown timeouts are longer, it gets one virtual CPU per CPU here (2 to 8), and "
        "QEMU quits at the end instead of shutting the guest down (snapshot=on: nothing is lost). Same as "
        "`pytest --software`; alone it does nothing",
    )
    _add_man(subparsers)
    _add_pve(subparsers)

    ct = subparsers.add_parser(
        "ct",
        help=(
            "containers: init, list, show, import, exec, snapshot, rollback, validate, plan, diff, apply, "
            "configure, destroy, power commands"
        ),
    )
    ct.set_defaults(kind=KIND_CT)
    commands = ct.add_subparsers(dest="subcommand", required=True, metavar="SUBCOMMAND")
    _add_init(commands)
    _add_list(commands)
    _add_show(commands)
    _add_import(commands)
    _add_exec(commands)
    _add_snapshot(commands)
    _add_rollback(commands)
    _add_validate(commands)
    _add_plan(commands)
    _add_diff(commands)
    _add_apply(commands)
    _add_configure(commands)
    _add_destroy(commands)
    _add_power(commands)

    vm = subparsers.add_parser(
        "vm",
        help="virtual machines: init, list, show, import, snapshot, rollback, validate, plan, diff, apply, destroy, "
        "power commands",
    )
    vm.set_defaults(kind=KIND_VM)
    vm_commands = vm.add_subparsers(dest="subcommand", required=True, metavar="SUBCOMMAND")
    _add_init(vm_commands, KIND_VM)
    _add_list(vm_commands, KIND_VM)
    _add_show(vm_commands, KIND_VM)
    _add_import(vm_commands, KIND_VM)
    _add_snapshot(vm_commands, KIND_VM)
    _add_rollback(vm_commands, KIND_VM)
    _add_validate(vm_commands, KIND_VM)
    _add_plan(vm_commands, KIND_VM)
    _add_diff(vm_commands, KIND_VM)
    _add_apply(vm_commands, KIND_VM)
    _add_destroy(vm_commands, KIND_VM)
    _add_power(vm_commands, KIND_VM)
    add_global_options(parser)
    return parser
