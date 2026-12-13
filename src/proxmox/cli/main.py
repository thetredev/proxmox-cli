"""``proxmox``: parse the command line, run the command, report errors and set the exit status.

Exit status: 0 success, 1 a failure the user can act on (``error: ...``), 2 an internal error
(a bug; ``--debug`` shows the traceback), 130 interrupted (Ctrl-C), 128 + the signal number when SIGTERM or
SIGHUP ended it (``proxmox.interrupts``).
"""

import contextlib
import os
import sys
from collections.abc import Sequence
from pathlib import Path

lazy import requests
lazy from proxmoxer import AuthenticationError, ResourceException

from proxmox.apply import ApplyInterrupted
from proxmox.cli import commands
from proxmox.cli.parser import GlobalOptions, parse_arguments, split_global_options
from proxmox.config import ConfigError
from proxmox.interrupts import Terminated, exit_status, termination_signals_as_interrupts
from proxmox.plan import PlanError
from proxmox.planfile import PlanFileError
from proxmox.pve import UnknownOutcome
from proxmox.report import Reporter, configure_logging, sanitize
from proxmox.ssh import ShellError
from proxmox.tasks import ApplyError
from proxmox.usage import collecting

EXIT_ERROR = 1
EXIT_INTERNAL = 2


def user_errors() -> tuple[type[Exception], ...]:
    """Failures the user can do something about: reported as ``error: <message>``.

    A function, so proxmoxer and requests are only imported once an error is matched.
    """
    return (
        ConfigError,
        ApplyError,
        PlanError,
        PlanFileError,
        ShellError,
        AuthenticationError,
        ResourceException,
        requests.RequestException,
        UnknownOutcome,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return the process exit code."""
    options, arguments = split_global_options(list(sys.argv[1:] if argv is None else argv))
    try:
        configure_logging(options.verbosity, options.log_file)
    except OSError as exc:
        _error(f"cannot write the log file {options.log_file}: {exc.strerror or exc}")
        return EXIT_ERROR
    args = parse_arguments(arguments)
    args.yes, args.force = options.yes, options.force
    try:
        with termination_signals_as_interrupts(), collecting():  # collecting: the debug summary (proxmox.usage)
            return getattr(commands, commands.COMMANDS[args.run])(args, Reporter(options.verbosity))
    except ApplyInterrupted as exc:
        _report(exc, options)
        return exc.status
    except KeyboardInterrupt as exc:
        _error(f"terminated by {exc.name}" if isinstance(exc, Terminated) else "interrupted")
        return exit_status(exc)
    except BrokenPipeError:
        # the reader went away (`proxmox ct show ID | head`): there is nothing to report, and the flush at exit
        # must not fail again on the same pipe
        with contextlib.suppress(OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_ERROR
    except user_errors() as exc:
        _report(exc, options)
        return EXIT_ERROR
    except OSError as exc:  # a file that cannot be read or written: the user can fix it, so it is not a bug
        if options.debug:
            raise
        _error(f"{exc.filename}: {exc.strerror}" if exc.filename else str(exc.strerror or exc))
        return EXIT_ERROR
    except Exception as exc:
        if options.debug:
            raise
        _error(f"internal error: {type(exc).__name__}: {exc} (run with --debug for details)", prefix="")
        return EXIT_INTERNAL


def _report(error: BaseException, options: GlobalOptions) -> None:
    _error(str(error))
    if options.debug:
        for line in error_locations(error):
            print(line, file=sys.stderr)


def _error(message: str, *, prefix: str = "error: ") -> None:
    print(f"{prefix}{sanitize(message)}", file=sys.stderr, flush=True)


def error_locations(error: BaseException) -> list[str]:
    """Where an error was raised (``file:line in function``), then where its causes were.

    Paths are relative to the current directory when they are below it.
    """
    lines = []
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        traceback = current.__traceback__
        while traceback is not None and traceback.tb_next is not None:
            traceback = traceback.tb_next
        if traceback is not None:
            path = Path(traceback.tb_frame.f_code.co_filename)
            if path.is_relative_to(Path.cwd()):
                path = path.relative_to(Path.cwd())
            where = f"{path}:{traceback.tb_lineno} in {traceback.tb_frame.f_code.co_name}"
            lines.append(f"  at {where}" if current is error else f"  caused by {type(current).__name__} at {where}")
        current = current.__cause__ or (None if current.__suppress_context__ else current.__context__)
    return lines
