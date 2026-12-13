"""``proxmox man ... install``: put a manual page where ``man`` finds it.

The directories ``man`` searches come from ``manpath``. As a user the page goes into a directory of
that search path below the home directory (``$XDG_DATA_HOME/man``, usually ``~/.local/share/man``,
is made if ``man`` then searches it); if ``man`` searches none, root has to install it, into
``/usr/local/share/man``. Nothing outside ``man1/<page name>`` of the chosen directory is written.
"""

import logging
import os
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

from proxmox.config import ConfigError

logger = logging.getLogger(__name__)

SYSTEM_MAN_DIRECTORY = Path("/usr/local/share/man")
PAGE_FILE_NAME = re.compile(r"(?P<base>.+)\.(?P<section>\d\w*)")  # proxmox.1, proxmox-test.3
STANDARD_NAME = "proxmox"
STANDARD_SECTION = "1"

SearchPath = Callable[[], list[Path]]


MANPATH_TIMEOUT = 10  # seconds: `manpath` only prints a list, so a longer wait means something is wrong


def man_search_path() -> list[Path]:
    """The directories ``man`` searches for pages (``manpath``); ConfigError if there is no ``manpath``,
    it does not answer in time, or it fails."""
    program = shutil.which("manpath")
    if program is None:
        raise ConfigError("`manpath` is not installed, so it is unknown where `man` looks for pages")
    try:
        result = subprocess.run([program], capture_output=True, text=True, check=False, timeout=MANPATH_TIMEOUT)
    except subprocess.TimeoutExpired as exc:
        raise ConfigError(f"`manpath` did not answer within {MANPATH_TIMEOUT} s") from exc
    if result.returncode != 0:
        raise ConfigError(f"`manpath` failed (exit status {result.returncode}), so the search path is unknown")
    return [Path(entry) for entry in result.stdout.strip().split(":") if entry]


def user_man_directory(environ: dict[str, str] | os._Environ[str], home: Path) -> Path:
    """The per-user man directory: ``$XDG_DATA_HOME/man``, else ``~/.local/share/man``.

    As the XDG Base Directory specification says, a ``XDG_DATA_HOME`` that is not an absolute path is ignored.
    """
    data = environ.get("XDG_DATA_HOME")
    base = Path(data) if data and Path(data).is_absolute() else home / ".local" / "share"
    return base / "man"


def _same_directory(path: Path, wanted: Path) -> bool:
    """Whether two paths name one directory: trailing slashes and symbolic links do not make a difference."""
    return path.resolve() == wanted.resolve()


def install_page(
    source: Path,
    *,
    search_path: SearchPath = man_search_path,
    environ: dict[str, str] | os._Environ[str] | None = None,
    home: Path | None = None,
    is_root: bool | None = None,
) -> Path:
    """Copy ``source`` to ``<man directory>/man1/<its file name>`` (``proxmox.1``, ``proxmox.ct.1``); return the path.

    Raises ConfigError if the page cannot go anywhere ``man`` looks: as a user that is when ``man``
    searches no directory of the user's own; the message says to run the command as root.
    """
    environ = os.environ if environ is None else environ
    home = Path.home() if home is None else home
    root = os.geteuid() == 0 if is_root is None else is_root
    directory = _system_directory(search_path()) if root else _user_directory(search_path, environ, home)
    target = directory / "man1" / source.name
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(0o644)
    return target


def _system_directory(search: list[Path]) -> Path:
    return next((path for path in search if path.is_relative_to(SYSTEM_MAN_DIRECTORY)), SYSTEM_MAN_DIRECTORY)


def _user_directory(search_path: SearchPath, environ: dict[str, str] | os._Environ[str], home: Path) -> Path:
    wanted = user_man_directory(environ, home)
    if any(_same_directory(path, wanted) for path in search_path()):
        return wanted
    created = not (wanted / "man1").exists()
    (wanted / "man1").mkdir(parents=True, exist_ok=True)
    if any(_same_directory(path, wanted) for path in search_path()):  # `man` only lists directories that exist
        return wanted
    if created:
        (wanted / "man1").rmdir()
    raise ConfigError(
        f"`man` does not search {wanted}, so a per-user install would not be found: "
        "run `proxmox man install` as root (for example with sudo) to install the page for everyone, "
        f"or add {wanted} to your MANPATH"
    )


def explicit_targets(path: Path, sources: list[Path]) -> list[Path]:
    """Where ``sources`` go for ``--path PATH``; warns when the section or the name is not the usual one.

    A directory (an existing one, or a path that does not end in a section like ``.1``) holds the pages under
    their own names. A path like ``~/test/proxmox-test.3`` names the first page: ``proxmox-test.3``, and the
    others follow it (``proxmox-test.ct.3``, ``proxmox-test.vm.3``). That path is used as given.
    """
    named = None if path.is_dir() else PAGE_FILE_NAME.fullmatch(path.name)
    if named is None:
        return [path / source.name for source in sources]
    base, section = named["base"], named["section"]
    if section != STANDARD_SECTION:
        logger.warning(
            "the manual page section %r is not %s, the section of commands; installing as you asked",
            section,
            STANDARD_SECTION,
        )
    if base != STANDARD_NAME:
        logger.warning(
            "the page name %r is not %r, so `man %s` will not show these pages by that name; installing as you asked",
            base,
            STANDARD_NAME,
            STANDARD_NAME,
        )
    targets = []
    for source in sources:
        kind = source.name.removeprefix(STANDARD_NAME).rpartition(".")[0]  # "", ".ct" or ".vm"
        targets.append(path.parent / f"{base}{kind}.{section}")
    return targets


def install_pages(
    sources: list[Path],
    path: Path | None = None,
    *,
    search_path: SearchPath = man_search_path,
    environ: dict[str, str] | os._Environ[str] | None = None,
    home: Path | None = None,
    is_root: bool | None = None,
) -> list[Path]:
    """Install every page of ``sources``: where ``man`` finds them, or, with ``path``, where it says."""
    if path is None:
        return [
            install_page(source, search_path=search_path, environ=environ, home=home, is_root=is_root)
            for source in sources
        ]
    targets = explicit_targets(path, sources)
    for source, target in zip(sources, targets, strict=True):
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o644)
    return targets
