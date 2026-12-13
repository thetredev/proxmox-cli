"""pytest plugin: the end-to-end tests (``tests/e2e/``), a developer-only option.

``pytest --end-to-end`` boots the Proxmox lab VM (see ``proxmox.lab``) once, runs the tests of ``tests/e2e/`` against
it as the last tests of the run, and shuts the VM down. Without the option they are skipped and the VM never
starts. They call ``proxmox.cli.main`` in this process, so they are part of the coverage results.

``pytest --end-to-end-only`` runs the end-to-end tests and nothing else (same VM); the coverage gate of that run is
``END_TO_END_COVERAGE`` (80 %), since the end-to-end tests alone do not reach the 98 % of the whole suite.
"""

from pathlib import Path

import pytest

from e2e_lab import ENV_FILE
from proxmox.lab import LabConfig, e2e_environment, prerequisites

OPTION = "--end-to-end"
ONLY_OPTION = "--end-to-end-only"
SOFTWARE_OPTION = "--software"
E2E_DIR = Path(__file__).parent / "e2e"
MARKER = "end_to_end"
END_TO_END_COVERAGE = 80  # the coverage gate of a run with --end-to-end-only (the whole suite: 98, see pyproject)


def enabled(config: pytest.Config) -> bool:
    """Whether the end-to-end tests run (``--end-to-end`` or ``--end-to-end-only``)."""
    return bool(config.getoption("end_to_end") or config.getoption("end_to_end_only"))


def software(config: pytest.Config) -> bool:
    """Whether the lab runs without KVM (``--software``: QEMU's TCG accelerator)."""
    return bool(config.getoption("software"))


def lab_config(config: pytest.Config) -> LabConfig:
    return LabConfig.from_env(e2e_environment(ENV_FILE), software=software(config))


def writes_api_schema(config: pytest.Config) -> bool:
    """Whether ``tests/pve_api_data.py`` is to be written again from the lab (``--write-api-schema``)."""
    return bool(config.getoption("write_api_schema"))


def only(config: pytest.Config) -> bool:
    """Whether nothing but the end-to-end tests runs (``--end-to-end-only``)."""
    return bool(config.getoption("end_to_end_only"))


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("end-to-end")
    group.addoption(
        OPTION,
        action="store_true",
        default=False,
        dest="end_to_end",
        help=(
            "developer only: boot the Proxmox lab VM with QEMU (PROXMOX_E2E_IMAGE, default "
            "/var/lib/pve-lab/pve.qcow2) and run the tests of tests/e2e/ against it, last, with coverage"
        ),
    )
    group.addoption(
        SOFTWARE_OPTION,
        action="store_true",
        default=False,
        dest="software",
        help=(
            "run the end-to-end lab without KVM (-accel tcg -cpu max): the guest is emulated, so it is much slower "
            f"and the boot and shutdown timeouts are longer. Only matters when the end-to-end tests run ({OPTION} "
            f"or {ONLY_OPTION}); on its own it does nothing"
        ),
    )
    group.addoption(
        "--write-api-schema",
        action="store_true",
        default=False,
        dest="write_api_schema",
        help=(
            "developer only: with the end-to-end tests, write tests/pve_api_data.py again from the lab's API schema "
            "(the version and the time it came from go into the file) instead of checking it"
        ),
    )
    group.addoption(
        ONLY_OPTION,
        action="store_true",
        default=False,
        dest="end_to_end_only",
        help=(
            f"developer only: like {OPTION}, but run the tests of tests/e2e/ and nothing else; the coverage gate of "
            f"that run is {END_TO_END_COVERAGE} %"
        ),
    )


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", f"{MARKER}: runs against the Proxmox lab VM (only with {OPTION})")
    if enabled(config):
        problems = prerequisites(lab_config(config))
        if problems:
            option = ONLY_OPTION if only(config) else OPTION
            raise pytest.UsageError(f"{option}: " + "; ".join(problems))
    if only(config):
        # pytest-cov reads its gate from known_args_namespace, which is not config.option (a separate object):
        # the whole-suite gate of pyproject would fail this run
        config.known_args_namespace.cov_fail_under = END_TO_END_COVERAGE


def is_end_to_end(path: Path) -> bool:
    return E2E_DIR in path.parents


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Mark the end-to-end tests, skip them without the option, and run them after everything else."""
    end_to_end = [item for item in items if is_end_to_end(item.path)]
    for item in end_to_end:
        item.add_marker(MARKER)
        if not enabled(config):
            item.add_marker(pytest.mark.skip(reason=f"end-to-end tests need {OPTION}"))
    if only(config):
        others = [item for item in items if item not in end_to_end]
        items[:] = end_to_end
        if others:
            config.hook.pytest_deselected(items=others)
        return
    items[:] = [item for item in items if item not in end_to_end] + end_to_end
