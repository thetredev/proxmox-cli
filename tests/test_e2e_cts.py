"""The helpers of the end-to-end tests that need no lab: the order in which a test's containers are destroyed."""

from pathlib import Path

import pytest

from e2e_cts import Cts


@pytest.fixture
def calls(monkeypatch):
    """Every ``proxmox`` command the helper runs, in order; each succeeds."""
    seen: list[list[str]] = []
    monkeypatch.setattr("e2e_cts.cli.main", lambda arguments: seen.append(arguments) or 0)
    return seen


def test_destroy_all_stops_each_container_before_destroying_it(tmp_path: Path, calls):
    made = Cts("template", "storage", tmp_path, created=[90001, 90002])

    made.destroy_all()

    assert calls == [
        ["-q", "ct", "stop", "90001", "--snapshots", "off"],
        ["ct", "destroy", "--id", "90001", "--force"],
        ["-q", "ct", "stop", "90002", "--snapshots", "off"],
        ["ct", "destroy", "--id", "90002", "--force"],
    ]


def test_destroy_all_does_nothing_for_a_test_that_created_nothing(tmp_path: Path, calls):
    Cts("template", "storage", tmp_path).destroy_all()

    assert calls == []
