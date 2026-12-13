"""Fixtures of the end-to-end tests: the lab VM (once per run) and the login to it."""

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

import e2e_plugin
from e2e_cts import Cts, Lab, LabApi, use_lab_env
from e2e_lab import ENV_FILE
from proxmox.config import Environment, Settings
from proxmox.lab import (
    ENV_SSH_PUBKEY,
    ENV_STORAGE,
    ENV_TEMPLATE,
    HOST,
    LabConfig,
    LabVm,
    e2e_environment,
    unclean_shutdown_message,
)
from proxmox.pve import create_client


def report(request: pytest.FixtureRequest, text: str) -> None:
    """Print to the terminal even though pytest captures the output of a fixture's teardown."""
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is not None:
        reporter.write_line("")
        reporter.write_line(text, red=True, bold=True)
    else:
        print(text, file=sys.__stderr__)


@pytest.fixture(scope="session")
def e2e_env() -> Environment:
    """The ``PROXMOX_E2E_*`` settings: the environment, and the repository's ``.env`` over it."""
    return e2e_environment(ENV_FILE)


@pytest.fixture(scope="session")
def software(request: pytest.FixtureRequest) -> bool:
    """Whether the lab runs without KVM (``--software``): everything on it is much slower, tests may do less."""
    return e2e_plugin.software(request.config)


@pytest.fixture(scope="session")
def lab(request: pytest.FixtureRequest, e2e_env: Environment, software: bool) -> Iterator[Lab]:
    """Boot the lab VM, wait for it, and shut it down cleanly when the run ends."""
    config = LabConfig.from_env(e2e_env, software=software)
    vm = LabVm(config)
    try:
        vm.start()
        keys = vm.wait_until_ready()
        yield Lab(f"{HOST}:{config.api_port}", config.ssh_port, keys)
    finally:
        if not vm.shutdown():
            report(request, unclean_shutdown_message(vm.pid))


@pytest.fixture
def lab_env(lab: Lab, e2e_env: Environment, monkeypatch: pytest.MonkeyPatch) -> Lab:
    """The API login of the lab as PROXMOX_* variables (the tests run in an empty directory: no .env)."""
    return use_lab_env(lab, e2e_env, monkeypatch)


@pytest.fixture
def lab_ssh_env(lab_env: Lab, e2e_env: Environment, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Lab:
    """Also the SSH login: the key (its private half must be in the SSH agent) and the lab's host key.

    The host key goes into a ``known_hosts`` below a ``HOME`` of the test, which is where the strict
    login looks, so the developer's own ``known_hosts`` is not touched.
    """
    pubkey = e2e_env.get(ENV_SSH_PUBKEY)
    if not pubkey:
        pytest.skip(f"set {ENV_SSH_PUBKEY} (the public key the lab VM's root accepts, loaded in your SSH agent)")
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "known_hosts").write_text(lab_env.host_keys, encoding="utf-8")
    key = Path(pubkey).expanduser()  # before HOME changes: ~ is the developer's home
    if not key.is_absolute():
        key = ENV_FILE.parent / key  # relative to the repository (the test runs in an empty directory)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PROXMOX_SSH_PUBKEY", str(key))
    monkeypatch.setenv("PROXMOX_SSH_PORT", str(lab_env.ssh_port))
    return lab_env


@pytest.fixture
def lab_api(lab_env: Lab) -> LabApi:
    """The lab's API for looking at what the commands did (snapshots, configuration)."""
    client = create_client(Settings.from_env().pve)
    return LabApi(client, client("nodes").get()[0]["node"])


@pytest.fixture
def cts(lab_api: LabApi, e2e_env: Environment, tmp_path: Path) -> Iterator[Cts]:
    """Containers for one test; every test picks its own IDs, so tests never share a CT."""
    template, storage = e2e_env.get(ENV_TEMPLATE), e2e_env.get(ENV_STORAGE)
    if not template or not storage:
        pytest.skip(f"set {ENV_TEMPLATE} and {ENV_STORAGE} to run tests that create containers")
    made = Cts(template, storage, tmp_path)
    try:
        yield made
    finally:
        made.destroy_all()
