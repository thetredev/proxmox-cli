"""Helpers of the end-to-end tests that create containers on the lab VM (each test uses its own CT ID)."""

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from proxmox import cli
from proxmox.config import ConfigError, Environment
from proxmox.lab import ENV_TOKEN_NAME, ENV_TOKEN_VALUE, ENV_USER, tls_environment
from proxmox.snapshot import oldest_first

CT_FILE = Path(__file__).resolve().parent / "ct" / "e2e.hcl"  # nesting is always enabled in it
TEMPLATE = "local:vztmpl/CHANGE-template.tar.xz"  # the placeholders of that file
STORAGE = "local-lvm"
DEFAULT_VMID = 9100
SNAPSHOT_LINE = "--> snapshot: "  # how every snapshot is announced


def ct_definition(
    path: Path, template: str, storage: str, *, vmid: int = DEFAULT_VMID, extra: str = "", size: str = "1G"
) -> Path:
    """tests/ct/e2e.hcl with the lab's template and storage, this CT ID, and ``extra`` HCL appended."""
    text = CT_FILE.read_text(encoding="utf-8")
    text = text.replace(TEMPLATE, template).replace(STORAGE, storage)
    text = text.replace(f"vmid       = {DEFAULT_VMID}", f"vmid       = {vmid}")
    text = text.replace('size    = "1G"', f'size    = "{size}"')
    text = text.replace('"e2e-ct"', f'"e2e-ct-{vmid}"')
    path.write_text(text + extra, encoding="utf-8")
    return path


def run(capsys: Any, *arguments: str) -> tuple[int, str]:
    """``proxmox ARGUMENTS``: the exit status and what it said on standard error."""
    capsys.readouterr()
    status = cli.main(list(arguments))
    return status, capsys.readouterr().err


def snapshot_lines(err: str) -> list[str]:
    """The snapshots a command announced (``--> snapshot: NAME, DESCRIPTION``)."""
    return [line for line in err.splitlines() if line.startswith(SNAPSHOT_LINE)]


@dataclass(frozen=True, slots=True)
class Lab:
    api: str  # host:port of the API
    ssh_port: int
    host_keys: str  # known_hosts lines of the lab's SSH server


def use_lab_env(lab: Lab, e2e_env: Environment, monkeypatch: pytest.MonkeyPatch) -> Lab:
    """Set the lab's API login with ``monkeypatch`` (``lab_env``; a module-scoped fixture uses its own context)."""
    token = e2e_env.get(ENV_TOKEN_VALUE)
    if not token:
        pytest.skip(f"set {ENV_TOKEN_VALUE} (an API token of the lab VM) to run this test")
    monkeypatch.setenv("PROXMOX_HOST", lab.api)
    monkeypatch.setenv("PROXMOX_USER", e2e_env.get(ENV_USER) or "root@pam")
    monkeypatch.setenv("PROXMOX_TOKEN_NAME", e2e_env.get(ENV_TOKEN_NAME) or "proxmox-cli")
    monkeypatch.setenv("PROXMOX_TOKEN_VALUE", token)
    try:
        tls = tls_environment(e2e_env)
    except ConfigError as error:
        pytest.fail(str(error))
    for name, value in tls.items():
        monkeypatch.setenv(name, value)
    for name in ("PROXMOX_VERIFY_SSL", "PROXMOX_SSH_PUBKEY", "PROXMOX_SSH_USER", "PROXMOX_SSH_PORT"):
        monkeypatch.delenv(name, raising=False)
    return lab


@dataclass
class LabApi:
    client: Any
    node: str

    def snapshots(self, vmid: int) -> list[str]:
        """The snapshots of a CT on the node, oldest first, without the ``current`` pseudo entry."""
        entries = self.client(f"nodes/{self.node}/lxc/{vmid}/snapshot").get() or []
        return [e["name"] for e in oldest_first([e for e in entries if e["name"] != "current"])]

    def wait_until_listed_as(self, name: str, timeout: float = 90.0) -> None:
        """Wait until the cluster list shows a CT under its host name (it first shows the default ``CT<ID>``)."""
        deadline = time.monotonic() + timeout
        while name not in [r.get("name") for r in self.client("cluster/resources").get(type="vm") or []]:
            assert time.monotonic() < deadline, f"the cluster list does not show {name} after {timeout:g} s"
            time.sleep(2)

    def config(self, vmid: int) -> dict[str, Any]:
        return self.client(f"nodes/{self.node}/lxc/{vmid}/config").get()

    def set_config(self, vmid: int, **options: Any) -> None:
        self.client(f"nodes/{self.node}/lxc/{vmid}/config").put(**options)


@dataclass
class Cts:
    """Creates containers from tests/ct/e2e.hcl and destroys them again when the test is over."""

    template: str
    storage: str
    directory: Path
    created: list[int] = field(default_factory=list)

    def file(self, vmid: int, extra: str = "", size: str = "1G") -> Path:
        path = self.directory / f"ct{vmid}-{size}-{abs(hash(extra))}.hcl"
        return ct_definition(path, self.template, self.storage, vmid=vmid, extra=extra, size=size)

    def create(self, vmid: int, extra: str = "", *options: str) -> tuple[int, Path]:
        """Plan and apply a new CT; the apply's exit status. The CT is destroyed at the end of the test."""
        config = self.file(vmid, extra)
        self.created.append(vmid)
        diff = self.directory / f"ct{vmid}.bin"
        status = cli.main(["ct", "plan", str(config), "--yes", "--output", str(diff)])
        if status != 0:
            return status, config
        return cli.main(["ct", "apply", str(diff), "--yes", *options]), config

    def destroy_all(self) -> None:
        """Destroy the CTs of the test. Each is stopped at once first and without a snapshot: ``destroy`` alone
        would shut a running CT down cleanly (``--force`` implies ``--yes``), and that waits for the guest, which is
        slow on the software-emulated lab, and fails when it takes longer than Proxmox's timeout. The CT goes anyway."""
        for vmid in self.created:
            cli.main(["-q", "ct", "stop", str(vmid), "--snapshots", "off"])  # a CT that does not exist: reported
            cli.main(["ct", "destroy", "--id", str(vmid), "--force"])
