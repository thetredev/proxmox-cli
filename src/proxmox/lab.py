"""The Proxmox lab VM: boot it with QEMU, wait until it answers, shut it down cleanly.

The VM boots from a disk image (default ``/var/lib/pve-lab/pve.qcow2``) with ``snapshot=on``: QEMU keeps every
write in a temporary file, so the image never changes and every run starts from the same state. The API
(``8006``) and SSH (``22``) of the guest are forwarded to ``127.0.0.1`` (ports 8006 and 2206).

Used by the end-to-end tests (``tests/e2e_plugin.py``, ``tests/e2e/conftest.py``) and by
``proxmox check --prepare-e2e``. Developer-only: nothing here runs unless one of those asks for it. The pieces
take their clock, probes and process factory as arguments, so the regular suite tests them without a VM.
"""

import http.client
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from proxmox.config import DEFAULT_ENV_FILE, ConfigError, Environment, load_environment

ENV_IMAGE = "PROXMOX_E2E_IMAGE"
ENV_TOKEN_VALUE = "PROXMOX_E2E_TOKEN_VALUE"  # noqa: S105 - the name of a variable, not a secret
ENV_TOKEN_NAME = "PROXMOX_E2E_TOKEN_NAME"  # noqa: S105 - likewise
ENV_USER = "PROXMOX_E2E_USER"
ENV_SSH_PUBKEY = "PROXMOX_E2E_SSH_PUBKEY"
ENV_CA_BUNDLE = "PROXMOX_E2E_CA_BUNDLE"  # the lab's CA certificate (its /etc/pve/pve-root-ca.pem), a file
ENV_SSL_FINGERPRINT = "PROXMOX_E2E_SSL_FINGERPRINT"  # the SHA-256 of the lab's API certificate
ENV_TEMPLATE = "PROXMOX_E2E_TEMPLATE"  # a vztmpl volume on the lab, like local:vztmpl/almalinux-9-....tar.xz
ENV_STORAGE = "PROXMOX_E2E_STORAGE"  # a storage for the root disks that can snapshot (ZFS, LVM-thin, ...)
DEFAULT_IMAGE = Path("/var/lib/pve-lab/pve.qcow2")
QEMU = "qemu-system-x86_64"
KVM = Path("/dev/kvm")
SOFTWARE_BOOT_TIMEOUT = 900.0  # seconds: an emulated guest (TCG) boots several times slower than with KVM
SOFTWARE_SHUTDOWN_TIMEOUT = 300.0
# --software: one vCPU per host CPU within these bounds; QEMU emulates them on threads of their own (MTTCG), so
# PVE's daemons and the work of the tests do not have to share two
SOFTWARE_MIN_CPUS = 2
SOFTWARE_MAX_CPUS = 8
POWERDOWN = "system_powerdown"  # QEMU's monitor: an ACPI power button press, the guest shuts down
QUIT = "quit"  # QEMU's monitor: QEMU ends at once (the image is opened with snapshot=on: nothing is lost)
GUEST_IP = "10.3.3.15"  # the guest's address in QEMU's user network
HOST = "127.0.0.1"
ENV_AGENT = "SSH_AUTH_SOCK"  # the SSH agent of the developer (the lab's key is loaded there)


def e2e_environment(env_file: Path | None = DEFAULT_ENV_FILE, environ: Mapping[str, str] | None = None) -> Environment:
    """The ``PROXMOX_E2E_*`` settings: the environment with ``env_file`` on top (the file wins, as it does for the
    tool itself)."""
    return load_environment(environ, env_file)


class LabError(Exception):
    """The lab VM did not come up (or went away)."""


@dataclass(frozen=True, slots=True)
class LabConfig:
    """Settings of the lab VM: image, ports, credentials, and whether it runs without KVM."""

    image: Path = DEFAULT_IMAGE
    api_port: int = 8006
    ssh_port: int = 2206
    cpus: int = 2
    memory: int = 4096  # MiB
    boot_timeout: float = 180.0  # seconds until the API and SSH answer
    shutdown_timeout: float = 120.0  # seconds the guest gets to power off after the ACPI request
    software: bool = False  # --software: no KVM, the guest is emulated (TCG): slower, so the timeouts are longer

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | Environment,
        *,
        software: bool = False,
        cpu_count: Callable[[], int | None] = os.cpu_count,
    ) -> LabConfig:
        """Read the settings from ``environ`` (``PROXMOX_E2E_*``)."""
        if software:
            return cls(
                image=Path(environ.get(ENV_IMAGE) or DEFAULT_IMAGE),
                cpus=software_cpus(cpu_count()),
                boot_timeout=SOFTWARE_BOOT_TIMEOUT,
                shutdown_timeout=SOFTWARE_SHUTDOWN_TIMEOUT,
                software=True,
            )
        return cls(image=Path(environ.get(ENV_IMAGE) or DEFAULT_IMAGE))

    @property
    def stop_command(self) -> str:
        """What ``LabVm.shutdown`` sends to QEMU's monitor: with --software ``quit``, since an emulated guest takes
        minutes to shut down and the image is never written (snapshot=on); with KVM the power button."""
        return QUIT if self.software else POWERDOWN


def software_cpus(host_cpus: int | None) -> int:
    """The vCPUs of an emulated lab: one per host CPU, at least ``SOFTWARE_MIN_CPUS``, at most ``SOFTWARE_MAX_CPUS``."""
    return max(SOFTWARE_MIN_CPUS, min(host_cpus or SOFTWARE_MIN_CPUS, SOFTWARE_MAX_CPUS))


def prerequisites(
    config: LabConfig, *, which: Callable[[str], str | None] = shutil.which, kvm: Path = KVM, keyscan: bool = True
) -> list[str]:
    """What is missing on this machine to boot the lab (empty: nothing). ``keyscan``: the end-to-end tests read the
    host keys with ``ssh-keyscan``; ``check --prepare-e2e`` does not."""
    problems = []
    if which(QEMU) is None:
        problems.append(f"{QEMU} is not installed")
    if not config.software and not os.access(kvm, os.R_OK | os.W_OK):
        problems.append(f"{kvm} is not usable (KVM missing, or no permission; --software runs without it)")
    if not config.image.is_file():
        problems.append(f"the lab image {config.image} does not exist (set {ENV_IMAGE})")
    if keyscan and which("ssh-keyscan") is None:
        problems.append("ssh-keyscan is not installed")
    return problems


def qemu_command(config: LabConfig, monitor: Path) -> list[str]:
    """The QEMU command line. ``snapshot=on`` is not optional: the image must never be written."""
    forwards = ",".join(
        f"hostfwd=tcp:{HOST}:{port}-{GUEST_IP}:{guest}"
        for port, guest in ((config.api_port, 8006), (config.ssh_port, 22))
    )
    return [
        QEMU,
        "-name", "pve-lab",
        *(["-accel", "tcg", "-cpu", "max"] if config.software else ["-enable-kvm", "-cpu", "host"]),
        "-smp", str(config.cpus),
        "-m", str(config.memory),
        "-drive", f"file={config.image},format=qcow2,snapshot=on,cache=none,if=virtio",
        "-nic", f"user,model=virtio-net-pci,net=10.3.3.0/24,host=10.3.3.2,{forwards}",
        "-display", "none",
        "-serial", "null",
        "-monitor", f"unix:{monitor},server=on,wait=off",
    ]  # fmt: skip


def tls_environment(e2e: Environment) -> dict[str, str]:
    """The ``PROXMOX_*`` variables that check the lab's certificate: its CA bundle and its fingerprint, both required.

    Raises:
        ConfigError: if either ``PROXMOX_E2E_CA_BUNDLE`` or ``PROXMOX_E2E_SSL_FINGERPRINT`` is not set.
    """
    ca_bundle = e2e.get(ENV_CA_BUNDLE)
    fingerprint = e2e.get(ENV_SSL_FINGERPRINT)
    if not (ca_bundle and fingerprint):
        missing = [
            name for name, value in ((ENV_CA_BUNDLE, ca_bundle), (ENV_SSL_FINGERPRINT, fingerprint)) if not value
        ]
        raise ConfigError(
            f"set {' and '.join(missing)}: the lab's certificate is checked against both (the CA bundle is the "
            f"lab's /etc/pve/pve-root-ca.pem, the fingerprint the SHA-256 of its API certificate)"
        )
    return {"PROXMOX_CA_BUNDLE": str(Path(ca_bundle).expanduser()), "PROXMOX_SSL_FINGERPRINT": fingerprint}


def tool_environment(e2e: Environment, config: LabConfig, *, agent: str | None) -> dict[str, str]:
    """The ``PROXMOX_*`` variables that point the tool at the lab, made from the ``PROXMOX_E2E_*`` ones.

    Only these variables (and the SSH agent socket): the developer's own ``PROXMOX_*`` settings do not apply.
    """
    token = e2e.get(ENV_TOKEN_VALUE)
    if not token:
        raise ConfigError(f"set {ENV_TOKEN_VALUE} (an API token of the lab VM) to check the lab")
    environ = {
        "PROXMOX_HOST": f"{HOST}:{config.api_port}",
        "PROXMOX_USER": e2e.get(ENV_USER) or "root@pam",
        "PROXMOX_TOKEN_NAME": e2e.get(ENV_TOKEN_NAME) or "proxmox-cli",
        "PROXMOX_TOKEN_VALUE": token,
        "PROXMOX_SSH_PORT": str(config.ssh_port),
        **tls_environment(e2e),
    }
    pubkey = e2e.get(ENV_SSH_PUBKEY)
    if pubkey:
        environ["PROXMOX_SSH_PUBKEY"] = str(Path(pubkey).expanduser())
    if agent:
        environ[ENV_AGENT] = agent
    return environ


# --- probes ---------------------------------------------------------------------------------


def api_status(port: int) -> int:
    """The HTTP status of the PVE API's version endpoint (0: no answer). 200 and 401 both mean it is up."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # the lab's certificate is self-signed
    connection = http.client.HTTPSConnection(HOST, port, timeout=4, context=context)
    try:
        connection.request("GET", "/api2/json/version")
        return connection.getresponse().status
    except OSError, http.client.HTTPException:
        return 0
    finally:
        connection.close()


def scan_host_keys(port: int) -> str:
    """The SSH host keys the lab offers, as known_hosts lines (empty: no SSH server answers yet)."""
    try:
        done = subprocess.run(
            ["ssh-keyscan", "-T", "2", "-p", str(port), HOST],  # noqa: S607 - from PATH; prerequisites() checks it
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except OSError, subprocess.TimeoutExpired:
        return ""
    return "".join(line + "\n" for line in done.stdout.splitlines() if line and not line.startswith("#"))


def ssh_port_open(port: int) -> bool:
    """Whether something accepts connections on the lab's SSH port (no keys read: see ``wait_until_listening``)."""
    try:
        with socket.create_connection((HOST, port), timeout=4):
            return True
    except OSError:
        return False


def send_to_monitor(socket_path: Path, command: str) -> None:
    """Send one command to QEMU's monitor (``POWERDOWN`` or ``QUIT``)."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(socket_path))
        connection.sendall(f"{command}\n".encode())


# --- the VM -----------------------------------------------------------------------------------


class LabVm:
    """One QEMU process running the lab image."""

    def __init__(
        self,
        config: LabConfig,
        *,
        popen: Callable[..., Any] = subprocess.Popen,
        api_probe: Callable[[int], int] = api_status,
        ssh_probe: Callable[[int], str] = scan_host_keys,
        ssh_listening: Callable[[int], bool] = ssh_port_open,
        monitor: Callable[[Path, str], None] = send_to_monitor,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Prepare a lab VM; nothing is started until ``start``."""
        self.config = config
        self.popen = popen
        self.api_probe = api_probe
        self.ssh_probe = ssh_probe
        self.ssh_listening = ssh_listening
        self.monitor = monitor
        self.clock = clock
        self.sleep = sleep
        self.process: Any = None
        self.workdir: Path | None = None  # holds the monitor socket (a short path: socket paths are limited)

    @property
    def pid(self) -> int | None:
        """The process ID of QEMU, or None if it is not running."""
        return None if self.process is None else self.process.pid

    @property
    def socket_path(self) -> Path:
        """The path of QEMU's monitor socket."""
        if self.workdir is None:
            raise LabError("the lab VM was not started")
        return self.workdir / "monitor.sock"

    def start(self) -> None:
        """Start QEMU with the lab image (read-only, ``snapshot=on``)."""
        self.workdir = Path(tempfile.mkdtemp(prefix="pve-lab-"))
        self.process = self.popen(
            qemu_command(self.config, self.socket_path),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,  # a Ctrl-C at the terminal reaches pytest only; it shuts the VM down itself
        )

    def alive(self) -> bool:
        """Whether QEMU is still running."""
        return self.process is not None and self.process.poll() is None

    def wait_until_ready(self) -> str:
        """Wait for the API and for SSH; the SSH host keys (known_hosts lines)."""
        self._wait("the Proxmox API", lambda: self.api_probe(self.config.api_port) in (200, 401))
        keys = ""

        def ssh_answers() -> bool:
            nonlocal keys
            keys = self.ssh_probe(self.config.ssh_port)
            return bool(keys)

        self._wait("SSH", ssh_answers)
        return keys

    def wait_until_listening(self) -> None:
        """Wait for the API and for the SSH port to accept connections (no host keys are read)."""
        self._wait("the Proxmox API", lambda: self.api_probe(self.config.api_port) in (200, 401))
        self._wait("SSH", lambda: self.ssh_listening(self.config.ssh_port))

    def _wait(self, what: str, ready: Callable[[], bool]) -> None:
        deadline = self.clock() + self.config.boot_timeout
        while not ready():
            if not self.alive():
                raise LabError(f"QEMU exited unexpectedly while waiting for {what}")
            if self.clock() >= deadline:
                raise LabError(f"timeout after {self.config.boot_timeout:g} s waiting for {what}")
            self.sleep(2)

    def shutdown(self) -> bool:
        """Stop the guest and wait for QEMU to end; False if that did not work. With KVM like a power button (ACPI),
        with --software QEMU quits at once (``LabConfig.stop_command``).

        Nothing is killed: the caller tells the developer (``kill -9 PID``) when this returns False.
        """
        try:
            if not self.alive():
                return True
            try:
                self.monitor(self.socket_path, self.config.stop_command)
            except OSError, LabError:
                return False
            deadline = self.clock() + self.config.shutdown_timeout
            while self.alive():
                if self.clock() >= deadline:
                    return False
                self.sleep(1)
            return True
        finally:
            if not self.alive() and self.workdir is not None:
                shutil.rmtree(self.workdir, ignore_errors=True)


def unclean_shutdown_message(pid: int | None) -> str:
    """The message printed when the guest does not power off: how to kill QEMU."""
    return (
        "Couldn't cleanly shutdown the Proxmox end-to-end testing VM.\n"
        f"Kill it yourself with: kill -9 {pid if pid is not None else '<pid>'}"
    )
