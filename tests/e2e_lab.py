"""The end-to-end tests' view of the lab VM: the repository's ``.env`` file (the VM itself is ``proxmox.lab``)."""

from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"  # the repository's, not the test's working directory


def vm_vcpus(host_cpus: int) -> int:
    """The vCPUs of an E2E test VM: ``int(max(4, host_cpus / 2 - 2))``, or 2 when that is 0 or less.

    A host with one CPU cannot run the E2E tests: it has no CPU to spare for the VM, so this raises.
    """
    if host_cpus < 2:
        raise RuntimeError(
            f"the E2E tests need at least 2 vCPUs, but this system has {host_cpus} CPU: run them on 2 CPUs or more"
        )
    spare = host_cpus / 2 - 2
    if spare <= 0:
        return 2
    return int(max(4, spare))
