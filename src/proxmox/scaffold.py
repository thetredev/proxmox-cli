"""``proxmox ct init`` and ``proxmox vm init``: a starting point for a new CT or VM.

``scaffold_ct`` creates ``<dir>/<name>.hcl`` (a minimal CT definition that passes ``proxmox ct validate``; the
values that depend on your node are marked) and ``<dir>/infra/deploy.py`` (a minimal, idempotent pyinfra deploy
for ``proxmox ct configure``). ``scaffold_vm`` creates only ``<dir>/<name>.hcl`` (there is no ``vm configure``
yet). Nothing that already exists is overwritten: an existing ``<name>.hcl`` is an error, an existing
``infra/deploy.py`` is kept.
"""

import contextlib
import re
from dataclasses import dataclass
from importlib.metadata import requires
from pathlib import Path

from proxmox.config import ConfigError
from proxmox.validation_common import validate_hostname

INFRA_DIR = "infra"
DEPLOY_FILE = "deploy.py"

CT_TEMPLATE = """\
# {name}: a container managed by `proxmox ct plan|apply`. Every option is documented in configs/ct.hcl
# of the proxmox-cli repository and in `proxmox doc`.
#
#   proxmox ct validate {name}.hcl
#   proxmox ct plan {name}.hcl
#   proxmox ct apply {name}.hcl --plan --configure {infra}   # create it, then run {infra}/{deploy}

hostname   = "{name}"
ostype     = "centos"
# CHANGE: a template that exists on your node (`pveam list local`; `pveam download local <file>`).
ostemplate = "local:vztmpl/almalinux-9-default_20240911_amd64.tar.xz"
boot       = true

# CHANGE: the keys that may log in as root (needed by `proxmox ct configure` over SSH).
# ssh_public_keys = ["ssh-ed25519 AAAA... you@host"]

cpu {{
  cores = 1
}}

memory {{
  dedicated = 512
}}

rootfs {{
  # CHANGE: a storage on your node that holds container volumes.
  storage = "local-lvm"
  size    = "8G"
}}

network "net0" {{
  name   = "eth0"
  # CHANGE: the bridge of your node.
  bridge = "vmbr0"
  ip     = "dhcp"
}}
"""

VM_TEMPLATE = """\
# {name}: a virtual machine managed by `proxmox vm plan|apply`. Every option is documented in configs/vm.hcl
# of the proxmox-cli repository and in `proxmox doc`.
#
#   proxmox vm validate {name}.hcl
#   proxmox vm plan {name}.hcl
#   proxmox vm apply {name}.hcl --plan --boot   # create it and start it

name            = "{name}"
ostype          = "l26"
scsi_controller = "virtio-scsi-single"
boot            = true

cpu {{
  cores = 2
  type  = "host"
}}

memory {{
  dedicated = 2048
}}

agent {{
  enabled = true
}}

disk "scsi0" {{
  # CHANGE: a storage on your node that holds VM disks, and an image on a storage that holds
  # `import` content (the node's web interface: Storage > Import, or a download there).
  storage     = "local-lvm"
  import_from = "local:import/debian-13-genericcloud-amd64.qcow2"
  size        = "16G"
}}

network "net0" {{
  # CHANGE: the bridge of your node.
  bridge = "vmbr0"
}}
"""

DEPLOY_TEMPLATE = '''\
"""The pyinfra deploy of {name} (and whatever else shares this directory).

Requires pyinfra {pyinfra} to be installed (proxmox-cli installs it; the requirement is the one in its pyproject.toml).

Run it with:  proxmox ct configure {name}.hcl --infra {infra} [-- --dry]
Keep every operation idempotent: a second run must change nothing.
Available as `host.data`: pve_vmid, pve_node, pve_hostname, pve_address (see the README).
"""

from io import StringIO

from pyinfra import host
from pyinfra.operations import files

files.put(
    name="Say who manages this CT",
    src=StringIO(f"{{host.data.get('pve_hostname', 'this CT')}} is managed by proxmox-cli\\n"),
    dest="/etc/motd",
)

# More operations, for an EL (AlmaLinux) CT; `apt` is the Debian/Ubuntu counterpart:
#
# from pyinfra.operations import dnf, systemd
#
# dnf.packages(name="Install chrony", packages=["chrony"], update=True)
# systemd.service(name="Run chrony", service="chronyd", running=True, enabled=True)
'''


def pyinfra_requirement() -> str:
    """The version requirement on pyinfra that ``proxmox-cli`` declares (``pyproject.toml``), e.g. ``>=3.11.3``."""
    for requirement in requires("proxmox-cli") or []:
        match = re.fullmatch(r"pyinfra\s*([<>=!~][^;]*?)\s*(?:;.*)?", requirement)
        if match:
            return match[1].replace(" ", "")
    raise ConfigError("proxmox-cli does not declare a pyinfra requirement")  # cannot happen: it is a dependency


@dataclass(frozen=True, slots=True)
class Created:
    """A file ``init`` wrote or kept."""

    path: Path
    kept: bool  # True: it existed and was left alone


def create_file(path: Path, text: str) -> bool:
    """Create ``path`` with ``text``, never over anything that is there (a symlink too: nothing is written through
    it). False if something is there already. ConfigError if the file cannot be written, and then no part of it
    stays.
    """
    try:
        with path.open("x", encoding="utf-8") as handle:
            handle.write(text)
    except FileExistsError:
        return False
    except OSError as exc:
        with contextlib.suppress(OSError):
            path.unlink()  # a file that is only partly written does not stay (nor does one never made)
        raise ConfigError(f"cannot write {path}: {exc.strerror or exc}") from exc
    return True


def scaffold_vm(name: str, directory: Path) -> list[Created]:
    """Write ``<directory>/<name>.hcl``; ConfigError for an invalid name or an existing file."""
    validate_hostname(name, "name")
    config = directory / f"{name}.hcl"
    if not create_file(config, VM_TEMPLATE.format(name=name)):
        raise ConfigError(f"{config} already exists; choose another --name or remove the file")
    return [Created(config, False)]


def scaffold_ct(name: str, directory: Path) -> list[Created]:
    """Write ``<directory>/<name>.hcl`` and ``<directory>/infra/deploy.py``; the files, in that order.

    Raises ConfigError for an invalid name or an existing ``<name>.hcl``. If a file cannot be written, the files
    this call made are removed again, so a retry does not find the ones of this call.
    """
    validate_hostname(name)
    config = directory / f"{name}.hcl"
    deploy = directory / INFRA_DIR / DEPLOY_FILE
    names = {"name": name, "infra": INFRA_DIR, "deploy": DEPLOY_FILE, "pyinfra": pyinfra_requirement()}
    made: list[Path] = []
    try:
        if not create_file(config, CT_TEMPLATE.format(**names)):
            raise ConfigError(f"{config} already exists; choose another --name or remove the file")
        made.append(config)
        try:
            deploy.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ConfigError(f"cannot create {deploy.parent}: {exc.strerror or exc}") from exc
        kept = not create_file(deploy, DEPLOY_TEMPLATE.format(**names))
        if not kept:
            made.append(deploy)
    except BaseException:
        for path in made:
            with contextlib.suppress(OSError):
                path.unlink()
        raise
    return [Created(config, False), Created(deploy, kept)]
