import pytest

from proxmox.config import ConfigError
from proxmox.vm_validation import validate_vm_config
from samples import FULL_VM
from vm_helpers import MINIMAL, assert_uses_every_vm_option, parse

NET = 'network "net0" {\n  bridge = "vmbr0"\n}\n'


def invalid(extra: str, message: str, *, base: str = MINIMAL) -> None:
    with pytest.raises(ConfigError, match=message):
        parse(base + extra)


def test_the_full_config_is_valid_and_uses_every_schema_option():
    assert_uses_every_vm_option(parse(FULL_VM))


def test_an_empty_config_is_valid():
    validate_vm_config({})


def test_unknown_options_are_rejected_at_every_level():
    invalid("bogus = 1\n", r"config: unknown option\(s\): bogus")
    invalid("cpu {\n  cors = 1\n}\n", r"cpu: unknown option\(s\): cors")
    invalid('disk "scsi1" {\n  size = "1G"\n  bogus = 1\n}\n', r'disk "scsi1": unknown option')
    invalid("bootstrap {\n}\n", r"unknown option\(s\): bootstrap")  # not yet
    invalid('hostname = "x"\n', r"unknown option\(s\): hostname")  # a VM's name is `name`


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ('name = "-bad"', "name must consist of letters, digits and hyphens"),
        ("name = 3", "name must be a string"),
        ("vmid = 99", "vmid must be an integer between 100 and"),
        ('node = "a_b"', "node must be a node name"),
        ('pool = "a b"', "pool must be a pool ID"),
        ("description = 3", "description must be a string"),
        ('tags = ["a b"]', "tag"),
        ("boot = 1", "boot must be true or false"),
        ("protection = 1", "protection must be true or false"),
        ('ostype = "linux"', "ostype must be one of"),
        ('machine = "Q35!"', "machine must be a machine type"),
        ('bios = "efi"', "bios must be one of"),
        ('scsi_controller = "ide"', "scsi_controller must be one of"),
        ('boot_order = ["floppy0"]', "boot_order entry must be a device"),
        ('boot_order = ["scsi0", "scsi0"]', "must not contain duplicates"),
        ('vga = "Std!"', "vga must be a display"),
        ('hotplug = ["gpu"]', "hotplug entry must be one of"),
        ('hotplug = ["disk", "disk"]', "must not contain duplicates"),
        ('kvm = "yes"', "kvm must be true or false"),
    ],
)
def test_top_level_rules(line, message):
    # a `name` line replaces the one MINIMAL has (a second one is refused as a duplicate, see H4)
    invalid(line + "\n", message, base="" if line.startswith("name") else MINIMAL)


@pytest.mark.parametrize(
    ("block", "message"),
    [
        ("cpu {\n  cores = 0\n}", "cores must be an integer between 1 and 8192"),
        ("cpu {\n  sockets = 5\n}", "sockets must be an integer between 1 and 4"),
        ('cpu {\n  type = "-x"\n}', "type must be a CPU model"),
        ("cpu {\n  limit = 129\n}", "limit must be a number between 0 and 128"),
        ("cpu {\n  units = 0\n}", "units must be an integer between 1 and 10000"),
        ('cpu {\n  affinity = "a"\n}', "affinity must be host CPUs"),
        ('cpu {\n  numa = "y"\n}', "numa must be true or false"),
        ("memory {\n  dedicated = 8\n}", "dedicated must be an integer at least 16"),
        ("memory {\n  minimum = -1\n}", "minimum must be an integer at least 0"),
        ("memory {\n  shares = 50001\n}", "shares must be an integer between 0 and 50000"),
        ("startup {\n  order = -1\n}", "order must be an integer at least 0"),
        ('agent {\n  enabled = "1"\n}', "enabled must be true or false"),
        ('agent {\n  type = "tcp"\n}', "type must be one of"),
        ('efi_disk {\n  storage = "store"\n  volume = "a:b"\n}', "volume cannot be combined with storage"),
        ('efi_disk {\n  volume = "nope"\n}', "volume must be a volume ID"),
        ("efi_disk {\n  storage = 1\n}", "storage"),
        ('efi_disk {\n  type = "8m"\n}', "type must be one of"),
        ("efi_disk {\n  pre_enrolled_keys = 1\n}", "pre_enrolled_keys must be true or false"),
        ('tpm {\n  version = "v3"\n}', "version must be one of"),
        ('tpm {\n  storage = "local-lvm"\n  volume = "a:b"\n}', "volume cannot be combined with storage"),
    ],
)
def test_block_rules(block, message):
    invalid(block + "\n", message)


@pytest.mark.parametrize(
    ("disk", "message"),
    [
        ('disk "nvme0" {\n  size = "1G"\n}', "disk: label must be a slot"),
        ('disk "scsi31" {\n  size = "1G"\n}', "disk: label must be a slot"),
        ('disk "ide4" {\n  size = "1G"\n}', "disk: label must be a slot"),
        ('disk "scsi1" {\n  volume = "a:b"\n  storage = "store"\n}', "cannot be combined with storage or import_from"),
        (
            'disk "scsi1" {\n  volume = "a:b"\n  import_from = "a:import/x.qcow2"\n}',
            "cannot be combined with storage or import_from",
        ),
        ('disk "scsi1" {\n  volume = "nope"\n}', "volume must be a volume ID"),
        ('disk "scsi1" {\n  import_from = "a:import/x.qcow2"\n}', "import_from needs the storage"),
        ('disk "scsi1" {\n  storage = "store"\n  import_from = "x.qcow2"\n}', "import_from must be a volume ID"),
        ('disk "scsi1" {\n  storage = "store"\n  size = "big"\n}', "size"),
        ('disk "scsi1" {\n  storage = "store"\n  size = "1G"\n  cache = "fast"\n}', "cache must be one of"),
        ('disk "scsi1" {\n  storage = "store"\n  size = "1G"\n  ssd = 1\n}', "ssd must be true or false"),
        (
            'disk "scsi1" {\n  storage = "store"\n  size = "1G"\n}\n'
            'disk "scsi1" {\n  storage = "store"\n  size = "1G"\n}',
            "duplicate",
        ),
    ],
)
def test_disk_rules(disk, message):
    invalid(disk + "\n", message)


@pytest.mark.parametrize(
    ("network", "message"),
    [
        ('network "eth0" {\n  bridge = "vmbr0"\n}', "network: label must be net0 to net31"),
        ('network "net32" {\n  bridge = "vmbr0"\n}', "network: label must be net0 to net31"),
        ('network "net1" {\n  model = "virtio"\n}', "bridge is required"),
        ('network "net1" {\n  bridge = "a b"\n}', "bridge must be a bridge name"),
        ('network "net1" {\n  bridge = "vmbr0"\n  model = "ne2k"\n}', "model must be one of"),
        ('network "net1" {\n  bridge = "vmbr0"\n  firewall = 1\n}', "firewall must be true or false"),
        ('network "net1" {\n  bridge = "vmbr0"\n  mac_address = "nope"\n}', "mac_address must look like"),
        ('network "net1" {\n  bridge = "vmbr0"\n  vlan_tag = 5000\n}', "vlan_tag"),
        ('network "net1" {\n  bridge = "vmbr0"\n  queues = 65\n}', "queues must be an integer between 1 and 64"),
        (
            'network "net1" {\n  bridge = "vmbr0"\n  mac_address = "BC:24:11:00:00:01"\n}\n'
            'network "net2" {\n  bridge = "vmbr0"\n  mac_address = "bc:24:11:00:00:01"\n}',
            'mac_address .bc:24:11:00:00:01. is already used by network "net1"',
        ),
    ],
)
def test_network_rules(network, message):
    invalid(network + "\n", message)


def test_a_null_mac_address_is_unset():
    parse(MINIMAL + 'network "net0" {\n  bridge = "vmbr0"\n  mac_address = null\n}\n')


def test_a_firewall_rule_names_a_network_slot():
    invalid(
        'firewall {\n  rule {\n    type = "in"\n    action = "ACCEPT"\n    iface = "net1"\n  }\n}\n',
        "net1",
        base=MINIMAL + NET,
    )
    parse(MINIMAL + NET + 'firewall {\n  rule {\n    type = "in"\n    action = "ACCEPT"\n    iface = "net0"\n  }\n}\n')


def test_a_hotplug_of_nothing_is_valid():
    parse(MINIMAL + "hotplug = []\n")
