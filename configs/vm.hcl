## =============================================================================================
## vm.hcl - reference for the Proxmox virtual machine (VM, QEMU) definition format
## =============================================================================================
##
## The part of this file that is not commented out is a complete, minimal VM. Every other option
## is described in a comment and shown as a disabled example, in the order you are likely to
## need them. The format is the one of the container definition (configs/ct.hcl) where the two
## kinds of guest have the same thing: `tags`, `description`, `startup`, `firewall`, `includes`.
##
## How to read this file
##   ##  explanation (what the option does, what is allowed, which limits apply)
##   #   disabled example code: remove the "# " to use it
##
## Check a file with:   proxmox vm validate <file> [--json]   (what is wrong, or the parsed config)
## The disabled examples are tested: uncommenting every one of them at once gives a valid
## config (tests/test_vm_reference.py), so the values shown here are all accepted.
##
## Sharing a base between files: includes = ["template.hcl", ...]
##   Like C's #include: the listed files (paths relative to the including file) are read first,
##   in order, then the file itself, and what comes later wins. Attributes (and lists like `tags`)
##   are replaced; `cpu`, `memory`, `startup`, `agent`, `efi_disk`, `tpm` and `firewall` blocks are
##   merged option by option; `disk` and `network` blocks with the same label are merged and the
##   others are added; firewall `rule`s and ipset `entry`s of the included files come first, the
##   file's own after. Includes may nest (a loop is an error). An included file may be incomplete:
##   only the merged result is checked. `includes` is only allowed at the top of a file.
##   An include is relative to the file that names it, or absolute (`includes = ["/etc/pve/shared.hcl"]`);
##   nothing else is searched. The files are limited: a
##   file is at most 1 MiB and has at most 10,000 list items and map entries, includes nest at most
##   16 levels and at most 64 files are read.
##
## General rules
##   * The file is the whole truth about an EXISTING VM: what it does not set is reset to the
##     Proxmox default (the API's, not the web interface's: `scsi_controller` is "lsi", `cpu.type`
##     is "kvm64", `ostype` is "other"), or removed, when the VM has it set to something else (the
##     plan shows each as a `~` or `-` change). That covers options, options left out of a block
##     or item, and whole blocks and items that are gone: disks, network cards, firewall rules,
##     aliases and IP sets. A removed disk is detached by Proxmox, not destroyed: it stays as an
##     unused disk (`unusedN`) of the VM, and the plan says so. Never reset: `name`, `boot_order`, the volume of
##     a disk, a network card's `model`, `bridge` and `mac_address`, the contents of `efi_disk` and
##     `tpm`. A file that only names the VM therefore removes almost everything from it.
##   * Not compared, never touched: what this tool does not manage (cloud-init, CD-ROM drives,
##     PCI and USB devices, `args`, `hookscript`, ... see "Not yet" at the end).
##   * Nothing is required to parse a file. What is needed depends on the VM, and is checked when
##     planning: to find an existing VM, `vmid` or `name`; to CREATE one, `name`, and for every
##     `disk` its `storage` + `size` (or `import_from`, or `volume`).
##   * Unknown options are an error, at every level (a typo never passes silently).
##   * Types are strict: booleans are true/false (not 1/0, "yes", "true"), numbers are numbers
##     (not strings), lists are [..]. Strings are always quoted.
##   * Blocks: `name { }` may appear once; `name "label" { }` may appear once per label;
##     `rule { }` and `entry { }` may be repeated and keep their order.
##   * Sizes of RAM are in MiB; disk sizes carry a unit (K, M, G or T).
##   * `vmid`, `node` and `pool` only matter when the VM is CREATED: Proxmox does not store them
##     in the VM's config, so they cannot be read back.
##   * A VM exists in the same ID space as the containers: `proxmox vm ...` refuses an ID that
##     belongs to a container, and `proxmox ct ...` one that belongs to a VM.
##   * Not part of this format (managed by Proxmox itself): lock, unused disks, snapshots,
##     digest, generated values (`vmgenid`, `smbios1`, `meta`), backup and replication jobs.


## =============================================================================================
## Identity
## =============================================================================================

## name (string; needed to create a VM, or to find one if there is no vmid)
##   Name of the VM. Dot-separated labels of 1-63 letters, digits and hyphens; a label may not
##   start or end with a hyphen. At most 253 characters in total. (A VM has no `hostname`: the
##   guest's own host name is set by whatever is inside it.) `proxmox vm destroy --hostname`
##   matches this name.
name = "app"

## vmid (integer, 100 - 999999999)
##   The VM's ID. Used when the VM is created; omit it to let Proxmox take the next free one.
# vmid = 205

## node (string)
##   Name of the Proxmox node the VM lives on: letters, digits and hyphens, 1-63 characters.
# node = "pve"

## pool (string)
##   Resource pool to put the new VM in. Letters, digits, '.', '_' and '-'.
# pool = "prod"

## description (string, default "")
##   Free text shown in the web interface. Markdown is rendered there.
# description = "## Application VM\n\nManaged by proxmox-cli."

## tags (list of strings, default [])
##   Tags of the VM: letters, digits, '_', '.', '+' and '-'; no duplicates. Order does not matter.
# tags = ["prod", "debian"]

## boot (boolean)
##   An option of this tool, not of the VM: start the VM once an apply has succeeded (like
##   `proxmox vm apply --boot`). It is not compared with the node.
# boot = true

## start_on_boot (boolean, default false)
##   Start the VM when the node boots (Proxmox's `onboot`).
# start_on_boot = true

## protection (boolean, default false)
##   Forbid removing the VM and its disks.
# protection = true

## startup { order up down }  - the order in which the node starts and stops VMs
##   order  integer >= 0   start order (lower first)
##   up     integer >= 0   seconds to wait after this VM started before the next one
##   down   integer >= 0   seconds to wait for this VM to shut down
# startup {
#   order = 2
#   up    = 30
#   down  = 60
# }


## =============================================================================================
## Hardware
## =============================================================================================

## ostype (default "other")
##   One of: other, wxp, w2k, w2k3, w2k8, wvista, win7, win8, win10, win11, l24, l26 (a Linux
##   kernel 2.6 or newer), solaris. Used by Proxmox for defaults of the hardware.
ostype = "l26"

## machine (string; removed when left out: Proxmox picks i440fx)
##   The machine type, e.g. "q35", "pc", "pc-q35-9.0" (letters, digits, '.', '+' and '-').
# machine = "q35"

## bios (default "seabios")
##   One of: seabios, ovmf. `ovmf` (UEFI) wants an `efi_disk`.
# bios = "ovmf"

## scsi_controller (default "lsi" - the API's default; the web interface chooses virtio-scsi-single)
##   One of: lsi, lsi53c810, virtio-scsi-pci, virtio-scsi-single, megasas, pvscsi.
# scsi_controller = "virtio-scsi-single"

## boot_order (list of devices; kept as it is when left out)
##   The devices to boot from, in this order: scsi0, virtio0, sata0, ide0, net0, usb0, hostpci0
##   (a slot number follows the bus). The order matters. Left out, the VM keeps what it has:
##   Proxmox sets an order itself when it creates a VM with a disk, so it is never reset. An empty
##   list (`boot_order = []`) removes it.
# boot_order = ["scsi0", "net0"]

## vga (default "std")
##   The display: a type like std, cirrus, vmware, qxl, virtio, serial0, none, optionally with
##   options: "std,memory=32".
# vga = "serial0"

## kvm (boolean, default true)
##   Use hardware virtualisation. false emulates the CPU (very slow); it is what a VM inside a
##   machine without KVM needs.
# kvm = false

## hotplug (list; default ["disk", "network", "usb"])
##   What may be added to a running VM: disk, network, usb, memory, cpu. [] turns hotplug off.
# hotplug = ["disk", "network", "usb", "memory", "cpu"]

## tablet (boolean, default true) and acpi (boolean, default true)
##   The USB tablet (a pointer for the web console) and ACPI (a clean shutdown needs it).
# tablet = false
# acpi   = true

## cpu { }  - the processors
##   cores     integer 1 - 8192   cores per socket (default 1)
##   sockets   integer 1 - 4      sockets (default 1)
##   type      string             the CPU model (default "kvm64"): "host", "x86-64-v2-AES", a
##                                custom model's name. Flags of an existing `cpu` option
##                                ("host,flags=+aes") are replaced by the model alone.
##   limit     number 0 - 128     CPU time limit in CPUs worth of time (default 0: none)
##   units     integer 1 - 10000  CPU weight, relative to other VMs (removed when left out)
##   affinity  string             host CPUs the VM may use: "0-3,8" (removed when left out)
##   numa      boolean            emulate NUMA (default false)
cpu {
  cores = 2
  type  = "host"

  # sockets  = 1
  # limit    = 0
  # units    = 1024
  # affinity = "0-3"
  # numa     = false
}

## memory { }  - the RAM
##   dedicated  integer >= 16  MiB of RAM (default 512)
##   minimum    integer >= 0   MiB the balloon driver may take it down to (removed when left
##                             out: ballooning follows `dedicated`; 0 turns it off)
##   shares     integer 0 - 50000  memory weight when the node is short of RAM (default 1000)
memory {
  dedicated = 2048

  # minimum = 1024
  # shares  = 1000
}

## agent { }  - the QEMU guest agent
##   enabled              boolean  add the guest agent's channel to the VM (default false). The
##                                 agent itself must run inside the guest
##   fstrim_cloned_disks  boolean  trim disks after a clone or a move (default false)
##   freeze_fs_on_backup  boolean  freeze the guest's file systems for a backup (default true)
##   type                 "virtio" or "isa" (default "virtio")
# agent {
#   enabled             = true
#   fstrim_cloned_disks = false
#   freeze_fs_on_backup = true
#   type                = "virtio"
# }

## efi_disk { }  - the disk that holds the UEFI variables (`bios = "ovmf"`)
##   storage            storage that takes VM disks; the disk is created with the VM
##   volume             an existing volume instead ("local-lvm:vm-205-disk-0"); not with storage
##   type               "2m" or "4m" (default "2m"; 4m is what Secure Boot needs)
##   pre_enrolled_keys  boolean  Secure Boot keys enrolled in the variables (default false)
## What is in the disk is set when it is created: a change is an error in the plan.
# efi_disk {
#   storage           = "local-lvm"
#   type              = "4m"
#   pre_enrolled_keys = true
# }

## tpm { }  - an emulated TPM (needed by Windows 11)
##   storage  storage that takes VM disks; the state disk is created with the VM
##   volume   an existing volume instead; not with storage
##   version  "v1.2" or "v2.0" (default "v1.2")
## Like the EFI disk, it cannot be changed once it is there.
# tpm {
#   storage = "local-lvm"
#   version = "v2.0"
# }


## =============================================================================================
## disk "<slot>" { }  - the VM's disks (any number, one per slot)
## =============================================================================================
## The label is the slot: scsi0 - scsi30, virtio0 - virtio15, sata0 - sata5, ide0 - ide3. A
## disk comes from one of
##   * a new volume:  storage + size
##   * an image:      storage + import_from (a volume of the `import` content type, e.g. a cloud
##                    image: "local:import/debian-13-genericcloud-amd64.qcow2"); with a `size`
##                    the disk is then grown to it, which must not be smaller than the image
##   * an existing volume:  volume ("local-lvm:vm-205-disk-1")
## `size` only grows (a shrink is an error in the plan); `storage`, `volume` and `import_from` of a
## disk that exists are not compared: moving a disk is not part of the plan, and `import_from` is
## only used when the disk is created.
##   storage      string   storage that takes VM disks (content type "images")
##   size         string   a number with the unit K, M, G or T
##   volume       string   an existing volume "<storage>:<name>"; not with storage or import_from
##   import_from  string   a volume "<storage>:import/<file>"; needs storage
##   cache        string   none, writethrough, writeback, unsafe or directsync (removed when left out)
##   discard      boolean  pass discards on to the storage (default false)
##   iothread     boolean  a thread of its own for the disk's I/O (default false)
##   ssd          boolean  show the disk as an SSD (default false)
##   backup       boolean  include the disk in backups (default true)
##   replicate    boolean  include the disk in storage replication jobs (default true)
##   read_only    boolean  the guest cannot write to the disk (default false)
disk "scsi0" {
  storage = "local-lvm"
  size    = "8G"

  # cache     = "none"
  # discard   = true
  # iothread  = true
  # ssd       = true
  # backup    = true
  # replicate = true
  # read_only = false
}

## A disk made from an image, and one that already exists:
# disk "scsi1" {
#   storage     = "local-lvm"
#   import_from = "local:import/debian-13-genericcloud-amd64.qcow2"
#   size        = "20G"
# }
# disk "virtio0" {
#   volume = "local-lvm:vm-205-disk-1"
# }


## =============================================================================================
## network "<slot>" { }  - the VM's network cards (any number, one per slot)
## =============================================================================================
## The label is the slot: net0 - net31. There are no addresses here: the guest has them (a
## DHCP server, or the guest's own configuration).
##   bridge       string   the bridge (or SDN virtual network) the card is plugged into; required
##   model        string   the card (default "virtio"): virtio, e1000, e1000e, rtl8139, vmxnet3,
##                         e1000-82540em, e1000-82544gc, e1000-82545em, i82551, i82557b,
##                         i82559er, ne2k_isa, ne2k_pci, pcnet
##   mac_address  string   "BC:24:11:BB:F1:46"; a unicast address; Proxmox makes one if left out
##   firewall     boolean  apply the VM's firewall to this card (default false)
##   vlan_tag     integer  VLAN ID 1 - 4094 (removed when left out)
##   trunks       list     VLAN IDs 1 - 4094 allowed on the card (removed when left out)
##   rate_limit   number   0 to 1000000, MB/s (removed when left out)
##   mtu          integer  MTU, 64 - 65520 (removed when left out; virtio only)
##   queues       integer  multiqueue, 1 - 64 (removed when left out; virtio only)
##   link_down    boolean  disconnect the card (default false)
network "net0" {
  bridge = "vmbr0"

  # model       = "virtio"
  # mac_address = "BC:24:11:BB:F1:46"
  # firewall    = true
  # vlan_tag    = 20
  # trunks      = [20, 30]
  # rate_limit  = 12.5
  # mtu         = 1500
  # queues      = 4
  # link_down   = false
}


## =============================================================================================
## firewall { }  - the VM's firewall
## =============================================================================================
## The same as the container's (see "firewall" in configs/ct.hcl): options, `alias`, `ipset` and
## `rule` blocks, with the same rules and the same checks. The `iface` of a rule names a
## `network` slot here (net0, net1, ...). Everything the file leaves out is removed.
# firewall {
#   enable        = true
#   radv          = false
#   dhcp          = true
#   ipfilter      = true
#   macfilter     = true
#   ndp           = true
#   log_level_in  = "info"
#   log_level_out = "nolog"
#   policy_in     = "DROP"
#   policy_out    = "ACCEPT"
#
#   alias "lan" {
#     cidr    = "192.0.2.0/24"
#     comment = "LAN"
#   }
#
#   ipset "trusted" {
#     comment = "trusted hosts"
#
#     entry {
#       cidr = "192.0.2.1"
#     }
#
#     entry {
#       cidr    = "lan"
#       nomatch = true
#       comment = "except the LAN"
#     }
#   }
#
#   rule {
#     type      = "in"
#     action    = "ACCEPT"
#     iface     = "net0"
#     enable    = true
#     comment   = "web"
#     log       = "info"
#     ipversion = 4
#     proto     = "tcp"
#     source    = "+trusted"
#     sport     = "1024:65535"
#     dest      = "192.0.2.10"
#     dport     = "80,443"
#   }
#
#   rule {
#     type      = "in"
#     action    = "ACCEPT"
#     proto     = "icmp"
#     icmp_type = "echo-request"
#   }
#
#   rule {
#     type   = "out"
#     action = "ACCEPT"
#     macro  = "DNS"
#   }
# }


## =============================================================================================
## Not yet
## =============================================================================================
## These are rejected as unknown options for now, and a VM's own settings for them are neither
## compared nor changed: cloud-init (`cloud_init`, `ciuser`, `sshkeys`, ...), `clone`, CD-ROM and
## ISO drives, serial ports, a `bootstrap` block and running scripts in the guest, `proxmox vm
## configure`, `vm exec`, `hostpci`, `usb`, `audio`, `args`, `hookscript`, `virtiofs`, and destroying the disk of a removed `disk` block.
