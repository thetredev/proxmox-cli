## =============================================================================================
## ct.hcl - reference for the Proxmox container (CT) definition format
## =============================================================================================
##
## The part of this file that is not commented out is a complete, minimal app container. Every
## other option is described in a comment and shown as a disabled example, in the order you are
## likely to need them.
##
## How to read this file
##   ##  explanation (what the option does, what is allowed, which limits apply)
##   #   disabled example code: remove the "# " to use it
##
## Check a file with:   proxmox ct validate <file> [--json]   (what is wrong, or the parsed config)
## The disabled examples are tested: uncommenting every one of them at once gives a valid
## config (tests/test_ct_reference.py), so the values shown here are all accepted.
##
## Sharing a base between files: includes = ["template.hcl", ...]
##   Like C's #include: the listed files (paths relative to the including file) are read first,
##   in order, then the file itself, and what comes later wins. Attributes (and lists and maps
##   like `tags`) are replaced; `features`, `cpu`, `memory`, `startup`, `rootfs`, `dns`, `lxc` and
##   `firewall` blocks are merged option by option; `network`, `mount_point`, `device`, firewall
##   `alias` and `ipset` blocks with the same label are merged and the others are added;
##   firewall `rule`s and ipset `entry`s of the included files come first, the file's own after.
##   Includes may nest (a loop is an error). An included file may be incomplete: only the merged
##   result is checked. `includes` is only allowed at the top of a file. (Written as a "##" comment
##   here because the disabled examples below must stay valid on their own.)
##   An include is relative to the file that names it, or absolute (`includes = ["/etc/pve/shared.hcl"]`);
##   nothing else is searched. The files are limited: a
##   file is at most 1 MiB and has at most 10,000 list items and map entries, includes nest at most
##   16 levels and at most 64 files are read.
##
## General rules
##   * The file is the whole truth about an EXISTING CT: what it does not set is reset to the
##     Proxmox default, or removed, when the CT has it set to something else (the plan shows
##     each as a `~` or `-` change). That covers options (`description`, `tags`, ...), options
##     left out of a block or item (`ip6` of a `network`), and whole blocks and items that are
##     gone: networks, mount points, devices, firewall rules, aliases and IP sets, raw `lxc`
##     rules. A removed mount point is detached by Proxmox, not destroyed: its disk stays as an
##     unused disk (`unusedN`) of the CT. `proxmox ct plan <file> --destroy-removed-disks` also
##     destroys it, and only that disk: it must be one that Proxmox allocated for this CT, and when
##     applying, exactly one `unusedN` entry may hold it and nothing else may still use it.
##     The data is gone for good, so read the plan first (it warns "DESTROYED"). Never reset: `hostname`, `ostype`, `architecture`, `unprivileged`,
##     `template`, the rootfs/mount point volume itself, a network's `name`, `bridge`, `type`
##     and `mac_address`. Removed devices and `lxc` rules are removed over SSH (see below).
##     A file that only names the CT therefore removes almost everything from it.
##   * Nothing is required to parse a file. What is needed depends on the CT, and is checked when
##     planning: to find an existing CT, `vmid` or `hostname`; to CREATE one, `hostname` and a
##     `rootfs` with `storage` + `size` (or `volume`), likewise for every `mount_point` that is
##     added. An existing CT needs nothing more: set only what you want managed.
##   * Unknown options are an error, at every level (a typo never passes silently).
##   * Types are strict: booleans are true/false (not 1/0, "yes", "true"), numbers are numbers
##     (not strings), lists are [..]. Strings are always quoted.
##   * An option set to `null` counts as unset, but only where noted (dns, mac_address).
##   * Blocks: `name { }` may appear once; `name "label" { }` may appear once per label;
##     `rule { }` and `entry { }` may be repeated and keep their order.
##   * Sizes of RAM and swap are in MiB; disk sizes carry a unit (K, M, G or T).
##   * Options that only matter when the container is CREATED (ostemplate, password,
##     ssh_public_keys, start, ha_managed, vmid, node, pool) are not stored in the CT's config
##     by Proxmox, so they cannot be read back from a running CT.
##   * Not part of this format (managed by Proxmox itself or not a CT option): lock, unused
##     volumes, snapshots, digest, restore/clone/migrate flags, backup and replication jobs.


## =============================================================================================
## Identity
## =============================================================================================

## hostname (string; needed to create a CT, or to find one if there is no vmid)
##   Host name of the container. Dot-separated labels of 1-63 letters, digits and hyphens; a label
##   may not start or end with a hyphen. At most 253 characters in total. Examples: "app",
##   "web-01", "web-01.example.com".
hostname = "app"

## vmid (integer, 100 - 999999999)
##   The container ID. Used when the container is created; omit it to let `pct create` take the
##   ID you pass on the command line.
# vmid = 205

## node (string)
##   Name of the Proxmox node the container lives on: letters, digits and hyphens (no dots or
##   underscores), 1-63 characters, not starting or ending with a hyphen.
# node = "pve"

## pool (string)
##   Resource pool to add the container to: letters, digits, '.', '_' and '-'.
# pool = "prod"

## description (string, at most 8192 characters)
##   Free text shown in the web UI (Markdown works). Use a heredoc for several lines; with
##   `<<-` the common leading indentation is removed and the trailing newline is dropped.
# description = <<-EOT
#   ## My app
#   - runs under Podman
# EOT

## tags (list of strings)
##   Labels shown in the web UI. Each tag: letters, digits, '_', '+', '.' and '-', not starting
##   with '-', '+' or '.'. No duplicates. Example: ["app", "prod"].
# tags = ["app", "prod"]


## =============================================================================================
## Creation (only used by `pct create`; not stored in the CT config)
## =============================================================================================

## ostemplate (string, at most 255 characters)
##   The image the container's root filesystem is created from; it becomes the second argument
##   of `pct create <vmid> <ostemplate>`. Two forms are accepted:
##     * a template volume   "<storage>:vztmpl/<file>"   e.g. "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst"
##       - <file> has no '/' or spaces and ends in .tar, .tar.gz, .tar.xz, .tar.zst or .tar.bz2
##         (lowercase)
##       - the storage must allow the "Container template" content type
##     * an absolute path to a template archive, "/path/to/rootfs.tar.zst" (.tar.lzo also works
##       for plain paths; only root may pass paths)
##   Not accepted: backups ("<storage>:backup/...") and "-" (stdin), which are for restoring.
##   Find and download templates on the node:  pveam update; pveam available --section system;
##   pveam download local <file>;  pveam list local
ostemplate = "local:vztmpl/almalinux-9-default_20240911_amd64.tar.xz"

## password (string, at least 5 characters)
##   Root password set inside the container. It is written here in plain text, so do not commit
##   a file that contains it; prefer ssh_public_keys, or one of the two options below. It is also
##   part of a stored diff file (which is readable by its owner only); the plan output and --json
##   show it as (sensitive) (`--json --show-sensitive` prints it).
# password = "change-me-now"
##
## password_env (string, the name of an environment variable) / password_file (string, a path)
##   The root password, read when the plan is APPLIED: from that variable (of the environment or
##   the .env file), or from that file (an absolute path or ~/...; one trailing newline is dropped).
##   The plan, also a stored one, only holds the name or the path, never the password. If the
##   variable is unset or empty, or the file cannot be read, nothing is applied. Set at most one of
##   password, password_env and password_file. password_env may not name the PVE API token
##   (PROXMOX_TOKEN_*, *_TOKEN_VALUE), password_file may not be this tool's plan key or the .env
##   file, and a file outside your home directory is warned about when the plan is applied: the
##   value is sent to the node as the root password. Examples (not enabled: only one may be set):
##     password_env  = "CT_ROOT_PASSWORD"
##     password_file = "~/.secrets/ct-root-password"

## ssh_public_keys (list of strings)
##   Public keys added to root's authorized_keys. One key per entry, on a single line, in
##   OpenSSH format "<type> <base64> [comment]". Types: ssh-rsa, ssh-dss, ssh-ed25519,
##   ecdsa-sha2-nistp256/384/521, sk-ssh-ed25519@openssh.com, sk-ecdsa-sha2-nistp256@openssh.com.
##   No duplicates.
# ssh_public_keys = ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@workstation"]

## start (boolean, default false)
##   Start the container once it has been created.
# start = true

## ha_managed (boolean, default false)
##   Add the container as an HA resource after creating it.
# ha_managed = false

## boot (boolean, default false)
##   Boot the container once `proxmox ct apply` has succeeded (both rounds, if a second one was
##   needed). Unlike `start`, which only acts when the CT is created, `boot` is checked after
##   every successful apply: a CT that is stopped is started, one that runs is left alone, and
##   `boot = false` (or leaving it out) never stops anything. Not compared with the CT; an apply
##   that fails or leaves differences behind boots nothing. Changes that only take effect after
##   a reboot (the plan says so) are not applied by this: it does not restart a running CT.
# boot = true


## =============================================================================================
## General behaviour
## =============================================================================================

## ostype (string)
##   Selects the setup scripts Proxmox runs inside the container (network, hostname, ...).
##   Allowed: alpine, archlinux, centos, debian, devuan, fedora, gentoo, nixos, opensuse,
##   ubuntu, unmanaged. There is no "almalinux": AlmaLinux containers use "centos".
##   "unmanaged" skips the OS specific setup.
ostype = "centos"

## architecture (string, default "amd64")
##   Allowed: amd64, arm64, armhf, i386, riscv32, riscv64.
# architecture = "amd64"

## unprivileged (boolean; Proxmox creates containers unprivileged by default)
##   Run the container as an unprivileged user (recommended).
# unprivileged = true

## start_on_boot (boolean, default false)
##   Start the container when the node boots (see `startup` for the order).
# start_on_boot = true

## protection (boolean, default false)
##   Forbid removing the container and its disks.
# protection = false

## template (boolean, default false)
##   Turn the container into a template (it can no longer be started).
# template = false

## debug (boolean, default false)
##   Debug log level when the container starts.
# debug = false

## console (boolean, default true)
##   Attach a /dev/console device to the container.
# console = true

## console_mode (string, default "tty")
##   What `pct console` opens. Allowed: shell (a shell inside the container), console
##   (/dev/console), tty (one of the container's tty devices).
# console_mode = "tty"

## tty (integer, 0 - 6, default 2)
##   Number of ttys available in the container.
# tty = 2

## entrypoint (string, default "/sbin/init")
##   Command run as init, optionally with arguments. Not empty; control characters are not
##   allowed (a tab is).
# entrypoint = "/sbin/init"

## environment (map of string to string)
##   Environment of the container's init. Names: letters, digits and '_'. Values: strings
##   without control characters (a tab is allowed); numbers and booleans must be quoted.
# environment = { LANG = "C.UTF-8", TZ = "UTC" }

## hookscript (string)
##   Script run at several points of the container's life. A volume ID "<storage>:<path>",
##   no spaces or commas; the storage must allow the "Snippets" content type.
# hookscript = "local:snippets/hook.pl"

## timezone (string)
##   "host" (follow the node), "UTC", or a zone such as "Europe/Berlin" or
##   "America/Argentina/Buenos_Aires". Only the form is checked here; Proxmox also checks the
##   zone against the node's zoneinfo list. Unset: the container keeps its own setting.
# timezone = "Europe/Berlin"


## =============================================================================================
## startup { }  - order of automatic start and shutdown (single block)
## =============================================================================================
##   order  integer >= 0   start order, lowest first (shutdown runs in reverse)
##   up     integer >= 0   seconds to wait after starting before the next guest is started
##   down   integer >= 0   seconds to wait after stopping before the next guest is stopped
# startup {
#   order = 2
#   up    = 30
#   down  = 60
# }


## =============================================================================================
## features { }  - extra capabilities (single block)
## =============================================================================================
##   nesting       boolean   allow nesting (also needed by systemd to isolate services)
##   keyctl        boolean   allow keyctl() (needed for Docker in unprivileged containers)
##   fuse          boolean   allow FUSE file systems
##   mknod         boolean   allow mknod() for some device nodes (kernel 5.3+)
##   force_rw_sys  boolean   mount /sys read-write instead of "mixed" (can break systemd-networkd)
##   mount         list of file system types the container may mount, e.g. ["nfs", "cifs"];
##                 each entry letters, digits and '_' only; no duplicates
##   All flags default to false.
# features {
#   force_rw_sys = false
#   fuse         = true
#   keyctl       = true
#   mknod        = false
#   mount        = ["nfs", "cifs"]
#   nesting      = true
# }


## =============================================================================================
## cpu { }  (single block)
## =============================================================================================
cpu {
  ## cores (integer, 1 - 8192): number of cores. Default: all cores of the node.
  cores = 1

  ## limit (number, 0 - 8192, may be fractional): CPU time the container may use, e.g. 1.5 for
  ## one and a half cores. 0 means no limit (default).
  # limit = 1.5

  ## units (integer, 0 - 500000): CPU weight against other containers (cgroup v2 default 100,
  ## clamped to 1 - 10000).
  # units = 1024
}


## =============================================================================================
## memory { }  - in MiB (single block)
## =============================================================================================
memory {
  ## dedicated (integer >= 16): RAM in MiB. Default 512.
  dedicated = 512

  ## swap (integer >= 0): swap in MiB. Default 512; 0 disables swap.
  # swap = 256
}


## =============================================================================================
## rootfs { }  - the root disk (single block; needed to create a CT)
## =============================================================================================
## Either allocate a new volume with `storage` + `size`, or use an existing volume with `volume`
## (never both `storage` and `volume`). The same options exist for mount points, see below.
##
##   storage        storage ID, e.g. "local-lvm" or "ct": letters, digits, '.', '_', '-'; at least
##                  2 characters; starts with a letter and ends with a letter or digit
##   size           positive size with a unit K, M, G or T, e.g. "8G", "512M", "1.5G". Always write
##                  the unit: without one the number is a count of bytes.
##   volume         existing volume "<storage>:<name>", e.g. "ct:subvol-100-disk-0", or an absolute
##                  host path (bind mount) without '..' parts; `size` is then optional/informational
##   acl            boolean    enable or disable POSIX ACL support
##   quota          boolean    enable user quotas (not on ZFS subvolumes)
##   replicate      boolean    include in storage replication jobs (default true)
##   read_only      boolean    mount read-only
##   shared         boolean    the volume is available on all nodes (it is not shared for you)
##   idmap          string     "passthrough", or entries "<u|g>:<container-id>:<disk-id>:<count>"
##                             separated by ';', e.g. "u:0:100000:65536;g:0:100000:65536"; count >= 1
##   mount_options  list       any of: discard, lazytime, noatime, nodev, noexec, nosuid; no duplicates
rootfs {
  storage = "local-lvm"
  size    = "8G"

  # acl           = true
  # idmap         = "passthrough"
  # mount_options = ["discard", "noatime"]
  # quota         = false
  # replicate     = true
  # read_only     = false
  # shared        = false
}


## =============================================================================================
## mount_point "<path>" { }  - extra disks and bind mounts (any number, one per path)
## =============================================================================================
## The label is where the disk appears INSIDE the container: an absolute path, not "/", without
## trailing '/', empty, '.' or '..' parts, spaces or commas. Each path may be used once.
## Proxmox allows at most 256 mount points.
## All rootfs options above apply (new volume with storage + size, or an existing `volume`),
## plus:
##   backup     boolean   include the mount point in backups (volumes only)
##   keepattrs  boolean   keep owner and mode of an already existing mount directory
# mount_point "/srv" {
#   storage       = "local-lvm"
#   size          = "1G"
#   acl           = false
#   backup        = true
#   idmap         = "u:0:100000:1;g:0:100000:1"
#   keepattrs     = false
#   mount_options = ["discard", "noatime"]
#   quota         = false
#   replicate     = true
#   read_only     = false
#   shared        = false
# }
##
## Bind mount of a host directory (root only; the directory must exist on the node):
# mount_point "/mnt/media" {
#   volume    = "/srv/media"
#   read_only = true
# }


## =============================================================================================
## devices and device "<path>" { }  - host devices passed into the container
## =============================================================================================
## Paths start with /dev/, are absolute and clean (no '..', empty or '.' parts, no trailing '/',
## spaces or commas). A path may be given once, either in the `devices` list or as a `device`
## block. At most 256 devices in total. Besides that, a path may only use letters, digits and
## `_ . + - /`.
##
## Written over SSH: Proxmox only lets `root@pam` set device passthrough through its API, never
## an API token (even one that belongs to root@pam: "configuring device passthrough is only
## allowed for root@pam"). So the `devN` lines of the CT's config file are written over SSH, the
## same way as the `lxc` block below (see there for PROXMOX_SSH_PUBKEY and the host key). All
## configured devices are written together and a device that is already there keeps its slot.
## Without PROXMOX_SSH_PUBKEY, a config that creates a CT with devices, or changes them on an
## existing one, cannot be planned; a config whose devices already match needs nothing. A
## running CT only picks up changed devices after a reboot (the plan says so).
##
## devices: a list for devices that need no options.
# devices = ["/dev/net/tun"]
##
## device: for devices that need options.
##   deny_write  boolean            forbid writing to the device
##   gid, uid    integer >= 0       owner of the device node inside the container
##   mode        string             octal access mode with a leading zero, e.g. "0660"
# device "/dev/fuse" {
#   deny_write = false
#   gid        = 100
#   mode       = "0660"
#   uid        = 100
# }


## =============================================================================================
## dns { }  - resolver settings (single block). Unset means: use the node's settings.
## =============================================================================================
##   domain   search domain: a domain name with at least two labels and a letter in the last
##            one ("example.local"), or a list of such names, or null. At most 253 characters.
##   servers  list of IPv4/IPv6 addresses, or null. A link-local IPv6 address (fe80:...) may
##            name its interface: "fe80::1%eth0". Anything else with '%', ports and
##            networks (1.1.1.1/24) are not allowed.
# dns {
#   domain  = "example.local"
#   servers = ["192.0.2.53", "2001:db8::53"]
# }


## =============================================================================================
## network "<netN>" { }  - network interfaces (any number)
## =============================================================================================
## The label is the container's interface slot: net0 to net31, no leading zeros (net0, net1, ...,
## net31). The interface name inside the container is `name`.
##
##   name          (REQUIRED) interface name inside the container, 1-15 of letters, digits,
##                 '_', '.', '-'; not "." or ".."; unique across the container's interfaces
##   bridge        (REQUIRED) bridge on the node, same character rules, e.g. "vmbr0"
##   type          string     only "veth" exists
##   firewall      boolean    apply this interface's firewall rules (see `firewall` below)
##   mac_address   string or null   "XX:XX:XX:XX:XX:XX" in hex, unicast (the first byte must be
##                 even); unique across interfaces. Omit it or use null and Proxmox generates one
##                 when the interface is created.
##   mtu           integer 64 - 65535
##   ip            "dhcp", "manual", or an IPv4 address with prefix length 8 - 32, e.g.
##                 "192.0.2.10/24" (host bits may be set)
##   gateway       IPv4 address (no prefix length)
##   ip6           "auto", "dhcp", "manual", or an IPv6 address with prefix length 8 - 128
##   gateway6      IPv6 address (no prefix length, no %interface)
##   vlan_tag      integer 1 - 4094
##   trunks        list of VLAN IDs, each 1 - 4094, no duplicates
##   rate_limit    number from 0 to 1000000, in MB/s
##   link_down     boolean    disconnect the interface (like pulling the plug)
##   host_managed  boolean    the host, not the container, configures the interface's addresses
##
## Leave ip/ip6 unset when the container configures its own network (systemd-networkd, ...).
network "net0" {
  name   = "eth0"
  bridge = "vmbr0"

  # type         = "veth"
  # firewall     = true
  # mac_address  = "BC:24:11:00:00:01"
  # mtu          = 1500
  # ip           = "192.0.2.10/24"
  # gateway      = "192.0.2.1"
  # ip6          = "2001:db8::10/64"
  # gateway6     = "2001:db8::1"
  # vlan_tag     = 100
  # trunks       = [10, 20]
  # rate_limit   = 12.5
  # link_down    = false
  # host_managed = false
}

## A second interface:
# network "net1" {
#   name   = "eth1"
#   bridge = "vmbr1"
# }


## =============================================================================================
## firewall { }  - the container's firewall (single block)
## =============================================================================================
## Only takes effect for interfaces with `firewall = true`. Inside the block:
##
## Options
##   enable         boolean   turn the container firewall on (default false)
##   radv           boolean   allow sending IPv6 router advertisements
##   dhcp           boolean   allow DHCP (default false)
##   ipfilter       boolean   restrict each interface to its own addresses (IP filter)
##   macfilter      boolean   restrict each interface to its own MAC address (default true)
##   ndp            boolean   allow IPv6 neighbour discovery (default true)
##   log_level_in   string    logging of incoming traffic
##   log_level_out  string    logging of outgoing traffic
##                            log levels: emerg, alert, crit, err, warning, notice, info,
##                            debug, nolog
##   policy_in      string    default for incoming traffic, one of ACCEPT, REJECT, DROP
##   policy_out     string    default for outgoing traffic, one of ACCEPT, REJECT, DROP
##
## rule { }  - repeatable; rules are applied in the order they are written
##   type       (REQUIRED) "in" or "out", or "group" to apply a security group ("forward" is not
##              allowed for containers)
##   action     (REQUIRED) ACCEPT, DROP or REJECT (uppercase); for type "group" the name of a
##              security group defined on the datacenter: 2-18 characters, letters, digits,
##              '_' and '-', starting with a letter
##   iface      one of the declared `network` labels (net0, ...); unset: all interfaces
##   enable     boolean   a rule is enabled unless it sets `enable = false`
##   comment    string    single line
##   log        string    log level for this rule (levels as above); not for group rules
##   ipversion  4 or 6    must agree with proto/source/dest (icmp is IPv4; icmpv6 and ipv6-icmp
##              are IPv6); Proxmox works it out itself, so it is optional
##   proto      protocol name or number from Proxmox's list (/etc/protocols), e.g. tcp, udp,
##              icmp, icmpv6, ipv6-icmp, gre, esp, ah, sctp, udplite, dccp, ospf, vrrp, igmp, or
##              a number such as 6. Names are lowercase.
##   macro      a firewall macro, case-insensitive, e.g. DNS, DHCPv6, HTTP, HTTPS, SSH, NTP,
##              Ping, SMTP, MySQL, PostgreSQL, OpenVPN (the full list: 86 macros, see
##              `pvesh get /cluster/firewall/macros`)
##   source,    address specification, at most 512 characters, one of:
##   dest         - an IP set "+name" (also "+dc/name", "+guest/name", "+sdn/name")
##                - an alias "name", "dc/name" or "guest/name" (2-64 characters)
##                - ONE address range "192.0.2.1-192.0.2.9" (both ends the same IP version)
##                - a comma-separated list (no spaces) of IP addresses and CIDR networks whose
##                  host bits are zero ("192.0.2.0/24", not "192.0.2.5/24"); IPv4 and IPv6
##                  must not be mixed
##   sport,     port specification for protocols with ports (tcp, udp, udplite, dccp, sctp or
##   dport        their numbers): a number 0 - 65535, or a string with a comma-separated list
##                of numbers, ranges ("80:85", low first) and service names ("http", "ssh");
##                at most 15 port numbers (a range counts as two). Examples: 51820, "80,443",
##                "8000:8100", "http,https".
##   icmp_type  ICMP type name (e.g. "echo-request"); only with proto icmp, icmpv6 or ipv6-icmp
##              (the names differ between ICMP and ICMPv6); cannot be combined with dport
##   Group rules (type = "group") only accept type, action, iface, enable and comment.
##
## alias "<name>" { }  - a named address, usable in rules as "name"
##   name       2-64 characters, letters, digits, '_' and '-', starting with a letter; names are
##              compared case-insensitively
##   cidr       (REQUIRED) an IP address or CIDR network; host bits are cleaned by Proxmox
##   comment    string, single line
##
## ipset "<name>" { }  - a named set of addresses, usable in rules as "+name"
##   name       same rules as an alias name (the special sets ipfilter-net0, ipfilter-net1, ...
##              extend the IP filter of an interface)
##   comment    string, single line
##   entry { }  repeatable
##     cidr     (REQUIRED) an IP address, a CIDR network or an alias
##     nomatch  boolean   exclude this entry from the set
##     comment  string, single line
# firewall {
#   enable        = true
#   radv          = false
#   dhcp          = false
#   ipfilter      = false
#   macfilter     = true
#   ndp           = true
#   log_level_in  = "nolog"
#   log_level_out = "nolog"
#   policy_in     = "DROP"
#   policy_out    = "ACCEPT"
#
#   alias "lan" {
#     cidr    = "192.0.2.0/24"
#     comment = "the local network"
#   }
#
#   ipset "trusted" {
#     comment = "trusted hosts"
#
#     entry {
#       cidr = "198.51.100.7"
#     }
#
#     entry {
#       cidr    = "lan"
#       nomatch = true
#       comment = "everything except the LAN"
#     }
#   }
#
#   # Web traffic from trusted hosts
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
#   # Allow ping
#   rule {
#     type      = "in"
#     action    = "ACCEPT"
#     iface     = "net0"
#     proto     = "icmp"
#     icmp_type = "echo-request"
#   }
#
#   # A macro bundles protocol and ports
#   rule {
#     type   = "out"
#     action = "ACCEPT"
#     macro  = "DNS"
#   }
#
#   # A security group; its rules live on the datacenter
#   rule {
#     type    = "group"
#     action  = "http"
#     iface   = "net0"
#     enable  = false
#     comment = "web servers"
#   }
# }


## =============================================================================================
## lxc { }  - raw LXC options (single block)
## =============================================================================================
## These are the `lxc.*` lines of the container's config file on the node. Proxmox's API cannot
## read or write them, so this tool edits the file over SSH (`/etc/pve/nodes/<node>/lxc/<id>.conf`).
## Only the options listed here are managed; every other line of the file is left as it is.
## A managed option is replaced as a whole: once it is in the file here, its lines in the CT
## config become exactly these rules (an empty list removes them). The file is changed under
## Proxmox's own lock, only if nobody changed it since it was read, and replaced as a whole (a new
## file is written next to it and renamed into place), so a failure never leaves half a file.
##
## Needs an SSH login to the node, set in the environment or in `.env`:
##   PROXMOX_SSH_PUBKEY  path to your PUBLIC key file, e.g. ~/.ssh/id_ed25519.pub. The matching
##                       private key must be loaded in your SSH agent (`ssh-add -l`); the private
##                       key itself is never read.
##   PROXMOX_SSH_USER    optional, default root (writing the config needs root)
##   PROXMOX_SSH_PORT    optional, default 22
## The host is PROXMOX_HOST. Its SSH host key must already be in ~/.ssh/known_hosts (log in once
## by hand); an unknown host is refused. PROXMOX_SSH_PUBKEY is optional: without it the `lxc`
## block of an existing CT is not compared (the plan says "unchecked"); only creating a CT with
## raw rules, or applying a change to them, needs it. A running CT only picks up changed rules
## after a reboot (the plan says so).
##
## cgroup2 { }  - `lxc.cgroup2.devices.*` lines (single block)
##   devices_allow  list of device rules the container may use
##   devices_deny   list of device rules the container may not use
## A device rule is "a" (all devices) or "<type> <major>:<minor> <access>": type c (character)
## or b (block), major and minor a number or '*', access one or more of r (read), w (write),
## m (mknod) without repeats, e.g. "c 10:200 rwm" (/dev/net/tun) or "b *:* m".
# lxc {
#   cgroup2 {
#     devices_allow = ["c 10:200 rwm"]
#     devices_deny  = ["b *:* m"]
#   }
# }


## =============================================================================================
## bootstrap { }  - shell commands that run once, when the CT is created (single block)
## =============================================================================================
## A cloud-init-like first setup that needs no network access to the CT, no SSH server in it and
## no state. Both lists hold shell scripts (a heredoc is one script); each runs with `sh -e`, so
## the first failing command ends it and the apply stops with an error. A script is sent to `sh`
## on its standard input (never as a command-line argument, which every user of the node could
## read with `ps`); a command in it that reads standard input gets end-of-file. Its output is shown
## line by line while it runs.
##   chroot   run on the PVE host in the CT's root file system with `systemd-nspawn` (the CT is
##            NOT booted; it is stopped, its volumes are mounted with `pct mount`, and it is
##            started again afterwards). For things that are easiest before the first boot.
##   boot     run inside the booted, running CT with `pct exec`, as soon as `pct exec` gets in
##            (it is retried until then; the CT is not checked for an address, and for internet
##            only if the `internet` block below asks for it).
##   variables  map of NAME = value (string, number or boolean; NAME is letters, digits and _, not
##            Every value is shown as (sensitive) by `ct validate --json` and in logs, whatever its name.
##            starting with a digit). proxmox fills them in, before anything runs: every `{{ NAME }}`
##            (spaces inside are optional) in a `chroot` / `boot` script is replaced by the value,
##            and the shell only gets the finished script, so the variables exist in Python only,
##            not as shell variables or environment. The text is inserted as it is: quote it in the
##            script where the shell needs it ("{{ NAME }}"). A variable is shell code unless the
##            script quotes it: a value such as `x; rm -rf /` or `$(...)` runs when it is not quoted.
##            A placeholder without a variable is an error (also in `ct validate`); `\{{ NAME }}` stays
##            the literal text `{{ NAME }}`. The plan lists the names only (the SHA-256 of a script is the
##            one of the script as written).
##            Text in a value is read as written: this parser does not unescape `$${` as the HCL2 specification
##            does, so `$${NAME}` and `${NAME}` reach a script (and Proxmox) as typed. Write what you mean.
##            An operator after the name reads the value in one of YAML's multiline styles
##            (https://yaml-multiline.info): `{{ NAME | }}` literal block (line breaks stay),
##            `{{ NAME > }}` folded block (a line break becomes a space, a blank line a line break; lines
##            starting with whitespace are not folded), `{{ NAME plain }}`, `{{ NAME ' }}` and
##            `{{ NAME " }}` plain, single-quoted and double-quoted scalars (folded; `"` has YAML's
##            escapes). `|` and `>` take a chomping sign for the line breaks at the end (none: one if
##            the value ends with one; `-`: none; `+`: all) and an indentation digit 1-9 (leading spaces
##            to remove from every line), e.g. `{{ NAME >- }}`, `{{ NAME |2+ }}`. An HCL heredoc has no
##            line break at its end. For a list as a heredoc: `dnf -y install {{ PACKAGES > }}`.
##   chroot_prepend, chroot_append, boot_prepend, boot_append
##            more scripts (lists like `chroot` and `boot`). They are added to the list of the same
##            kind: the scripts run as the prepended ones, then `chroot` (or `boot`), then the
##            appended ones. Across `includes` they are ADDED UP, in the order the files are read
##            (unlike `chroot` and `boot`, which the including file replaces), so a template can
##            add scripts without the file that uses it having to copy the template's list.
##   timeout  seconds each script may run (1 - 86400); a script that runs longer is stopped on the node and
##            stops the apply with an error. Default: 1800.
##   internet { }  (optional block, for `boot` only) make the CT prove internet access first:
##            check    true: the CT has to ping `host` (3 packets, from inside the CT, so it needs
##                     `ping`) before the first `boot` script runs. Default: false (no check).
##            host     what to ping. Default: google.com (`--ping` on the command line wins).
##            timeout  seconds to keep trying, polling every 2 seconds; 0 looks once. Default: 300.
##            If the CT is still offline then, you are asked whether to run the `boot` scripts
##            anyway (default: no; `--yes` answers yes; without a terminal and without `--yes` the
##            apply stops with an error). `--bootstrap-internet` / `--no-bootstrap-internet` on the
##            command line override `check`. `chroot` is not affected: it runs on the node,
##            not in the CT's network.
## It runs as the last step of `proxmox ct apply` and only for a CT that this apply
## created (`--bootstrap` also runs it for an existing CT). If the block exists, the CT is
## running afterwards, whatever `boot` says. Needs the SSH login to the node (see `lxc` below) as
## root, and the package `systemd-container` (systemd-nspawn) on the node for `chroot`.
## Not part of the CT's configuration: it is never compared with the node. The plan lists every
## script with its first line and SHA-256; they are listed again right before they run.
## An unprivileged CT's ID range for systemd-nspawn comes from its lxc.idmap lines if it has them
## (one contiguous range for users and groups from 0), else it is 100000:65536.
# bootstrap {
#   timeout = 1800
#   variables = {
#     NTP_SERVER = "pool.ntp.org"
#     SSH_PORT   = 22
#   }
#   internet {
#     check   = true
#     host    = "google.com"
#     timeout = 300
#   }
#   chroot_prepend = ["dnf -y update"]
#   chroot = [
#     <<-EOT
#     dnf -y install epel-release
#     EOT
#   ]
#   chroot_append = ["dnf -y install chrony"]
#   boot_prepend = ["echo booting"]
#   boot = [
#     <<-EOT
#     echo "server {{ NTP_SERVER }} iburst" >> /etc/chrony.conf
#     systemctl enable --now chronyd
#     EOT
#   ]
#   boot_append = ["chronyc tracking"]
# }
