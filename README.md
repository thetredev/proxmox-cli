# proxmox-cli

> Manage Proxmox VE containers and VMs from a text file: plan, apply, bootstrap, configure.

Think of [Terraform](https://developer.hashicorp.com/terraform), but specific to Proxmox. You describe a
container (CT) or a virtual machine (VM) in an HCL2 file, `proxmox` compares it with the live CT through the PVE API, shows what
would change, and applies it. Written in Python with [proxmoxer](https://github.com/proxmoxer/proxmoxer)
and [pyinfra](https://github.com/pyinfra-dev/pyinfra).

`proxmox ct ...` manages containers (CTs), `proxmox vm ...` virtual machines (VMs, QEMU). A VM has
`init`, `list`, `show`, `import`, `snapshot`, `rollback`, `validate`, `plan`, `diff`, `apply`, `destroy` and the power
commands (see "Virtual machines"); bootstrap, `exec` and configuring the inside exist for CTs only so far.

```
$ proxmox ct init -n alma                  # alma.hcl and infra/deploy.py to start from
$ proxmox ct plan alma.hcl -o alma.plan    # plan: what would change? (never writes to the node)
$ proxmox ct apply alma.plan               # create or update the CT
```

## Features

- **Declarative CTs and VMs**: one HCL2 file per guest, with `includes` for shared templates. Every option is
  documented in [configs/ct.hcl](configs/ct.hcl) and [configs/vm.hcl](configs/vm.hcl).
- **Plan before apply**: a dry run shows every change and every failed check. Plans can be stored as signed
  files and applied later, like `git push`: nothing happens if the node changed in the meantime.
- **Apply in parts**: `ct apply --hcl network.eth0.bridge` applies only the picked options, items or blocks;
  `--hcl hostname=web` gives an option another value for one apply, without changing the diff file.
- **The file is the whole truth**: what a file leaves out is reset to the Proxmox default.
- **Bootstrap**: shell scripts that run once for a new CT, on the node and inside the booted CT.
- **Configure the inside** of a CT with your own [pyinfra](https://github.com/pyinfra-dev/pyinfra) deploy,
  over SSH or `pct exec`.
- **Setup check and manual**: `proxmox check` tries the API and SSH logins; `proxmox man` shows the manual pages.
- **Power commands and destroy**: start, shutdown, stop, restart and destroy a CT by ID or file.
- **Safe by default**: API token login, TLS checked against your certificate authority or a pinned fingerprint,
  strict SSH host keys, and secrets hidden in output by their names (see [Configuration](#configuration) and
  [Limits and guarantees](#limits-and-guarantees)).

## Install

Needs [uv](https://docs.astral.sh/uv/) and Python 3.15 (uv fetches it). Python 3.15 is required, not only
convenient: the source uses PEP 810 lazy imports, which older interpreters and their `ast` module cannot read.

```
git clone https://gitlab.com/thetre.dev/cli/proxmox/proxmox-cli.git
cd proxmox-cli
uv tool install .
proxmox --help
```

## Quick start

Prerequisites:
- An API token for a non-root user is created
- A `.env` file is setup for the `proxmox` CLI to use
- The CT template to use is present on the storage, we will use `local:vztmpl/almalinux-10-default_20250930_amd64.tar.xz` as example

**1. Prepare the Proxmox host**
```
# create a new role ProxmoxCliGuestAdmin
pveum role add ProxmoxCliGuestAdmin -privs "Datastore.AllocateSpace Datastore.Audit VM.Allocate VM.Audit VM.Backup VM.Config.CDROM VM.Config.CPU VM.Config.Cloudinit VM.Config.Disk VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options VM.PowerMgmt VM.Snapshot"

# create a new user and API token pair
pveum user add pyinfra@pve --comment "proxmox CLI automation"
pveum user token add pyinfra@pve proxmox-cli --privsep 1 --comment "proxmox CLI"

# note the API token value or regenerate it to save it to .env

# give permissions to the user and API token pair
pveum aclmod /vms --users 'pyinfra@pve' --tokens 'pyinfra@pve!proxmox-cli' -role ProxmoxCliGuestAdmin
pveum aclmod /storage/<storage name> --users 'pyinfra@pve' --tokens 'pyinfra@pve!proxmox-cli' -role ProxmoxCliGuestAdmin
pveum acl modify /storage/<storage name> --users 'pyinfra@pve' --tokens 'pyinfra@pve!proxmox-cli' --roles PVEAuditor
pveum acl modify /sdn/zones/localnetwork --users 'pyinfra@pve' --tokens 'pyinfra@pve!proxmox-cli' --roles PVESDNUser
```

**2. Fetch the node's CA certificate**, so the API's certificate can be verified:
```
scp root@my-proxmox-host:/etc/pve/pve-root-ca.pem ~/.config/proxmox/pve-root-ca.pem
```

**3. Create a `.env` file** for the PVE API and SSH login (readable by you only):
```
cat > .env <<EOF
PROXMOX_HOST=my-proxmox-host:8006
PROXMOX_CA_BUNDLE=~/.config/proxmox/pve-root-ca.pem
PROXMOX_USER=pyinfra@pve
PROXMOX_TOKEN_NAME=proxmox-cli
PROXMOX_TOKEN_VALUE=<API token value>
PROXMOX_SSH_PUBKEY=~/.ssh/my-ssh-key.pub
EOF
chmod 600 .env
```

**4. Start a CT definition with `ct init`**, look at the plan, apply it:
```
# writes alma.hcl (a minimal CT definition) and infra/deploy.py (a minimal pyinfra deploy) here
proxmox ct init --name alma

# edit alma.hcl: the values that depend on your node (template, storage, bridge) are marked CHANGE
$EDITOR alma.hcl

# check the file (no connection to the node), then see what would change (nothing is written)
proxmox ct validate alma.hcl
proxmox ct plan alma.hcl --output alma.plan

# create the CT from that plan
proxmox ct apply alma.plan

# or plan and apply in one go, and configure the inside of the CT with infra/deploy.py
proxmox ct apply alma.hcl --plan --configure infra
```

**5. Or write the definition yourself.** A fuller example, validated, planned and applied:
```
cat > /tmp/my-ct.hcl <<EOF

hostname      = "alma"
ostype        = "centos"
ostemplate    = "local:vztmpl/almalinux-10-default_20250930_amd64.tar.xz"
architecture  = "amd64"
unprivileged  = true
start_on_boot = true

description = <<-EOT
## Some AlmaLinux CT
EOT

features {
  nesting = true
}

cpu {
  cores = 1
}

memory {
  dedicated = 512
  swap      = 128
}

rootfs {
  storage       = "ct"
  size          = "8G"
  mount_options = ["discard", "lazytime", "noatime", "nosuid"]
}

mount_point "/srv" {
  storage       = "ct"
  size          = "1G"
  backup        = true
  mount_options = ["discard", "lazytime", "noatime", "nosuid"]
}

devices = ["/dev/net/tun"]

dns {
  domain = "infra.example.com"
}

network "net0" {
  name     = "eth0"
  bridge   = "vmbr0"
  firewall = true
  ip6      = "2001:db8::10/64"
  gateway6 = "2001:db8::2"
}

network "net1" {
  name     = "eth1"
  bridge   = "vmbr1"
  firewall = true
  ip       = "dhcp"
  ip6      = "dhcp"
}

firewall {
  enable = true
  radv   = false

  rule {
    type      = "in"
    action    = "ACCEPT"
    iface     = "net1"
    ipversion = 6
    proto     = "ipv6-icmp"
  }

  rule {
    type   = "in"
    action = "ACCEPT"
    iface  = "net1"
    macro  = "DNS"
  }

  rule {
    type      = "in"
    action    = "ACCEPT"
    iface     = "net0"
    ipversion = 6
    proto     = "udp"
    dest      = "2001:db8::10/128"
    dport     = 51820
  }

  rule {
    type   = "group"
    action = "http"
    iface  = "net1"
  }

  rule {
    type   = "in"
    action = "ACCEPT"
    iface  = "net1"
    macro  = "DNS"
  }

  rule {
    type   = "in"
    action = "ACCEPT"
    iface  = "net1"
    macro  = "DHCPv6"
  }
}

lxc {
  cgroup2 {
    # c 10:200 is /dev/net/tun; also deny mknod of block devices
    devices_allow = ["c 10:200 rwm"]
    devices_deny  = ["b *:* m"]
  }
}
EOF

# Validate the file (no connection to the node)
proxmox ct validate /tmp/my-ct.hcl

# Plan: compare with the node, change nothing; the plan goes into a file
proxmox ct plan /tmp/my-ct.hcl --output /tmp/my-ct.plan

# Apply the plan
proxmox ct apply /tmp/my-ct.plan
```

## CT and VM definitions via HCL2

See [tests/ct/minimal.hcl](tests/ct/minimal.hcl) for a minimal CT and [tests/vm/minimal.hcl](tests/vm/minimal.hcl)
for a minimal VM. A VM is named by `name` (a CT by `hostname`).

A file can start from other files with `includes = ["template.hcl"]` (paths relative to the
including file), like C's `#include`: the included files are read first and what the including
file sets wins. Attributes are replaced, blocks such as `cpu`, `memory` or `firewall` are merged
option by option, `network "net0"` / `mount_point "/srv"` blocks are merged by label, and firewall
rules are appended. Included files may be partial and may include others. A plan made from files
with includes also notices when an included file changes. An include is a path relative to the file that
names it, or an absolute path (nothing else is searched). Files are limited to 1 MiB and 10,000 list items and
map entries each, 16 levels of includes and 64 files per configuration; a file over a limit is an error. A
syntax error names the line and column, not the text. Details in [configs/ct.hcl](configs/ct.hcl).

See [configs/ct.hcl](configs/ct.hcl) (CTs) and [configs/vm.hcl](configs/vm.hcl) (VMs) for documentation of all
available options. Read them carefully.

See https://gitlab.com/thetre.dev/cli/proxmox/examples for more examples.

## CLI commands

```
proxmox [options] COMMAND [SUBCOMMAND] [arguments]
```

Options and arguments of a command may come in any order (`proxmox ct validate --json x.hcl` is
`proxmox ct validate x.hcl --json`), and the options of every command may stand anywhere before a `--`.

Standard output carries only a command's result: the plan, the JSON of `validate --json`, the
versions, or a binary plan with `plan --output -`. Everything else (progress, questions, warnings,
script output) goes to standard error, so `proxmox ct apply plan.bin > log.txt` does not capture
the progress; use `2>&1`.

### Options of every command

| Option | Short | |
| --- | --- | --- |
| `--help` | `-h` | show the help of the command (every command and subcommand has it) |
| `--verbose` | `-v` | also show every API call and SSH command (secrets hidden), the SSH library's log of how a login went, and at the end of a command one line with its API requests, the changes among them, the time in the API and the time spent waiting for tasks |
| `--quiet` | `-q` | only warnings and errors, and the result |
| `--debug` | | like `-v`, and where an error was raised; an unexpected error shows its traceback |
| `--log-file PATH` | | also write everything, with timestamps, to that file: a record of what was done to the node |
| `--yes` | `-y` | answer yes to every yes/no question (is this the CT you mean? start the CT? run the `boot` scripts without internet?) |
| `--force` | `-f` | never ask for confirmation, whatever the command (for `ct destroy` also not for the ID to type); implies `--yes` |

The short options combine: `-fy`, `-yf`, `-fv`.

Exit status: 0 success, 1 an error (`error: ...`; a file that cannot be read or written is named in it, and a
closed pipe such as `proxmox ct show ID | head` exits 1 quietly), 2 an internal error (a bug: `internal error: ...`;
`--debug` shows the details) or a usage error, 130 interrupted (Ctrl-C; an interrupted apply says
which steps ran). SIGTERM and SIGHUP (a cancelled CI job, a closed terminal) are handled like Ctrl-C,
so the same cleanup runs and nothing is left mounted; the status is 143 for SIGTERM, 129 for SIGHUP.

### Tool and PVE

```
# Print the version of this tool (as in pyproject.toml).
proxmox version

# Print the currently running PVE version.
proxmox pve version

# Check the setup (.env / environment, PVE API, SSH agent, SSH login). Changes nothing.
proxmox check

# The same against the developer's lab VM (the end-to-end tests' VM; needs QEMU and KVM).
proxmox check --prepare-e2e
# ... without KVM, emulated and much slower (same as `pytest --software`).
proxmox check --prepare-e2e --software

# Show the manual: the command line, the container or the VM definition, or all three (`doc` is the same command).
proxmox man
proxmox man cli
proxmox man ct
proxmox man vm
```

`proxmox check` reports one line per step and exits with 1 if one failed:

```
  [ok] environment: API login root@pam!proxmox-cli for pve.example.invalid
  [ok] pve api: Proxmox VE 9.0.1, node(s): pve
  [ok] ssh agent: holds the key of /home/me/.ssh/id_ed25519.pub and signs with it
  [ok] ssh login: root@pve.example.invalid:22 answered "hello from proxmox-cli"
  [ok] lxc: raw LXC options are written over SSH as root@pve.example.invalid
  [ok] node: pct: found; needed by bootstrap and `ct configure --via pct`
  [unchecked] node: systemd-nspawn: not found on the node; needed by `chroot` bootstrap scripts (package systemd-container)
  [hint] kvm: /dev/kvm is not usable (no KVM on this machine, or no permission to use it): QEMU runs without acceleration, which is much slower
```

Every step runs, whatever failed before (only a step that needs a failed one is `unchecked`). The
failed ones are listed again at the end, and the exit status is 0 if none failed, else 1.

`unchecked` means a step could not be tried (no `PROXMOX_SSH_PUBKEY`, no SSH agent) or is optional.
`hint` (light blue) is a remark, not an error: the KVM step reports `hint` when `/dev/kvm` cannot be used, and the exit status stays 0.
Only the PVE API is read and only `echo`, `id` and `command -v` run on the node.

`proxmox check --prepare-e2e` checks the lab VM of the end-to-end tests instead of the node in `.env`. It boots the VM
with QEMU (`snapshot=on`, so the image is never written), waits until its API and SSH answer, runs the checks with the
`PROXMOX_E2E_*` settings (`PROXMOX_E2E_TOKEN_VALUE` is required; `PROXMOX_E2E_IMAGE` names the image, default
`/var/lib/pve-lab/pve.qcow2`), and shuts the VM down cleanly afterwards. It needs `qemu-system-x86_64` and `/dev/kvm`.
The lab's SSH host key is not checked: it changes on every boot, so the check neither reads nor saves `known_hosts`
for that login. Without KVM the VM cannot be started, unless `--software` runs it emulated (`-accel tcg -cpu max`, with
the longer timeouts of `pytest --software`, one virtual CPU per CPU of this machine (2 to 8), and QEMU quits at the end
instead of shutting the guest down, which takes minutes emulated and loses nothing with `snapshot=on`); `--software`
alone does nothing. If the VM does not power off, the command prints how to kill it and exits with 1.

### Manual page

`proxmox man` opens the manual with `man -l`. The pages are part of the installation and need no `MANPATH`
setup. There are three:

- `proxmox man cli` (`proxmox(1)`): every command and option, the environment variables, the files and the
  exit status;
- `proxmox man ct` (`proxmox.ct(1)`): every option of a container definition (`configs/ct.hcl`);
- `proxmox man vm` (`proxmox.vm(1)`): every option of a virtual machine definition (`configs/vm.hcl`).

`proxmox man` without a page shows all three in one page. `doc` is the same command as `man`.

To read them with a plain `man proxmox` (or `man proxmox.ct`, `man proxmox.vm`), install them:

```
# For you: into ~/.local/share/man (or $XDG_DATA_HOME/man), if `man` searches it.
proxmox man install          # always all three: proxmox.1, proxmox.ct.1 and proxmox.vm.1

# For everyone: into /usr/local/share/man.
sudo proxmox man install
```

`proxmox man install --path PATH` installs the three pages there instead. A directory gets them under
their own names (it is made if missing); a path that ends in a section, like `~/test/proxmox-test.1`, gives
the first page that name and the others follow it (`proxmox-test.ct.1`, `proxmox-test.vm.1`). A section other
than `1` or a name other than `proxmox` is used as you gave it, with a warning.

`manpath` says where `man` looks. If `man` searches no directory
below your home directory (and making the directory does not change that), the command stops with
an error that tells you to run it as root.

The pages are generated from the command line definition and `configs/*.hcl`, so they always match
the tool. When you change either in a checkout, regenerate them with `gen/genman.sh` in the repository root
(a POSIX sh script that runs `uv run python -m proxmox.manpage` and rewrites `src/proxmox/data/proxmox.1`,
`proxmox.ct.1` and `proxmox.vm.1`). Commit the result; a test fails if a page is stale.

### Documentation website

The website (a static site made with [zensical](https://zensical.org)) is built from `docs/src`, which is
generated from `docs/reference` (one page per module of `src/proxmox`), this README and the manual page.
Generate the site (`gen/gendocs.sh` also regenerates the sources; a build is always a clean build):

```
$ uv run --group docs zensical build --clean
```

The site has a `Docs` tab (home, manual, API reference), a `Definitions` tab (a page for each of
`configs/ct.hcl` and `configs/vm.hcl` and for the examples `tests/*/*.hcl`: the file as it is in a code block,
with a link to download it) and a `Code Coverage` tab with the HTML report of the last `uv run pytest` (copied by
`gen/gendocs.sh`; without a report the tab is empty and the build warns).
The header links to the repository and shows the version of the checkout (`git describe --tags`; `gen/gendocs.sh`
fetches the tags first).

and serve it:

```
$ uv run --group docs zensical serve
```

After a change of the code, the command line or `configs/*.hcl`, run `gen/genall.sh` in the repository root:
it runs `gen/genman.sh` (the pages), `gen/genman-install.sh` (copies them to `docs/man/man1` with
`proxmox man install --path docs/man/man1`), `gen/genman-readme.sh` (`docs/man/man1/README.md`, the command
line page as markdown) and `gen/gendocs.sh` (`docs/reference`, then `docs/src`). Commit the result; tests fail
if something is stale.

### Containers: init

```
# Create web.hcl (a minimal CT definition) and infra/deploy.py (a minimal pyinfra deploy) in the
# current directory, or in DIR.
proxmox ct init --name web
proxmox ct init -n web ~/work/web
```

`web.hcl` validates as it is; the values that depend on your node (the template, the storage, the
bridge) are marked `CHANGE`. Nothing is overwritten: an existing `web.hcl` is an error, and an
existing `infra/deploy.py` is kept (several CTs may share one `infra` directory). Then:

```
proxmox ct validate web.hcl
proxmox ct apply web.hcl --plan --configure infra
```

### Containers: list, show, import

```
# The containers of the node: ID, name, status, node (to look up an ID for `-i`). `-j` prints JSON.
# Virtual machines are not listed.
proxmox ct list

# The live configuration of a CT as an HCL2 definition, on standard output. The CT is given by its
# ID or its exact name (a number from 100 up is an ID).
proxmox ct show 100
proxmox ct show alma

# The same, written to a file (default: HOSTNAME.hcl in the current directory; `-o` picks another).
# An existing file is never overwritten. Use it to take over a CT that was made by hand.
proxmox ct import 100
proxmox ct import alma -o ~/work/alma.hcl

# Leave out what makes the CT unique (`-u`), as the "unique" option does when you restore a CT in the
# web UI; write the options that have their Proxmox default too (`-d`). Both work with `show` and
# `import`, together (`-ud`, `--unique --with-defaults`) and in any order.
proxmox ct show 100 --unique
proxmox ct import 100 --with-defaults
proxmox ct import 100 -u -d
```

`show` and `import` are the reverse of `ct plan`: planning the written file against the same CT finds
nothing to change. They only read the node. The file holds the CT's `vmid`, `hostname` and what the
node reports, including what the node generated: each network's MAC address (`mac_address`) and the
volume of the root file system and of every mount point (`volume` and `size`).

- `--unique` (`-u`) leaves that out: no MAC addresses, and `storage` and `size` (a new volume) instead
  of the volume that exists. Use it to make a copy of a CT: an applied file creates a new CT with its
  own MAC addresses and disks instead of pointing at the old CT's.
- Values equal to the Proxmox default are left out (the file is the whole truth, so a missing option
  means the default). `--with-defaults` (`-d`) writes every option that has a default, also those the
  node does not report.

A description of several lines is written as a `<<-EOT` heredoc. Where a heredoc would not read back
unchanged (the text has `"` or `\`, ends with a newline, or every line is indented), it is written as a
quoted string with `\n` instead.

Not in the file, because the node does not report it: `ostemplate`, `password`, `ssh_public_keys` (a new
CT from the file needs them), and `bootstrap`.

Raw `lxc` options are read over SSH and need `PROXMOX_SSH_PUBKEY`; the firewall needs the `VM.Audit`
privilege. Without either, a warning says that part is missing. A text that HCL2 cannot write literally
(one containing `%{`) is left out, named in a warning and in a comment at the top of the file.

### Containers: validate, plan, apply

```
# Parse and validate `<config file>` (HCL2). Does not talk to PVE. Nothing is printed but "is valid".
proxmox ct validate <config file>

# The same, and print the configuration as JSON (`-j`). The root password, every value of
# `bootstrap { variables }` and anything else named like a secret (`password`, `token`, `secret`,
# `credential`, `private_key`, `api_key`, ...) is shown as (sensitive), unless you add --show-sensitive.
proxmox ct validate <config file> --json

# Read `<config file>` and check it against the PVE API. Print the diff. Always a dry run: it only
# reads. Exit status 1 if a check failed. The CT is found by `vmid`, else by `hostname` (you are asked
# whether an existing CT with that name is the one meant: `--yes` answers; set `vmid` to name it).
proxmox ct plan <config file>

# The CT with this ID (`-i`), whatever `vmid` and `hostname` of the file say.
proxmox ct plan <config file> --id <id>

# Store the plan in a diff file (`-o`) instead of printing it. `-` writes the binary plan to standard
# output. A plan that cannot be applied (a failed check) is printed instead and not stored.
proxmox ct plan <config file> --output <diff file>

# Also DESTROY the disk of every mount point the configuration removes (otherwise Proxmox keeps it
# as an unused disk of the CT).
proxmox ct plan <config file> --destroy-removed-disks --output <diff file>

# Apply a diff file (`-` reads it from standard input). Like `git push`, it does nothing if the node
# changed since the plan was made. Waits for Proxmox tasks, stops at the first failing step and then
# checks that the CT matches the configuration. The plan must be signed with this machine's plan key
# (see "Diff files" below). Respects `boot` of the config file.
proxmox ct apply <diff file>
proxmox ct plan <config file> --output - | proxmox ct apply -

# Plan a config file and apply that plan right away, nothing written to disk: the same as the pipe
# above. All options of `ct apply` work, except --trust-plan (it belongs to a diff file); --replan only resumes a failed bootstrap here (see below).
proxmox ct apply <config file> --plan

# If the ID of a new CT is used by the time of the apply (the `vmid` of the file, or the one the node
# handed out when the plan had none), you are asked for another one:
#   CT ID 205 is already in use. Use ID: [108]
# 108 is what the node says is free; Enter takes it, a number is used instead. `--yes` and `--force`
# take it without asking; without a terminal and without `--yes` it is an error.
#
# If the apply leaves something over, the configuration file is planned once more from the path the
# diff file stored. When that file is not there (the diff file was made elsewhere), nothing is searched
# for it: the apply says so and asks you to give the path with
# `proxmox ct apply <path to the configuration file> --plan` (in CI, put the path in the job).

# Apply a plan that is not signed with this machine's plan key (one stored on another machine). Only
# for diff files you trust.
proxmox ct apply <diff file> --trust-plan

# Apply even though the node changed: the stored configuration is planned again against the node as it
# is now and that plan is applied (like `git push -f`). Never creates a CT over an ID that is already
# in use. The new plan is shown first and you are asked to confirm it (`--yes` answers yes, `--force`
# does not ask at all).
#
# --replan also resumes a bootstrap that failed (CT already exists): it looks for the snapshot that was
# kept before the script that failed (`bootstrap script N/M`, `bootstrap boot script N/M`), asks (not
# with `--force`) and runs the scripts from that one on; the ones before it are not run again, and the
# snapshots of the failed run are removed when the resume worked. This needs the failed run to have used
# snapshots (the default): with `--snapshots off` nothing says where it stopped, use `--bootstrap`.
# `--bootstrap` always runs every script.
proxmox ct apply <diff file> --replan
proxmox ct apply <config file> --plan --replan   # the CT exists: just resume the failed bootstrap

# Apply only parts of the diff file (existing CTs only; a new CT can only be created fully). Every layer
# can be picked: a whole block, an option, an item of a block, an option of an item. Several selectors
# are separated by commas or given as repeated --hcl.
proxmox ct apply <diff file> --hcl network                                   # the whole network block
proxmox ct apply <diff file> --hcl rootfs.size                               # a resize of the root disk
proxmox ct apply <diff file> --hcl network.eth0.bridge,network.eth0.ip6      # two options of one NIC
# Selectors name what the plan lists: `memory.swap`, `network[net0].bridge`, `mount_point[/srv].size`,
# `firewall.rule[2]`. An item of `network`, `mount_point` or `device` is picked by its HCL label (`net0`)
# or, for a NIC, by its `name` (`eth0`); a name two items share is an error. Labels with dots go in
# brackets: `network[eth0.100]`. A removed item is picked like any other (`network.net2`). Firewall rules
# are positional (`firewall.rule[3]` needs the rules before it to be picked too).
# The check for a changed node still covers the whole diff file. With --hcl, only the checks of the
# picked parts must pass, no second plan/apply round follows, and the changes left out are listed
# afterwards ("Not applied (not selected by --hcl ...)"); that is not an error. A selector that picks no
# change of the diff file is an error, and so is a picked change that is still different afterwards.
# `ct apply <config file> --plan --hcl ...` works the same.

# Give an option a value for this apply (`PATH=VALUE`, existing CTs only). The diff file is not changed. An
# assigned option is also a selector: only the picked parts are applied, and the other changes are listed as
# not applied. Values are typed by the option: text (quotes around it are removed), true/false, whole numbers,
# numbers, lists and maps (JSON; a bare value for a list is a list of one). A value with a comma is quoted.
# A quote starts a quoted part only where a value or a label starts (after `=`, `[` or `,`); an apostrophe inside a
# word is an ordinary character, so `description=it's fine` and `mount_point[/srv/it's].size` work as they are.
proxmox ct apply <diff file> --hcl hostname=web,network.net0.bridge='testbridge'
proxmox ct apply <diff file> --hcl "description='lab, e2e'"
proxmox ct apply <diff file> --hcl 'tags=["e2e","lab"]',memory.dedicated=1024
# An assignment is checked like the file would be: an invalid value stops before anything is written, and a
# bridge the node lacks fails its check. The assignable paths are the top-level options, the block options
# (memory.dedicated, rootfs.size, dns.domain, ...), the options of a network, mount point or device by its
# label (network.net0.bridge, network.eth1.bridge, mount_point[/srv].size), and firewall options
# (firewall.policy_in=DROP, firewall.alias.lan.cidr=10.0.0.0/8, firewall.ipset.trusted.comment=...). Not
# assignable: the vmid, a password (set `password_env` or `password_file` in the file), raw `lxc` options,
# bootstrap scripts, firewall rules and entries: those change the file.

# Boot the CT afterwards (`-b`), whatever `boot` in the config file says.
proxmox ct apply <diff file> --boot

# Run the `bootstrap` block of the config file even though the CT already exists (by default it only
# runs for a CT that this apply created); a running CT is shut down for the `chroot` scripts.
# See "Bootstrapping a new CT".
proxmox ct apply <diff file> --bootstrap

# Run the `boot` bootstrap scripts only once the CT can reach the internet (ping; `-I`), or without
# checking (`--no-bootstrap-internet`, `-N`), whatever `bootstrap { internet { check } }` says. If the
# CT cannot, you are asked whether to run them anyway (`--yes`: yes). The two cannot be combined.
proxmox ct apply <diff file> --bootstrap-internet
proxmox ct apply <diff file> --no-bootstrap-internet

# Options combine, in any order: boot, bootstrap, and the internet check.
proxmox ct apply <diff file> --bootstrap --bootstrap-internet --boot
proxmox ct apply <diff file> -bI --bootstrap

# Destroy the CT that `<config file>` describes (found by `vmid`, else `hostname`; only those are
# read). Needs no diff file. A running CT is stopped first: after the ID is confirmed you are asked
# whether to shut it down (`y` or Enter; `--yes` does this too) or stop it forcefully (type `stop`).
# Its disks that its config references are always destroyed, so the data is gone. Like the web UI's
# dialog you must type the CT's ID to confirm (`--force` skips that, and so does `--id`, which already is the typed ID; `--yes` only answers the
# "is this the CT you mean?" question). `--prune` also purges the CT from job configurations
# (backup, replication, HA) and destroys the unreferenced disks it owns.
proxmox ct destroy <config file> [--prune]

# Name the CT instead of reading a config file: by ID (`-i`) or by exact hostname (`-h`; the two
# exclude each other, and the file is not read). `-h <hostname>` is `--hostname <hostname>`; a bare
# `-h` is help, as everywhere.
proxmox ct destroy --id <id> [--prune]
proxmox ct destroy --hostname <hostname> [--prune]
proxmox ct destroy -h <hostname> [--prune]
```

### Containers: power commands

```
# Power commands for the CT with the given ID. Each waits until the CT is in the state asked for, and
# succeeds without doing anything if it already is. `shutdown` is clean (the CT's init shuts down),
# `stop` is immediate (like pulling the plug), `restart` is a clean reboot of a running CT.
proxmox ct start <id>
proxmox ct shutdown <id> [--timeout <seconds>]
proxmox ct stop <id>
proxmox ct restart <id> [--timeout <seconds>]

# Proxmox gives a clean shutdown (also the one before a restart's boot) 60 seconds; a CT that has not
# stopped by then makes the command fail, and it keeps running (nothing is killed). `--timeout` gives
# a slow CT more time, e.g. one that is still booting.
proxmox ct shutdown <id> --timeout 300
```

### Containers: configure the inside with pyinfra

```
# Configure the inside of a CT with pyinfra (see "Configuring the inside of a CT with pyinfra"
# below) on `<infra dir>/deploy.py`. The CT is the one the config file names. Waits until the CT is
# running and online (a stopped CT is started only if you agree, or with `--boot`; `--yes` agrees),
# then runs pyinfra over SSH to the CT, or with `pct exec` on its node if no SSH server answers in
# the CT (`--via auto`, the default). Everything after `--` goes to pyinfra unchanged. The exit
# status is pyinfra's.
proxmox ct configure <config file> --infra <infra dir> [-- <pyinfra args>]

# Boot a stopped CT first (`-b`), and check internet access against another host than google.com (`-p`).
proxmox ct configure <config file> --infra <infra dir> --boot --ping <fqdn>
proxmox ct configure <config file> -i <infra dir> -bp <fqdn>

# Other options: --via auto|ssh|pct, --address <host>, --ssh-user <user>, --ssh-port <port>,
# --wait-timeout <seconds>, --accept-new-host-key (see "Configuring the inside of a CT with pyinfra").

# Apply a plan and then configure the CT: it is booted afterwards (like `--boot`), then configured
# as `ct configure` does with its default options. The CT is the one that was applied, also a new
# one. The infra dir is checked before anything is applied; nothing is configured if the apply
# did not succeed. The exit status is pyinfra's. For a CT this apply created, add --accept-new-host-key
# (its SSH host key is new; see "Configuring the inside of a CT with pyinfra").
proxmox ct apply <diff file> --configure <infra dir>
proxmox ct apply <diff file> -i <infra dir> --ping <fqdn>
proxmox ct apply <diff file> -i <infra dir> -b -p <fqdn>
```

### Short options

| Command | Options |
| --- | --- |
| every command | `-v` verbose, `-q` quiet, `-y` yes, `-f` force |
| `ct init` | `-n` name |
| `ct list` | `-j` json |
| `ct show` | `-u` unique, `-d` with-defaults |
| `ct import` | `-o` output, `-u` unique, `-d` with-defaults |
| `ct validate` | `-j` json |
| `ct plan` | `-i` id, `-o` output |
| `ct diff` | `-l` live (also `--online`) |
| `ct apply` | `-b` boot, `-I` bootstrap-internet, `-N` no-bootstrap-internet, `-i` configure, `-p` ping |
| `ct configure` | `-i` infra, `-b` boot, `-p` ping |
| `ct snapshot` | `-n` name, `-m` description |
| `ct rollback` | `-s` snapshot |
| `ct destroy` | `-i` id, `-h` hostname (a bare `-h` is still help) |
| `vm init` | `-n` name |
| `vm list` | `-j` json |
| `vm show` | `-u` unique, `-d` with-defaults |
| `vm import` | `-o` output, `-u` unique, `-d` with-defaults |
| `vm validate` | `-j` json |
| `vm plan` | `-i` id, `-o` output |
| `vm diff` | `-l` live (also `--online`) |
| `vm apply` | `-b` boot |
| `vm snapshot` | `-n` name, `-m` description |
| `vm rollback` | `-s` snapshot |
| `vm destroy` | `-i` id |

## Diff files

A diff file (`ct plan --output`) is executable data: applying it changes the node and can run the bootstrap
scripts as root on it. So:

- A diff file is signed (HMAC-SHA256) with this machine's plan key, `~/.config/proxmox/plan.key`
  (`$XDG_CONFIG_HOME/proxmox/plan.key`). The key is made on the first `--output`: 32 random bytes,
  readable by you only; nothing to type. `ct apply <diff file>` refuses a diff file that was changed
  after it was stored or that was signed with another key. To apply a plan on another machine (or
  in CI), copy the key there with mode 600, or pass `--trust-plan` for a file you trust.
- Signed or not, a loaded plan is checked: its stored configuration must be valid and must be what
  its desired state was made from (that is what `--replan` plans again from, and where the bootstrap
  scripts come from), and every step must be one of the API calls this tool makes, on this CT, carrying
  only parameter names this tool sets. The values come from the stored configuration, which is validated;
  the steps are not checked against the Proxmox API's value rules when a plan is loaded. At apply time the plan's node must be a node of the cluster, and the stored
  steps must be exactly the steps that planning the stored configuration against the node gives: a
  diff file whose steps were edited (also with `--trust-plan`) is refused, since what you read in the
  plan would not be what is applied.
- A diff file says which kind of guest it is about (a CT); `ct apply` and `ct diff` refuse one about
  anything else.
- **Policy: a diff file is applied by the version of this tool that made it.** There is no migration:
  a diff file is a short-lived artifact. A diff file of an older version, or one whose plan format or
  configuration options differ from this version's, is refused with "make the plan again": run
  `ct plan --output` again. A diff file of a newer version is refused with "upgrade this tool". CI that
  plans and applies on different images must use the same version for both.
- A diff file older than 24 hours is asked about before `ct apply` applies it (the node may have changed
  in ways the plan does not show). `--yes` (or `--force`) answers yes; without a terminal and without
  `--yes` the apply is an error. A plan made by the same command (`ct apply <config file> --plan`) is new.
- A diff file is at most 8 MiB, and it is written readable by you only. It contains the root
  password if the configuration sets `password`; `password_env` and `password_file` (see
  `configs/ct.hcl`) keep the password out of the plan: it is read when the plan is applied.
- The plan shows the bootstrap scripts it would run (first line, size and SHA-256 of each).

To review a diff file before you apply it, print it again with `ct diff`. It says when the file was made and
how long ago (a diff file older than 24 hours is asked about by `ct apply`):

```
proxmox ct diff plan.bin           # the plan, as `ct plan` printed it; `-` reads standard input
proxmox ct diff plan.bin --trust-plan   # a file that is not signed with this machine's key

# Read the CT from the node (like `ct show`) and merge it with the diff file: the stored configuration
# planned against the CT as it is now. `--online` is the same as `--live`, `-l` the short form.
proxmox ct diff plan.bin --live

# Preview the parts `ct apply --hcl` would apply (the same selectors and PATH=VALUE assignments): the
# picked changes are printed, the rest is listed as not applied. Nothing is applied and the node is not read.
proxmox ct diff plan.bin --hcl memory,network.net0.bridge='testbridge'
```

With `--live`, what the diff file would change and the node already has is left out of the plan, and
what the CT got since (changes made online after the diff file was made) is in it. Two lines on standard
error name the paths that were left out and the ones that are new. It only reads the node, like `ct plan`.

Without `--live`, `ct diff` checks the signature and the stored plan like `ct apply` does, but it reads
nothing from the node and changes nothing: you see the state at the time the file was made, and
`ct apply` checks the node again. The exit status is 1 if a check of the plan failed, as for `ct plan`.

With `--hcl`, `ct diff` shows what `ct apply --hcl` would apply (the picked changes, and what they change in the
configuration when an assignment is given) and lists the rest as not applied. The checks are left to `ct apply`,
which runs them on the node. `--hcl` and `--live` are not used together, and a selector that picks no change is
an error, as for `ct apply`.

## Running a command in a CT

`ct exec` runs a command in a running CT, and `ct console` (an alias) opens a shell in it. The
terminal is handed to `ssh`, so shells, `top` and editors work as in any SSH session; the exit status is
the command's, so 1, 2 or 130 may come from the command rather than from the tool. Everything after `--` is the
command.

```
proxmox ct exec 100 -- ls -l /etc       # by ID
proxmox ct exec alma -- systemctl status sshd   # by name
proxmox ct console alma                 # a shell
proxmox ct exec alma --via pct -- id    # pct exec on the node, through SSH to the node
```

The CT is reached as `ct configure` does (`--via auto|ssh|pct`, default `auto`): `ssh` goes to an address
of the CT (`--address`, `--ssh-user`, `--ssh-port` and `--wait-timeout` as for `ct configure`), `pct` uses
`pct exec` (`pct enter` for a shell) on the node through SSH to the node (`PROXMOX_SSH_PUBKEY`; the agent key
only, and the node must be in `known_hosts`; a login that reaches another node than the CT's is refused
before anything runs), and `auto` takes `ssh` if an SSH server answers in the CT, else `pct`. It never starts
the CT. Without `--address`, the static addresses of the CT's own configuration (`ip=` of its `netN` lines)
are tried first, then the internal addresses the CT reports about itself, since a root in the CT can add
addresses. pyinfra is told not to offer the private key files in `~/.ssh` (`ssh_look_for_keys`): only the SSH
agent supplies keys, for the CT and for the node.

Over `ssh`, the CT's host key must already be in `~/.ssh/known_hosts` (`ssh_strict_host_key_checking=yes`):
an unknown key is refused, and an address is only a place to connect to, not a trusted name. For a
CT that was just created and has never been logged in to, `--accept-new-host-key` (with `ct configure` or
`ct apply --configure`) accepts a key the CT has not shown before and saves it. Without it, a fresh CT
needs its key put into `known_hosts` first (for example with `ssh-keyscan`, after checking the key).

## Snapshots

Every command that changes a CT takes a snapshot of it first: each step of `ct apply` (not the creation
of a new CT, which has nothing to snapshot yet, so the first snapshot comes directly after it), the
each bootstrap script (described as "before bootstrap script 3/10"), booting, a pyinfra run of `ct configure`, and `ct start|shutdown|stop|restart` (not when
the CT is in the wanted state already). By default every change has its own snapshot, removed again as soon
as the change succeeded, so the snapshots are never nested:

```
snapshot, change 1, remove snapshot, snapshot, change 2, remove snapshot, snapshot, change 3, remove snapshot
```

If a change fails, its snapshot is kept and named, with the command that goes back to it. If a change worked
but its snapshot cannot be removed, that is a warning (with the name), not a failed step: the apply goes on and
the snapshot stays for you to remove. A snapshot that was being made when the run was interrupted, or whose task
did not end in time, is named as well, since it may exist. Before the first snapshot of a step that updates the
configuration, the apply checks that nobody else changed the CT's configuration since it began (Proxmox's own
configuration digest); if somebody did, it stops without changing anything. With `--snapshots nested`
(only ever on your explicit request) the snapshots of the changes are kept one on top of the other and all
removed after the last change succeeded; after a failure all stay:

```
snapshot, change 1, snapshot, change 2, snapshot, change 3, remove all snapshots of this run
```

A failed look at a Proxmox task (no answer, a server error) is repeated, up to five looks in a row; if the
looks keep failing, or the task does not end within its time limit, the message says the task may still be
running on the node (look at the CT before you apply again).

A guest that is locked while a change is made (a backup, or a snapshot of another run) refuses the change. The
apply waits for the lock to go, for up to 10 minutes, then makes the change again (up to three times). Proxmox
refuses such a call before it does anything, so repeating it changes nothing twice. If the lock stays, the apply
stops and says which lock it is (`backup`, ...); what the apply did before that is kept as it is.

A CT that is mounted for a `chroot` script is locked and cannot be snapshotted, so with snapshots each
chroot script gets its own mount, inside its snapshot (without them the CT is mounted once for all scripts).
Only snapshots this run made are removed, never one that was there before. `--snapshots off` takes none
(for storage that cannot snapshot, bind mounts or a CT that must not have any). `ct destroy` takes none
(the snapshots go with the CT), and a step that destroys the disk of a removed mount point runs without
one, as the snapshot would keep the disk. With `--snapshots nested` that step can fail while the earlier snapshots
still hold the disk.

```
proxmox ct snapshot alma                      # a snapshot of your own, named proxmox-DATE-TIME-RANDOM-1 (UTC)
proxmox ct snapshot 100 -n before-upgrade -m "before the dist upgrade"
proxmox ct rollback alma                      # back to the newest snapshot (asks, with its description and age; --yes answers yes)
proxmox ct rollback 100 -s before-upgrade
proxmox ct apply plan.bin --snapshots nested   # keep the snapshots until everything succeeded
proxmox ct apply plan.bin --snapshots off
```

## Bootstrapping a new CT

A `bootstrap` block holds shell scripts that run once, when `proxmox ct apply` has
created a CT (cloud-init-like, without any state):

```hcl
bootstrap {
  chroot = [<<-EOT
    dnf -y install epel-release
    EOT
  ]
  boot = [<<-EOT
    systemctl enable --now chronyd
    EOT
  ]
}
```

It is the last step of `ct apply`, after the CT is applied (and planned and applied again if
something was left):

1. `chroot`: the CT is stopped (shut down first if it runs), its volumes are mounted with
   `pct mount`, and each script runs on the PVE host in that root file system with
   `systemd-nspawn` (not booted), as `sh -e`. The volumes are unmounted afterwards, also after a
   failed script. If the unmount fails, the apply stops with an error that says to run
   `pct unmount` (the CT stays mounted and locked); after a failed script the unmount failure is
   logged and the script's error is the one reported.
2. The CT is started, whatever `boot` says.
3. `boot`: `pct exec` is tried until it gets in (up to 2 minutes; the CT's address is not
   checked), then `Bootstrapping CT ... ` is printed and each script runs inside the CT as `sh -e`.
   Internet access is not checked either, unless you ask for it (see below).

A failing script stops the apply with an error, and so does a script that runs longer than
`timeout` seconds (`bootstrap { timeout = 1800 }`, the default). The node stops such a script itself
(`timeout`, then KILL 10 seconds later), so nothing is left running there. A `boot` script is run by
`pct exec`, and stopping that on the node does not necessarily stop the processes it started inside the CT. The scripts run on the node over the SSH login of `PROXMOX_SSH_PUBKEY` (as root), and
`systemd-container` has to be installed there. The block runs only for a CT that the apply
created, never for an existing one, unless you pass `--bootstrap`.

- Each script is sent to `sh` on its standard input, never as a command-line argument (which every
  user of the node could read with `ps`). A command in a script that reads standard input gets
  end-of-file.
- Script output is shown line by line while the script runs.
- For an unprivileged CT, `systemd-nspawn` gets the CT's ID range, without changing any owner:
  `--private-users=100000:65536`, or the range of the CT's own `lxc.idmap` lines if it has them
  (they must map users and groups from 0 to one contiguous range; anything else is refused).
- The plan lists every script (its first line, its number of lines and its SHA-256), and the same
  list is printed again right before the scripts run.

The block is not part of the CT's configuration and is never compared with the node.

### Adding scripts from included files

`chroot` and `boot` are replaced by the including file, as every list is. To add scripts to the ones of an
included template instead, use `chroot_prepend` and `chroot_append` (and `boot_prepend` and `boot_append`):
the scripts of every file are added up in the order the files are read, and they run as the prepended
ones, then the list, then the appended ones.

```hcl
# base.hcl: a template for every CT
bootstrap {
  chroot_prepend = ["dnf -y update"]
  chroot         = ["dnf -y install chrony"]
}

# web.hcl
includes = ["base.hcl"]
hostname = "web"
bootstrap {
  chroot_append = ["dnf -y install nginx"]  # runs after the template's scripts
  boot_append   = ["systemctl enable --now nginx"]
}
```

### Variables

Values a script needs go into `variables`; `{{ NAME }}` in a `chroot` or `boot` script is replaced by
the value before the script is sent to the shell:

```hcl
bootstrap {
  variables = {
    NTP_SERVER = "pool.ntp.org"
    SSH_PORT   = 22
  }
  boot = [
    <<-EOT
    echo "server {{ NTP_SERVER }} iburst" >> /etc/chrony.conf
    EOT
  ]
}
```

A multi-line value (a heredoc, say) can be read in one of YAML's multiline styles by an operator after the
name, as described on [yaml-multiline.info](https://yaml-multiline.info): `{{ NAME > }}` folds the lines onto
one, so a list of packages becomes a command line:

```hcl
bootstrap {
  variables = {
    PACKAGES = <<-EOT
    bash-completion
    net-tools
    vim
    EOT
  }
  chroot = ["dnf -y install {{ PACKAGES > }}"]   # dnf -y install bash-completion net-tools vim
}
```

| Operator | Reads the value as |
| --- | --- |
| `{{ NAME }}` | use the value as is |
| `{{ NAME \| }}` | literal block: line breaks stay |
| `{{ NAME > }}` | folded block: a line break becomes a space, a blank line a line break, lines that start with whitespace are not folded |
| `{{ NAME plain }}` | plain scalar: folded, whitespace around line breaks and at both ends goes |
| `{{ NAME ' }}` | single-quoted scalar: folded like plain, whitespace at both ends stays, `''` is a `'` |
| `{{ NAME " }}` | double-quoted scalar: folded like `'`, plus the escapes (`\n`, `\t`, `\\`, `\xNN`, `\uNNNN`, ...); a backslash at the end of a line joins it to the next without a space |

`|` and `>` take YAML's chomping indicator for the line breaks at the end: nothing (clip: one, if the
value ends with one), `-` (strip: none, `{{ NAME >- }}`) or `+` (keep: all), and an indentation indicator,
a digit 1-9 (`{{ NAME \|2- }}`, in either order with the sign), which removes that many leading spaces from
every line. The line breaks at the end are counted in the value as it is: an HCL heredoc has none at its end
(HCL drops the last one), a quoted string keeps what it has. A result with a NUL character, an unknown escape
or a bad header is an error, also in `ct validate`. `\{{ NAME > }}` is still the literal text.

`proxmox` does the replacing, so the variables live in Python only: the shell sees the finished
script, not variables or environment. Values (strings, numbers, booleans) are inserted as they are;
quote them in the script where the shell needs it. A `{{ NAME }}` without a variable is an error,
also in `ct validate`; write `\{{ NAME }}` for the literal text. The plan lists the variable names
(not the values).

> **Warning: a variable is shell code unless the script quotes it.** The value is pasted into the script
> text, so a value such as `x; rm -rf /`, `$(...)` or a backtick runs as shell commands when the placeholder
> is not inside quotes. The `{{ NAME | }}` style operators only control the layout of multi-line text; they
> do not quote anything. Write `"{{ NAME }}"` for a value that is a string, and never put a variable where the
> shell would split or expand it.

### Waiting for internet access before `boot`

Scripts that install packages need a working network. Ask for a check with a nested block:

```hcl
bootstrap {
  internet {
    check   = true          # default: false
    host    = "google.com"  # default: google.com
    timeout = 300           # seconds, default 300; 0 looks once
  }
  boot = [...]
}
```

Before the first `boot` script the CT has to ping `host` three times (run inside the CT with
`pct exec`, so the CT needs `ping`), retried every 2 seconds until `timeout`. If it still cannot,
you are asked whether to run the `boot` scripts anyway (default: no). `--yes` answers yes; without
a terminal and without `--yes` the apply stops with an error and no `boot` script runs
(`ct apply --bootstrap` runs them again later). On the command line, `--bootstrap-internet` or
`--no-bootstrap-internet` overrides `check`, and `--ping <fqdn>` overrides `host`. `chroot` scripts
are never checked: they run on the node, not in the CT's network.

## Virtual machines

```
proxmox vm init --name NAME [DIR]                    # NAME.hcl to start from (offline)
proxmox vm list [-j]                                 # the VMs of the node
proxmox vm show ID|NAME [-u] [-d]                    # the live VM as an HCL2 definition
proxmox vm import ID|NAME [-o FILE] [-u] [-d]        # the same, written to NAME.hcl
proxmox vm start|shutdown|stop|restart ID [--timeout SECONDS] [--snapshots off|atomic|nested]
proxmox vm snapshot ID|NAME [-n NAME] [-m TEXT]      # a snapshot of your own
proxmox vm rollback ID|NAME [-s NAME]                # back to a snapshot (the newest; asks)
proxmox vm validate <config file> [--json]           # offline
proxmox vm plan <config file> [-i ID] [-o DIFF_FILE] # dry run, or store the diff file
proxmox vm diff <diff file> [--live] [--trust-plan]  # show a stored diff file again
proxmox vm apply <diff file> [-b] [--replan] [--trust-plan] [--snapshots off|atomic|nested]
proxmox vm apply <config file> --plan                # plan and apply at once
proxmox vm destroy <config file> | --id ID | --hostname NAME [--prune]
```

These work like their `ct` counterparts (same plan, diff file, drift check, `--replan`, snapshots, destroy
confirmation), on the VM options of [configs/vm.hcl](configs/vm.hcl): identity, CPU, memory, boot order,
firmware (`bios`, `efi_disk`, `tpm`), the QEMU guest agent, disks (`disk "scsi0" { }`, a new volume, an existing
`volume`, or an image to `import_from`), network cards (`network "net0" { }`) and the firewall. A VM is found by
`--id`, else `vmid`, else `name`. Differences to a CT:

- A VM needs no SSH login: planning and applying use the API only.
- Disks may grow, never shrink or move. The contents of `efi_disk` and `tpm` cannot change after they were
  created; a plan that tries it fails its check.
- A removed `disk` is detached by Proxmox and stays as an unused disk of the VM (the plan warns about it).
- `vmid`, `node`, `pool` and `import_from` only matter when the VM is created.
- Snapshots are on by default (`atomic`). If a disk of the VM (or CT) is on a storage that cannot snapshot (an LVM
  or iSCSI storage, a raw disk on a directory, NFS or CIFS storage, a CT volume on those), the command warns and
  goes on without snapshots, as if `--snapshots off` was given.
- `vm show` / `vm import` work like the CT ones (`-u` leaves out MAC addresses and writes `storage` + `size`
  instead of the volume that exists; `-d` also writes options at their default). What the node does not
  report, the image a disk was imported from, is not in the file, so a new VM made from it needs a disk source.
  Planning what `vm show` printed finds no changes.
- `vm shutdown` and `vm restart` are clean: Proxmox uses the guest agent if the VM has it, else ACPI. A guest
  that ignores it is never killed: the command fails after `--timeout` (use `vm stop` to pull the plug).
- `vm init` writes only `NAME.hcl` (a Debian cloud image to import, the agent enabled).
- Not yet for VMs: `bootstrap`, `exec`, `configure`, `--hcl`, cloud-init, CD-ROM drives and PCI/USB devices
  (see the end of [configs/vm.hcl](configs/vm.hcl)). `ct init` has no `--type` any more (use `vm init`).

## What the configuration removes

For a CT that already exists, the HCL2 file is the whole truth: whatever it does not set is reset to
the Proxmox default (or removed) if the CT has it set to something else. That includes options,
options left out of a block (`ip6` of a `network`), and whole networks, mount points, devices,
firewall rules, aliases, IP sets and raw `lxc` rules. A removed mount point is detached, not
destroyed: its disk stays as an unused disk of the CT. Add `--destroy-removed-disks` when planning
to destroy that disk too (only that exact disk, and only after Proxmox has detached it; the data is
gone for good). The plan lists each as a change, so read it before applying. See `configs/ct.hcl` for
what is never reset.

## Configuration

The PVE API login is read from the environment or from a `.env` file in the working directory
(the file wins): `PROXMOX_HOST`, `PROXMOX_USER`, `PROXMOX_TOKEN_NAME`, `PROXMOX_TOKEN_VALUE`, and
optionally `PROXMOX_CA_BUNDLE`, `PROXMOX_SSL_FINGERPRINT` and `PROXMOX_VERIFY_SSL`.

- `PROXMOX_HOST` and `PROXMOX_TOKEN_VALUE` must come from the same place: both from `.env`, or both
  from the environment. Otherwise the command stops with an error, so that a `.env` file in a
  directory you happen to be in cannot send the token of your environment to a host of its own.
- `PROXMOX_VERIFY_SSL`, `PROXMOX_CA_BUNDLE` and `PROXMOX_SSL_FINGERPRINT` must come from the same
  place as `PROXMOX_TOKEN_VALUE` too: a `.env` file in the directory you happen to be in cannot turn
  off, or replace, the check of the certificate of the host your environment's token is sent to.
- A `.env` file that other users can read (or write) is warned about: `chmod 600 .env`.
- The node's certificate is verified. PVE signs it with its own CA: copy the node's
  `/etc/pve/pve-root-ca.pem` and set `PROXMOX_CA_BUNDLE` to that file.
- Or pin the certificate by its fingerprint, as Proxmox does for cluster joins and Proxmox Backup
  Server: `PROXMOX_SSL_FINGERPRINT` is the SHA-256 of the certificate the node serves (colons
  optional). On the node, `openssl x509 -noout -fingerprint -sha256 -in /etc/pve/local/pveproxy-ssl.pem`
  prints it. With only a fingerprint set, the fingerprint is
  the check and the CA chain is not verified.
- If both are set, both are checked: the chain must verify against `PROXMOX_CA_BUNDLE` and the
  certificate must match the fingerprint.
- `PROXMOX_VERIFY_SSL=false` turns the chain check off (a warning says so every time, unless a
  fingerprint is set); use it only as a last resort. It cannot be combined with `PROXMOX_CA_BUNDLE`.

Two things cannot be done with an API token, so they are read and written over SSH, with
proxmoxer's `ssh_paramiko` session:

- the raw `lxc { }` block of a CT definition (`lxc.*` lines such as `lxc.cgroup2.devices.allow`),
  which the API cannot set at all;
- device passthrough (`devices` and `device "<path>" { }`), which Proxmox only allows for the user
  `root@pam` itself ("configuring device passthrough is only allowed for root@pam"), never for an
  API token, even one of `root@pam`. The `devN` lines of the CT's config file are written instead.

| Variable | Description |
| --- | --- |
| `PROXMOX_SSH_PUBKEY` | Path to your public SSH key file. The matching private key must be in your SSH agent. Optional: without it the `lxc` block of an existing CT is left out of the comparison (the plan shows `[unchecked] lxc`). Needed to create a CT with raw rules or devices, and to change them. |
| `PROXMOX_SSH_USER` | SSH user, default `root`. |
| `PROXMOX_SSH_PORT` | SSH port, default `22`. |
| `PROXMOX_API_TIMEOUT` | Seconds the node may take to answer one API call, from 1 to 3600, default `60`. |

The node's host key must be in `~/.ssh/known_hosts`; unknown hosts are refused. Both kinds of
change only take effect after a reboot of a running CT; the output of `proxmox ct plan <config file>` notes
every change that needs one.

## Configuring the inside of a CT with pyinfra

`proxmox ct plan` and `proxmox ct apply` manage the CT itself through the PVE API. `proxmox ct configure` manages what
runs *inside* it (packages, files, services, users, ...) with [pyinfra](https://pyinfra.com). It
only works out which CT is meant and how to reach it, then runs the pyinfra CLI on your infra
directory. It only reads the PVE API, except that it can start a stopped CT: it asks first
(`--yes` answers yes, `--boot` starts it without asking; without a terminal and without either it stops with an error
instead of waiting).

```
proxmox ct configure testct.hcl --infra ~/myinfras/infra
proxmox ct configure testct.hcl -i ~/myinfras/infra --boot
proxmox ct configure testct.hcl -i ~/myinfras/infra -- --dry   # a pyinfra flag, passed through
```

### The infra directory

```
<infra dir>/            # pyinfra runs with this as its working directory
  deploy.py             # REQUIRED: the pyinfra deploy file
  ct.hcl                # optional: only its node is read
  inventories/host.py   # optional: a normal pyinfra inventory file
  group_data/ files/ templates/ config.py ...   # optional: whatever pyinfra uses
```

**Security:** `deploy.py` and `inventories/host.py` are arbitrary Python scripts that run on your machine (that is what pyinfra does; the inventory is also read once by an isolated `python -I` process to count its hosts). Only point `configure` at directories you trust. The PVE API credentials
(`PROXMOX_USER`, `PROXMOX_TOKEN_NAME`, `PROXMOX_TOKEN_VALUE`, `PROXMOX_CA_BUNDLE`, `PROXMOX_SSL_FINGERPRINT`, and any variable
named `PROXMOX_TOKEN*` or `*_TOKEN_VALUE`) are removed from pyinfra's environment; other variables
stay, so a deploy can read its own.

### Which CT, and waiting for it

The CT is the one the config file names: its `vmid`, else its `hostname` (exact match among CTs; several
matches are an error). If `<infra dir>/ct.hcl` exists and sets `node`, the CT must be on it.

Before anything else, `configure` waits until the CT is `running` and at least one of its network
interfaces has a usable address (IPv4 or IPv6; not link-local, not loopback). Only the CT's live
addresses count, as PVE reports them (`GET nodes/<node>/lxc/<vmid>/interfaces`, in any of the
formats PVE versions use); the CT's configuration is not read. A CT without any network interface
(besides `lo`) is ready as soon as it runs.

An address does not mean internet access. Once an address is there, the CT has to pass
`ping -c 3 google.com` (another host with `--ping <fqdn>`, example: `--ping google.de`), run inside the CT with `pct exec` on the node (so the CT needs `ping`, and
the SSH login to the node of `PROXMOX_SSH_PUBKEY` must be configured, as for raw LXC options). A
ping that fails or hangs (killed after 30 seconds) is not an error by itself: `configure` goes on
waiting, within `--wait-timeout`, and the last reason is part of the timeout error. Without that
SSH login the check is skipped, with a message. It polls every 2 seconds for up to `--wait-timeout`
seconds (default 10; `0` looks once). Reading the CT's interfaces needs the `VM.Audit` privilege.

When `configure` connects over SSH it prefers internal addresses: RFC 1918 (`10/8`, `172.16/12`,
`192.168/16`) and ULA (`fc00::/7`) addresses are probed first, again and again until one answers
on the SSH port or `--wait-timeout` is over. Only then, if exactly one interface has a public
address, that interface is tried for another `--wait-timeout` seconds. With several public
interfaces nothing says which one is meant, so none is tried. If nothing answers, `--via ssh`
is an error; `--via auto` falls back to `pct exec` through the node.

### Inventory and SSH

- If `inventories/host.py` defines at least one host, it is used as is (`--via`, `--address`,
  `--ssh-user` and `--ssh-port` are ignored). It may itself use `@pve_lxc/<node>/<vmid>` hosts (below).
- Otherwise an inventory with a single host is generated. How it reaches the CT depends on `--via`:
  - `ssh`: the host `<CT hostname>` (`ct-<id>` if the hostname contains `@` or `,`), connecting with
    pyinfra's SSH connector to `--address`, else the first usable live address (interfaces in
    natural order, `eth0` first; IPv4 before IPv6), as `--ssh-user` (default `root`) on `--ssh-port`
    (default `22`). Authentication is pyinfra's default SSH behaviour (SSH agent, default keys,
    `~/.ssh/config`); the CT must run an SSH server that accepts your key.
  - `pct`: the host `@pve_lxc/<node>/<vmid>`. pyinfra logs in to the **PVE node** over SSH and
    runs every command with `pct exec <vmid> -- sh -c '...'`; files go through a private temporary
    directory on the node (`mktemp -d`, removed afterwards) and `pct push` / `pct pull`. No SSH
    server and no network are needed in the CT.
  - `auto` (default): `ssh` to the first address of the CT on which an SSH server answers the SSH
    port (it must send its `SSH-` banner within 5 seconds; nothing is sent and no login is tried).
    Every address of every interface with one is tried in turn (`eth0` first, IPv4 before IPv6),
    and only if none answers, `pct` is the last resort. A CT without an address uses `pct` as well.
    What is tried is printed.

`pct` needs an SSH login to the node as root, the same one `proxmox ct plan` uses for raw LXC options:
`PROXMOX_SSH_PUBKEY` must be set (it says the login is configured; pyinfra itself authenticates with
the SSH agent / default keys), plus `PROXMOX_SSH_USER` (default `root`) and `PROXMOX_SSH_PORT`
(default `22`). The host is `PROXMOX_HOST`. Like `proxmox ct plan`, the node's host key must already be
in `~/.ssh/known_hosts` (`ssh_strict_host_key_checking=yes`). In a cluster the CT must be on the
node that `PROXMOX_HOST` points to: the login's node is read from `/etc/pve/local`, and a plan that needs
SSH (raw LXC options, or the bootstrap of a CT it creates) is refused before anything is changed when the
guest is on another node. Use the `PROXMOX_HOST` of that node.

### Data passed to the deploy

The inventory probe gives up after 60 seconds (an inventory that hangs is an error). The deploy itself has
no time limit: a hanging step waits until you stop it (Ctrl-C), which is what an interactive deploy needs.
The command is `python -m pyinfra <inventory> deploy.py --data pve_vmid=<id> --data pve_node=<node>
--data pve_hostname=<name> --data pve_address=<address> [--data ssh_*=...] <pyinfra args>`, so a
deploy can use:

| Key | Value |
| --- | --- |
| `host.data.pve_vmid` | the CT's ID |
| `host.data.pve_node` | the PVE node it runs on |
| `host.data.pve_hostname` | the CT's hostname on the cluster |
| `host.data.pve_address` | the address connected to; empty with your own inventory or `pct exec` |

The names, node, address and SSH values are always strings, even a CT named `123` or `true`: the tool passes
them JSON-encoded, because pyinfra parses `--data` values itself (numbers become `int`, so `pve_vmid` is an `int`;
`true` / `false` become `bool`). Values you pass with your own `--data` are parsed that way: use `str(...)` in
the deploy if you need a string from one of those.

### Passing flags to pyinfra

`configure` has no pyinfra flags of its own. Everything after the first `--` is appended unchanged
to the pyinfra command line, e.g. `-- --dry`, `-- -vv --limit web`, `-- --yes`.

pyinfra runs as a subprocess (from the same virtualenv) and is never imported into `proxmox`:
`pyinfra_cli` monkey-patches sockets and threads with gevent on import, which would affect the PVE
API and SSH clients. The `@pve_lxc` connector (`proxmox.pyinfra_connector`, registered as a
`pyinfra.connectors` entry point) is loaded by pyinfra only.

## Limits and guarantees

What the tool does and does not promise, in one place:

- **API calls**: a call to the Proxmox API waits at most `PROXMOX_API_TIMEOUT` seconds for the node's answer
  (default 60; the connection is given 10 seconds). A read (GET) that fails for a moment, with no answer or a
  server error, is tried up to three times, with a pause of one and then two seconds. A change (POST, PUT,
  DELETE) is never repeated: if it gets no answer, the error says it may or may not have taken effect. The tool then
  reads the guest once and reports what it shows: for a settings write, which of its settings are already in place;
  for a delete, whether the guest is gone. It does not decide for you, so check the guest before repeating the command. A task a call starts is then polled until it stops, and a
  failed look at a task is repeated a few times before the apply gives up. The error says the task may still
  be running on the node.
- **SSH connections**: a keepalive packet is sent after 30 seconds of silence. A connection that is lost while
  a command runs ends that command at once with an error (the command may still run on the node), instead of
  waiting for its timeout.
- **Guest locks**: a call refused because Proxmox holds a lock on the guest (a backup, a snapshot) is repeated
  for up to 600 seconds (`tasks.DEFAULT_LOCK_TIMEOUT`), then fails with the name of the lock holder. A raw `lxc`
  write over SSH is not repeated: it is refused at once while the config has a `lock:` line, and the error
  names the lock. A rollback of a locked guest is refused the same way.
- **Two runs on one guest**: nothing stops two `proxmox` runs from changing the same guest at once. The apply
  notices a changed configuration only before a guarded config write, and the firewall writes check their own
  digests. Run one change per guest at a time.
- **Signals**: Ctrl-C, SIGTERM and SIGHUP all run the same cleanup (kept snapshots are named, bootstrap
  unmounts the CT). The exit status is 130, 143 or 129.
- **Bootstrap scripts**: a script that runs longer than its `timeout` is stopped on the node by `timeout`, which
  stops the apply with an error. A `boot` script runs inside the CT through `pct exec`, so processes it started
  inside the CT may keep running.
- **Diff files**: a signed diff file does not expire; it is checked against the node when it is applied. A diff
  file made by another format version is refused, so make the plan again. A diff file's stored
  configuration path is only used to plan a second round: if the file is not there, the tool asks for its
  path instead of searching for it.
- **Sizes**: a configuration file may be at most 1 MiB, with at most 10,000 list items and map entries; a
  diff file may be at most 8 MiB.

## Wiki and Code Architecture

See DeepWiki: https://deepwiki.com/thetredev/proxmox-cli

Seems like it's being synced every Wednesday/Thursday.

## About

This code is *fully* written by Claude (Haiku 5.5, Sonnet 5.5, Opus 5.5). If you don't like it, don't use it.
