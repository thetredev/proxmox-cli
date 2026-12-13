"""A fake node that remembers what is written to it, to test that an apply converges (C6 / T2 of FINDINGS.md).

``FakeApi`` answers canned reads, so a wrong write goes unnoticed. ``StatefulApi`` applies the writes to the stored
state of the guests: ``PUT .../config`` (with Proxmox's ``digest`` lock and its ``delete`` list), ``PUT .../resize``,
the firewall of a guest (options, rules, aliases, IP sets and their entries) and the creation of a guest
(``POST nodes/<node>/lxc`` and ``.../qemu``: disks are allocated, MAC addresses made up, what is not part of the
config left out). Planning against it after an apply therefore sees what the apply did. The raw ``lxc.*`` lines are
kept by ``FakeShell`` (its ``files``). Every write is refused if it names a parameter the real API does not define
or gives it a value it would not accept (``pve_api_schema``).

More of Proxmox: a guest's ``lock`` (``config["lock"] = "backup"``) refuses every change with "CT is locked (backup)";
tasks (create, resize, snapshots) answer "running" ``task_polls`` times and can be made to fail
(``fail_task``: the change is then not made); snapshots keep a copy of the config (and of the CT's config file),
move the config digest as Proxmox does, and roll back to it.
"""

import copy
import hashlib
import json
import re
from typing import Any

from proxmoxer import ResourceException

from fake_pve import FakeApi, FakeShell, node_responses
from pve_api_schema import create_only, problems

_CONFIG = re.compile(r"nodes/[^/]+/(lxc|qemu)/\d+/config")
_RESIZE = re.compile(r"nodes/[^/]+/(lxc|qemu)/\d+/resize")
_SIZE = re.compile(r"size=[^,]+")


_GUEST = r"(nodes/[^/]+/(lxc|qemu)/(\d+))"
_SNAPSHOTS = re.compile(_GUEST + r"/snapshot(?:/([^/]+))?(/rollback)?")
_TASK_STATUS = re.compile(r"nodes/[^/]+/tasks/[^/]+/status")
_POWER = re.compile(_GUEST + r"/status/(start|stop|shutdown|reboot)")
_GUEST_ONLY = re.compile(_GUEST)
_SNAPSHOT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,39}")
_CREATE = re.compile(r"nodes/([^/]+)/(lxc|qemu)")
_FIREWALL = re.compile(_GUEST + r"/firewall/(options|rules|aliases|ipset)(?:/(.+))?")
_DISK = re.compile(r"rootfs|mp\d+|(?:scsi|virtio|sata|ide)\d+|efidisk0|tpmstate0")
_NEW_VOLUME = re.compile(r"([^:,/]+):(\d+)(?:,(.*))?")
_NETWORK = re.compile(r"net\d+")


class StatefulApi(FakeApi):
    """A ``FakeApi`` whose config of a guest changes with the writes made to it."""

    def __init__(self, responses: dict[str, Any], *, shell: FakeShell | None = None) -> None:
        super().__init__(responses)
        self.shell = shell  # keeps the config file of a CT: its ``devN:`` lines are options of the API too
        self.revision = 1
        self.macs = 0
        self.task_polls = 0  # how often a task answers "running" before it has stopped
        self.failing: list[tuple[str, re.Pattern[str], str]] = []  # (method, path, exit status) of tasks that fail
        self.snapshot_entries: dict[str, list[dict[str, Any]]] = {}
        self.snapshot_state: dict[tuple[str, str], tuple[dict[str, Any], str | None]] = {}
        self.clock = 1_800_000_000

    def fail_task(self, method: str, path: str, exitstatus: str = "command failed") -> None:
        """The next task made by ``method path`` (a regular expression of the whole path) ends with ``exitstatus``."""
        self.failing.append((method, re.compile(path), exitstatus))

    def request(self, method: str, path: str, params: dict[str, Any]) -> Any:
        try:
            if method != "GET":
                self._validate(method, path, params)
            self._before(method, path, params)
        except ResourceException:
            self.requests.append((method, path, params))  # the call was made, and refused
            raise
        answer = super().request(method, path, params)
        if method == "GET" and _FIREWALL.fullmatch(path):
            return _with_digests(answer)
        return answer

    def _before(self, method: str, path: str, params: dict[str, Any]) -> None:
        create_path, firewall_path = _CREATE.fullmatch(path), _FIREWALL.fullmatch(path)
        snapshot_path = _SNAPSHOTS.fullmatch(path)
        config_path, resize_path = _CONFIG.fullmatch(path), _RESIZE.fullmatch(path)
        if method == "GET" and snapshot_path and not snapshot_path[4]:
            self.responses[path] = self._snapshot_list(snapshot_path[1])
        elif method == "POST" and create_path:
            make = self._create(create_path[1], create_path[2], params)
            vmid = params["vmid"]
            self._task("POST", path, make, lock="create", base=f"nodes/{create_path[1]}/{create_path[2]}/{vmid}")
        elif method != "GET" and firewall_path:
            self._write_firewall(method, firewall_path, params)
        elif method != "GET" and snapshot_path:
            self._write_snapshot(method, snapshot_path, params)
        elif method == "POST" and (power := _POWER.fullmatch(path)):
            self._power(power, path, params)
        elif method == "DELETE" and (guest := _GUEST_ONLY.fullmatch(path)):
            self._destroy(guest, path)
        if method == "GET" and config_path and config_path[1] == "lxc" and self.shell is not None:
            self._sync_devices(path)
        if method == "PUT" and config_path:
            self._require_unlocked(path.removesuffix("/config"))
            self._write_config(path, params)
        elif method == "PUT" and resize_path:
            self._require_unlocked(path.removesuffix("/resize"))
            self._check_resize(path.removesuffix("resize") + "config", params)
            self._task("PUT", path, lambda: self._resize(path.removesuffix("resize") + "config", params))

    def _validate(self, method: str, path: str, params: dict[str, Any]) -> None:
        """Refuse what the real API refuses about the parameters of a call (``pve_api_schema``, from the lab)."""
        found = problems(method, path, params)
        if found:
            status = 501 if found[0].endswith("not implemented") else 400
            raise ResourceException(status, "Parameter verification failed", f"{path}: {'; '.join(found)}")

    def _require_unlocked(self, base: str) -> None:
        """Proxmox refuses to change a guest that is locked (a backup, a snapshot, a migration, ... is running)."""
        config = self.responses.get(f"{base}/config") or {}
        if config.get("lock"):
            noun = "CT" if "/lxc/" in base else "VM"
            raise ResourceException(500, "Internal Server Error", f"{noun} is locked ({config['lock']})")

    # --- tasks -------------------------------------------------------------------------

    def _task(self, method: str, path: str, effect: Any, *, lock: str | None = None, base: str | None = None) -> None:
        """Start a task: ``effect`` makes the change (unless the task is to fail); the call answers with its ID.

        ``lock``: what Proxmox puts into the guest's config while the task runs (``snapshot``, ``rollback``, ...); it
        is taken off when the task has stopped, and every other change to the guest is refused until then.
        """
        node = path.split("/")[1]
        self.revision += 1
        upid = f"UPID:{node}:{self.revision:08X}:00C0FFEE:6753A1B2:task:{self.revision}:root@pam:"
        failure = next(
            (item for item in self.failing if item[0] == method and item[1].fullmatch(path)),
            None,
        )
        if failure is not None:
            self.failing.remove(failure)
            exitstatus = failure[2]
        else:
            effect()
            exitstatus = "OK"
        polls = [self.task_polls]
        config_path = f"{base}/config" if base else None
        if lock and config_path in self.responses:
            self.responses[config_path]["lock"] = lock

        def status(**_: Any) -> dict[str, Any]:
            if polls[0] > 0:
                polls[0] -= 1
                return {"status": "running"}
            config = self.responses.get(config_path) if config_path else None
            if config is not None and lock and config.get("lock") == lock:
                del config["lock"]
                self._next_digest(config)
            return {"status": "stopped", "exitstatus": exitstatus}

        self.responses[f"nodes/{node}/tasks/{upid}/status"] = status
        self.responses[f"nodes/{node}/tasks/{upid}/log"] = [{"n": 1, "t": exitstatus}]
        self.responses[f"{method} {path}"] = upid

    def _write_config(self, path: str, params: dict[str, Any]) -> None:
        config = self.responses[path]
        if "digest" in params and params["digest"] != config["digest"]:
            raise ResourceException(409, "Conflict", "detected modified configuration - file changed by other user?")
        for key, value in params.items():
            if key == "digest":
                continue
            if key == "delete":
                for name in str(value).split(","):
                    config.pop(name, None)
            else:
                config[key] = value
        self._next_digest(config)

    def _check_resize(self, path: str, params: dict[str, Any]) -> None:
        config = self.responses[path]
        if params["disk"] not in config:
            raise ResourceException(500, "Internal Server Error", f"no such disk {params['disk']}")
        if not re.fullmatch(r"\+?\d+(?:\.\d+)?[KMGT]?", str(params["size"])):
            raise ResourceException(400, "Bad Request", f"size: invalid format - '{params['size']}'")

    def _resize(self, path: str, params: dict[str, Any]) -> None:
        config = self.responses[path]
        disk, size = params["disk"], str(params["size"])
        if size.startswith("+"):  # relative: on top of what the disk has
            have = _SIZE.search(config[disk])
            size = _format_size(_bytes(have[0].removeprefix("size=")) + _bytes(size[1:])) if have else size[1:]
        config[disk] = (
            _SIZE.sub(f"size={size}", config[disk]) if _SIZE.search(config[disk]) else f"{config[disk]},size={size}"
        )
        self._next_digest(config)

    def _next_digest(self, config: dict[str, Any]) -> None:
        self.revision += 1
        config["digest"] = f"cfg-digest-{self.revision}"

    def _sync_devices(self, path: str) -> None:
        """The ``devN`` options of the config are the ``devN:`` lines of the file (which the tool writes over SSH)."""
        config = self.responses.get(path)
        _, _, rest = path.partition("nodes/")
        node, _, rest = rest.partition("/lxc/")
        vmid = int(rest.partition("/")[0])
        text = self.shell.files.get((node, vmid)) if self.shell is not None else None
        if config is None or text is None:
            return
        for key in [key for key in config if re.fullmatch(r"dev\d+", key)]:
            del config[key]
        for line in text.partition("\n[")[0].splitlines():
            found = re.fullmatch(r"(dev\d+): (.*)", line)
            if found:
                config[found[1]] = found[2]

    # --- power and destroying ----------------------------------------------------------

    def _listing(self, base: str) -> dict[str, Any]:
        node, kind, vmid = base.split("/")[1], base.split("/")[2], int(base.rpartition("/")[2])
        for item in self.responses.get("cluster/resources") or []:
            if item.get("vmid") == vmid and item.get("node") == node:
                return item
        noun = "CT" if kind == "lxc" else "VM"
        raise ResourceException(
            500, "Internal Server Error", f"Configuration file '{base}.conf' does not exist ({noun})"
        )

    def _power(self, found: re.Match[str], path: str, params: dict[str, Any]) -> None:
        base, action = found[1], found[4]
        guest = self._listing(base)
        noun = "CT" if found[2] == "lxc" else "VM"
        self._require_unlocked(base)
        running = guest.get("status") == "running"
        if action == "start" and running:
            raise ResourceException(500, "Internal Server Error", f"{noun} {found[3]} already running")
        if action != "start" and not running:
            raise ResourceException(500, "Internal Server Error", f"{noun} {found[3]} not running")

        def effect() -> None:
            if action == "start":
                guest["status"] = "running"
            elif action != "reboot":
                guest["status"] = "stopped"

        self._task("POST", path, effect)

    def _destroy(self, found: re.Match[str], path: str) -> None:
        base = found[1]
        guest = self._listing(base)
        noun = "CT" if found[2] == "lxc" else "VM"
        self._require_unlocked(base)
        if guest.get("status") == "running":
            raise ResourceException(500, "Internal Server Error", f"{noun} is running - destroy failed")

        def effect() -> None:
            self.responses["cluster/resources"] = [
                item for item in self.responses["cluster/resources"] if item is not guest
            ]
            for key in [key for key in self.responses if key.startswith(f"{base}/")]:
                del self.responses[key]
            self.snapshot_entries.pop(base, None)
            for key in [key for key in self.snapshot_state if key[0] == base]:
                del self.snapshot_state[key]
            file = self._config_file(base)
            if file is not None and self.shell is not None:
                self.shell.files.pop(file, None)

        self._task("DELETE", path, effect)

    # --- snapshots ---------------------------------------------------------------------

    def _snapshot_list(self, base: str) -> list[dict[str, Any]]:
        """``GET .../snapshot``: the snapshots and the ``current`` entry that says what they lead up to."""
        entries = self.snapshot_entries.setdefault(base, [])
        current = {"name": "current", "description": "You are here!", "digest": "snapshots"}
        if entries:
            current["parent"] = entries[-1]["name"]
        return [*entries, current]

    def _write_snapshot(self, method: str, found: re.Match[str], params: dict[str, Any]) -> None:
        base, name, rollback = found[1], found[4], found[5]
        self._require_unlocked(base)
        path = found[0]
        if name is None:  # POST .../snapshot
            name = str(params["snapname"])
            if name == "current":
                raise ResourceException(400, "Bad Request", "snapname: 'current' is reserved")
            if any(entry["name"] == name for entry in self.snapshot_entries.setdefault(base, [])):
                raise ResourceException(500, "Internal Server Error", f"snapshot name '{name}' already used")
            description = str(params.get("description", ""))
            self._task("POST", path, lambda: self._take_snapshot(base, name, description), lock="snapshot", base=base)
            return
        entries = self.snapshot_entries.setdefault(base, [])
        if not any(entry["name"] == name for entry in entries):
            raise ResourceException(500, "Internal Server Error", f"snapshot '{name}' does not exist")
        if rollback:
            self._task("POST", path, lambda: self._roll_back(base, name), lock="rollback", base=base)
        else:
            self._task("DELETE", path, lambda: self._drop_snapshot(base, name), lock="snapshot-delete", base=base)

    def _config_file(self, base: str) -> tuple[str, int] | None:
        node = base.split("/")[1]
        if "/lxc/" not in base or self.shell is None:
            return None
        return node, int(base.rpartition("/")[2])

    def _take_snapshot(self, base: str, name: str, description: str) -> None:
        config = self.responses[f"{base}/config"]
        entries = self.snapshot_entries.setdefault(base, [])
        self.clock += 1
        entries.append(
            {
                "name": name,
                "description": description,
                "snaptime": self.clock,
                "parent": entries[-1]["name"] if entries else None,
            }
        )
        file = self._config_file(base)
        text = self.shell.files.get(file) if file is not None and self.shell is not None else None
        self.snapshot_state[(base, name)] = (copy.deepcopy(config), text)
        config["parent"] = name  # the config says which snapshot it leads on from, and its digest moves
        self._next_digest(config)

    def _drop_snapshot(self, base: str, name: str) -> None:
        entries = self.snapshot_entries[base]
        gone = next(entry for entry in entries if entry["name"] == name)
        for entry in entries:
            if entry.get("parent") == name:
                entry["parent"] = gone.get("parent")
        entries.remove(gone)
        del self.snapshot_state[(base, name)]
        config = self.responses[f"{base}/config"]
        if config.get("parent") == name:
            if gone.get("parent"):
                config["parent"] = gone["parent"]
            else:
                config.pop("parent", None)
        self._next_digest(config)

    def _roll_back(self, base: str, name: str) -> None:
        saved, text = self.snapshot_state[(base, name)]
        config = self.responses[f"{base}/config"]
        keep = config["digest"]
        config.clear()
        config.update(copy.deepcopy(saved))
        config["parent"] = name
        config["digest"] = keep
        self._next_digest(config)
        file = self._config_file(base)
        if file is not None and self.shell is not None and text is not None:
            self.shell.files[file] = text

    # --- creating a guest --------------------------------------------------------------

    def _create(self, node: str, kind: str, params: dict[str, Any]) -> Any:
        """Check the creation of a guest; what makes it (to run as a task)."""
        vmid = int(params["vmid"])
        if any(item.get("vmid") == vmid for item in self.responses.get("cluster/resources") or []):
            raise ResourceException(500, "Internal Server Error", f"unable to create {kind} {vmid} - already exists")
        return lambda: self._make(node, kind, vmid, params)

    def _make(self, node: str, kind: str, vmid: int, params: dict[str, Any]) -> None:
        base = f"nodes/{node}/{kind}/{vmid}"
        left_out = create_only(f"nodes/{node}/{kind}")
        config: dict[str, Any] = {}
        disks = 0
        for key, given in params.items():
            if key in left_out:
                continue
            value: Any = int(given) if isinstance(given, bool) else given
            if _DISK.fullmatch(key):
                value, disks = self._allocate(kind, vmid, key, str(value), disks)
            elif _NETWORK.fullmatch(key):
                value = self._with_mac(kind, str(value))
            config[key] = value
        config["digest"] = f"cfg-digest-{self.revision}"
        self.responses[f"{base}/config"] = config
        self.responses[f"{base}/firewall/options"] = {}
        self.responses[f"{base}/firewall/rules"] = []
        self.responses[f"{base}/firewall/aliases"] = []
        self.responses[f"{base}/firewall/ipset"] = []
        name = params.get("hostname") if kind == "lxc" else params.get("name")
        resources = self.responses.get("cluster/resources") or []
        self.responses["cluster/resources"] = [
            *resources,
            {"type": kind, "vmid": vmid, "name": name, "node": node, "status": "stopped"},
        ]

    def _allocate(self, kind: str, vmid: int, key: str, value: str, disks: int) -> tuple[str, int]:
        """``storage:8,options`` makes a new volume of 8 GiB (0: of no size yet); a volume that exists is kept."""
        found = _NEW_VOLUME.fullmatch(value)
        if not found:
            return value, disks
        storage, number, options = found[1], int(found[2]), found[3]
        volume = f"subvol-{vmid}-disk-{disks}" if kind == "lxc" else f"vm-{vmid}-disk-{disks}"
        size = "4M" if key == "efidisk0" else f"{number or 1}G"
        kept = [option for option in (options or "").split(",") if option and not option.startswith("import-from=")]
        return ",".join([f"{storage}:{volume}", *kept, f"size={size}"]), disks + 1

    def _with_mac(self, kind: str, value: str) -> str:
        """Proxmox makes up a MAC address for a network device that has none (and says it is a veth)."""
        if "hwaddr=" in value or (kind == "qemu" and re.match(r"[a-z0-9]+=", value)):
            return value
        self.macs += 1
        mac = f"BC:24:11:00:00:{self.macs:02X}"
        if kind == "qemu":
            model, _, rest = value.partition(",")
            return f"{model}={mac}" + (f",{rest}" if rest else "")
        return f"{value},hwaddr={mac},type=veth" if "type=" not in value else f"{value},hwaddr={mac}"

    # --- the firewall of a guest -------------------------------------------------------

    def _write_firewall(self, method: str, found: re.Match[str], params: dict[str, Any]) -> None:
        base, what, rest = found[1], found[4], found[5]
        store = f"{base}/firewall/{what}"
        if store not in self.responses:
            raise ResourceException(500, "Internal Server Error", f"{base}/config does not exist")
        if "digest" in params:  # a write of an object carries the digest it was planned against (Proxmox's lock)
            self._check_firewall_digest(what, store, rest, params["digest"])
        if what == "options":
            options = self.responses[store]
            for key, value in params.items():
                if key == "delete":
                    for name in str(value).split(","):
                        options.pop(name, None)
                else:
                    options[key] = value
        elif what == "rules":
            self._write_rule(method, store, rest, params)
        elif what == "aliases":
            self._write_alias(method, store, rest, params)
        else:
            self._write_ipset(method, store, rest, params)

    def _check_firewall_digest(self, what: str, store: str, rest: str | None, digest: Any) -> None:
        """Refuse a write whose digest is not the object's: the object changed since it was read."""
        current = self.responses[store] if what == "options" else None
        if what == "rules" and rest is not None and int(rest) < len(self.responses[store]):
            current = self.responses[store][int(rest)]
        elif what == "aliases" and rest is not None:
            current = next((alias for alias in self.responses[store] if alias["name"] == rest), None)
        elif what == "ipset" and rest is not None:
            name, _, cidr = rest.partition("/")
            if not cidr:
                current = next((item for item in self.responses[store] if item["name"] == name), None)
            else:
                entries = self.responses.get(f"{store}/{name}") or []
                current = next((entry for entry in entries if entry["cidr"] == cidr), None)
        if current is not None and str(digest) != _digest(current):
            raise ResourceException(
                500, "Internal Server Error", "detected modified configuration - file changed by other user? Try again."
            )

    def _write_rule(self, method: str, store: str, rest: str | None, params: dict[str, Any]) -> None:
        rules: list[dict[str, Any]] = self.responses[store]
        if method == "POST":
            rules.append({**params, "pos": len(rules), "digest": "r"})
            return
        position = int(str(rest))
        if position >= len(rules):
            raise ResourceException(500, "Internal Server Error", f"no rule at position {position}")
        if method == "DELETE":
            del rules[position]
            for number, rule in enumerate(rules):
                rule["pos"] = number
            return
        for key, value in params.items():
            if key == "delete":
                for name in str(value).split(","):
                    rules[position].pop(name, None)
            else:
                rules[position][key] = value

    def _write_alias(self, method: str, store: str, rest: str | None, params: dict[str, Any]) -> None:
        aliases: list[dict[str, Any]] = self.responses[store]
        if method == "POST":
            if any(alias["name"] == params["name"] for alias in aliases):
                raise ResourceException(500, "Internal Server Error", f"alias {params['name']} already exists")
            aliases.append({"name": params["name"], "cidr": params["cidr"], "comment": params.get("comment", "")})
            return
        alias = next((alias for alias in aliases if alias["name"] == rest), None)
        if alias is None:
            raise ResourceException(500, "Internal Server Error", f"no alias {rest}")
        if method == "DELETE":
            aliases.remove(alias)
        else:
            alias.update(params)

    def _write_ipset(self, method: str, store: str, rest: str | None, params: dict[str, Any]) -> None:
        sets: list[dict[str, Any]] = self.responses[store]
        if rest is None:  # POST ipset: make one, or (rename = its own name) change its comment
            existing = next((item for item in sets if item["name"] == params["name"]), None)
            if "rename" in params and existing is not None:
                existing["comment"] = params.get("comment", "")
            elif existing is None:
                sets.append({"name": params["name"], "comment": params.get("comment", ""), "digest": "s"})
                self.responses[f"{store}/{params['name']}"] = []
            else:
                raise ResourceException(500, "Internal Server Error", f"IP set {params['name']} already exists")
            return
        name, _, cidr = rest.partition("/")
        entries_path = f"{store}/{name}"
        if name not in {item["name"] for item in sets}:
            raise ResourceException(500, "Internal Server Error", f"no IP set {name}")
        entries: list[dict[str, Any]] = self.responses[entries_path]
        if not cidr:
            if method == "DELETE":
                sets[:] = [item for item in sets if item["name"] != name]
                del self.responses[entries_path]
            else:  # POST: add an entry
                entries.append(
                    {"cidr": params["cidr"], "nomatch": params.get("nomatch", 0), "comment": params.get("comment", "")}
                )
            return
        entry = next((item for item in entries if item["cidr"] == cidr), None)
        if entry is None:
            raise ResourceException(500, "Internal Server Error", f"{cidr} is not in IP set {name}")
        if method == "DELETE":
            entries.remove(entry)
        else:
            entry.update(params)


def _digest(item: dict[str, Any]) -> str:
    """Proxmox's digest of a firewall object: of its content, not of its place (the position of a rule, say)."""
    content = {key: value for key, value in item.items() if key not in ("digest", "pos")}
    return hashlib.sha256(json.dumps(content, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:40]


def _with_digests(answer: Any) -> Any:
    """A firewall read as Proxmox answers it: each object (or each item of a list) carries its digest."""
    if isinstance(answer, list):
        return [{**item, "digest": _digest(item)} if isinstance(item, dict) else item for item in answer]
    if isinstance(answer, dict):
        return {**answer, "digest": _digest(answer)}
    return answer


_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4, "": 1}


def _bytes(size: str) -> int:
    found = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]?)", size)
    if not found:
        raise ResourceException(400, "Bad Request", f"size: invalid format - '{size}'")
    return int(float(found[1]) * _UNITS[found[2]])


def _format_size(number: int) -> str:
    for unit in ("T", "G", "M", "K"):
        if number % _UNITS[unit] == 0:
            return f"{number // _UNITS[unit]}{unit}"
    return str(number)


def full_node_responses() -> dict[str, Any]:
    """A node with what ``tests/ct/snippet.hcl`` and ``tests/vm/snippet.hcl`` (every option) need to exist."""
    responses = node_responses()
    responses["nodes/pve/storage"] = [
        {"storage": "local", "content": "iso,vztmpl,backup,snippets,import", "enabled": 1},
        {"storage": "local-lvm", "content": "rootdir,images", "enabled": 1},
        {"storage": "vmdata", "content": "images", "enabled": 1},
    ]
    contents = {
        "vztmpl": ["local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst"],
        "snippets": ["local:snippets/hook.pl"],
        "import": ["local:import/debian-13-genericcloud-amd64.qcow2"],
    }
    responses["nodes/pve/storage/local/content"] = lambda content=None, **_: [
        {"volid": volid, "content": content} for volid in contents.get(content, [])
    ]
    responses["nodes/pve/storage/local-lvm/content"] = []
    responses["nodes/pve/storage/vmdata/content"] = [
        {"volid": "vmdata:vm-205-disk-1"},
        {"volid": "vmdata:vm-205-disk-2"},
    ]
    return responses
