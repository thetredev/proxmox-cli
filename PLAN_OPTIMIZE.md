**Areas to analyze and optimize**
- **Performance:** The CLI is short-lived and talks to one node, so the real costs are API round trips in `plan` (the reads in `plan.build_plan`), task polling in `tasks.wait_for_task`, and pyinfra runs. CPU and memory are unlikely to matter much.
- **Memory efficiency:** Low priority. Check only for unbounded reads of task logs, script output, or plan files.
- **Security:** High priority. Plan files are signed, but `apply` executes their steps, and bootstrap scripts run as shell. The trust boundaries are the plan file, `.env` and the SSH login.

Others:
1. **Correctness and convergence:** Does plan → apply → re-plan always converge? Check drift detection (`prior_digest`), the `api_digest` lock, and behaviour after partial failure, such as snapshot rollback and kept snapshots.
2. **Concurrency:** What happens when two `apply` or `power` runs target the same CT or VM? Look for locking, and for races around Proxmox's own task queue.
3. **Duplication and drift between CT and VM code:** The `ct_*` and `vm_*` modules are parallel copies in places. Parallel modules tend to diverge, so look for copy-paste logic that belongs in the shared modules or in `GuestType`.
4. **Reliability and error handling:** Check that every external call has a timeout, that SSH sessions and temp files are cleaned up, and that errors map to the right exit codes (`cli/main.py`).
5. **Secrets handling:** Check that secrets stay out of argv, logs, `--debug` output, `--json` and the terminal. The `report.redact` / `hide_secrets` paths are the ones to test.
6. **Test quality, not just coverage:** The suite is at 100% line and branch coverage, but that says nothing about whether assertions are meaningful. Look at how much the fakes (`FakeApi`, `FakeShell`) diverge from real PVE behaviour, and at what only the developer-only e2e tests exercise.
7. **Dependencies and supply chain:** Review pinning (`uv.lock`, `ty==1.2.0`), the pyinfra and paramiko versions, and the build's git-derived versioning. Also check the lazy-import invariant, which is easy to break silently.
8. **Plan-format compatibility:** Check that `PLAN_VERSION` is bumped on every format change, and that old plan files fail cleanly.
9. **Documentation accuracy:** `AGENTS.md` is long and detailed, so it may already disagree with the code in places.
10. **Input validation for HCL:** Look for injection through values that reach shell commands, pyinfra, or argv. Bootstrap scripts are shell by design, so the question is which inputs are user-controlled and which are not.

**Suggested approach:** Run security and correctness first, since they carry the most risk here. Then do maintainability (item 3) and test quality (item 6). Performance can come last, and it needs measurement, not reading. I can split this into parallel review passes, one per area, and report each with file and line references. Which should I start with?


---

# Findings

## Security pass (done)

Reviewed: `planfile`, `apply`, `ssh`, `ssh_session`, `ct_params.step_problem`, `config`, `pve`, `report`, the bootstrap command builders, `ct_validation.render_script`.
Not reviewed yet: `configure.py` (beyond `clean_env`), `pyinfra_connector`, `ct_raw` regexes, `selection`.
Nothing was run beyond one in-process probe for finding 1 (deleted afterwards). No repo files were changed.

### 1. Executed steps are not tied to the desired state (medium; high with `--trust-plan` on foreign files)
- `planfile.check_plan` checks `canonicalize(config) == desired`, but never that `steps` come from `desired`.
- `apply._validate_steps` / `ct_params.step_problem` check paths, parameter names and value types only, not values.
- `render_plan` shows `changes`, not step parameters, so the user reviews one thing and `apply` runs another.
- Confirmed: a plan with benign `desired` and a create step carrying `mp0="/,mp=/host,ro=0"`, `unprivileged=0`, `features=mount=nfs` loads with `trust=True` and passes `_validate_steps` (bind mount of the node's `/`).
- Contradicts the AGENTS.md invariant that `--trust-plan` skips only the signature. A correctly signed plan is safe (local key).
- Fix: at apply, regenerate steps from `desired` against the verified node (as `replan` does) and require equality with the stored steps; or validate parameter values per key with the config validators.

### 2. Secrets are hidden by key name only (medium)
- `report.SENSITIVE_KEYS = {"password"}` plus any key containing `token` / `secret`.
- Confirmed with `ct validate --json`: `bootstrap.variables` entries `db_pass` and `api_key` are printed in clear; only `password` is hidden.
- By the same logic `root_password`, `db_password`, `passwd`, `private_key` are not hidden (`--json`, debug logs, error messages via `redact`).
- Fix: substring match (`pass`, `key`, `cred`, `private`) and treat all `bootstrap.variables` values as sensitive by default.

### 3. A `.env` in the working directory can weaken TLS (medium)
- `config._require_same_origin` only ties `PROXMOX_HOST` to `PROXMOX_TOKEN_VALUE`.
- `PROXMOX_VERIFY_SSL`, `PROXMOX_CA_BUNDLE`, `PROXMOX_SSL_FINGERPRINT` and the SSH settings may come from a hostile `.env` while host and token come from the environment; `.env` wins, and the only result is a log warning.
- Fix: include the TLS settings in the same-origin rule, or refuse `verify=false` from a different source than the token.

### 4. `password_env` / `password_file` read any variable or file (low)
- `apply._secret` reads whatever name or path the config names and sends it as the CT root password. Safe for signed plans; with `--trust-plan` it moves local data to the node.
- Fix: refuse `PROXMOX_TOKEN*` names; warn on paths outside the home directory.

### 5. Smaller items (low)
- `planfile.load_or_create_key` recurses forever if `plan.key` is a dangling symlink (internal error). Reasoned, not run.
- `planfile.load_key` does not check that the key file is owned by the current user.
- `ssh_session._Stream.feed` keeps all output in memory uncapped and calls `rfind` on the whole buffer per chunk: quadratic for long output without newlines.
- `pve._pin_fingerprint` uses proxmoxer's private `api._store`; an upgrade could silently drop fingerprint pinning.
- The plan file header's format version is not covered by the HMAC (harmless today; the payload has its own version).

### What held up
- Plan files: mode 0600, atomic write, HMAC with constant-time compare, size cap, kind check.
- Remote commands use `shlex.join`; scripts go on stdin; SSH host keys strict; key from the agent.
- Destroy and raw-option steps tightly validated; `clean_env` strips API credentials before pyinfra.

### Fix checklist (not started)
Each fix needs tests, README / `configs/ct.hcl` / AGENTS.md updates and `gen/genall.sh` as the last step.
- [ ] 1 steps vs desired
- [ ] 2 redaction
- [ ] 3 TLS origin rule
- [ ] 4 secret sources
- [ ] 5 smaller items

## Correctness and convergence pass (done)

Reviewed: `apply` (drift, replan, steps), `workflow` (rounds, bootstrap, boot, configure), `snapshot`, `tasks`, `plan` (`_plan_create`, `_plan_update`, `preview_selection`), `ct_state.read_ct`, `power`, `destroy`, `cli.commands.run_destroy` / `run_power`.
Not reviewed: `ct_model.diff_config` / `complete_with_defaults` and the `*_params` builders in depth (a per-option convergence check needs a stateful fake, see C6). Everything below is from reading; nothing was run.

### C1. The optimistic lock is replaced by a fresh digest before every guarded step (medium)
- `apply._verified_plan` reads the guest at the start and `_with_current_digest` puts that `api_digest` into the config update, so Proxmox rejects the write if someone changed the config since.
- With snapshots on (the default), `_run_guarded` -> `_with_fresh_digest` overwrites that digest with whatever the config has right now, after the snapshot (the snapshot itself changes the digest, which is why it re-reads).
- So anything changed between the drift check and the snapshot is accepted silently. The window is the time of earlier steps plus snapshot creation.
- Fix: read the digest before taking the snapshot and compare it with the stored one (fail with `StateChangedError` on a mismatch); only then take the post-snapshot digest.
- The same holds for the firewall and device steps, which carry no digest at all (`firewall_steps`); raw `lxc` writes use their own SHA-256 lock and are fine.

### C2. A failed snapshot removal is reported as a failed step (medium-low)
- `Snapshots._around` deletes the snapshot after a successful change. If the delete task fails, the `ApplyError` surfaces inside `apply_plan`'s step loop, which says "step N failed: cannot remove snapshot ...; N-1 earlier step(s) were applied".
- Step N did succeed, the remaining steps are not run, and the message understates what changed. In nested mode `Snapshots.finish` can fail the same way after everything succeeded, giving exit 1 for a fully applied plan.
- Fix: catch removal errors in `_around` / `finish`, keep the snapshot in `kept`, warn, and carry on.

### C3. A snapshot can leak on interruption or a task timeout (low)
- `_around` appends to `kept` only after `create` returns. Ctrl-C or a `wait_for_task` timeout while the snapshot task runs leaves a snapshot that is neither removed nor named by `report_kept`.
- Fix: record the name before the POST (and drop it again if Proxmox reports that nothing was created), or list `proxmox-<stamp>-*` snapshots in `report_kept`.

### C4. No retries anywhere; one failed poll aborts the apply (medium-low)
- `tasks.wait_for_task` turns a single failing `tasks/<upid>/status` request (network blip, 5xx, proxy timeout) into `ApplyError`, while the Proxmox task keeps running. The apply reports the step as failed and stops, snapshots stay, and the guest ends up in a state nobody planned.
- `grep` finds no retry logic in `src/proxmox`.
- A task timeout has the same shape: "did not finish" is reported although the task may complete later.
- Fix: retry transient poll errors a few times within the task timeout, and say "may still be running" in the timeout message.

### C5. Smaller items (low)
- `_next_vmid` (`cluster/nextid`) is not a reservation: another creator can take the ID before the POST, which then fails. There is no retry (see C4).
- `--replan` applies a freshly made plan, prints it, and runs it at once with no confirmation. A node-side change (for example a mount point added by someone else) can turn into a removal or a detach that the reviewed diff file never showed. Consider listing what the fresh plan adds over the stored one and asking (`--yes` skips).
- A failed bootstrap of a new CT cannot be resumed: a second apply sees an existing CT and skips bootstrap, and `--bootstrap` reruns every script, including the ones that already ran. Per-script snapshots help rollback, not resume.
- `apply_again` loads the HCL file named in the plan (`plan.config_file`) and compares it with the plan's own `config_sha256`. A plan loaded with `--trust-plan` therefore chooses which local file is parsed (related to security finding 1). The result is re-planned and validated, so the impact is small.
- Firewall and `lxc` are read in separate calls from the config, so a plan or drift check can mix states. `api_digest` covers the config only.

### C6. Convergence is only tested with hand-scripted fakes (medium; belongs to test quality)
- The e2e lab checks plan -> apply -> plan, but nothing in the unit suite does: `FakeApi` returns canned GET responses and `on_write` hooks are written per test (29 uses).
- A small stateful fake that applies the writes to its stored config would let a property-style test assert that `apply` followed by `plan` finds no changes for every option in `tests/ct/snippet.hcl` and `tests/vm/snippet.hcl`. This is the most direct check of the convergence promise in AGENTS.md.

### What held up
- Drift detection is sound: the state digest and `api_digest` come from one config read, and moved, re-IDed, deleted and kind-changed guests are all handled before any write.
- A create plan re-checks that the ID or name is still free.
- Selection (`--hcl`) always re-plans against the verified node and refuses to run a selector that picks nothing.
- The error text says how many steps ran and that nothing is rolled back; interrupts name the step that may or may not have taken effect.
- Power commands and `destroy` use the guest's own status (`with_current_status`) instead of the lagging cluster list, and wait for the guest to really be stopped or gone.
- The second round (`apply_again`) is bounded to one extra round and refuses when the config file changed.

### Fix checklist (not started)
- [ ] C1 digest before snapshot (and firewall digests)
- [ ] C2 snapshot removal failures
- [ ] C3 snapshot bookkeeping
- [ ] C4 poll retries and timeout wording
- [ ] C5 smaller items
- [ ] C6 stateful fake and convergence test


## Concurrency pass (done)

Reviewed: `ssh.WRITE_SCRIPT` / `write_ct_config`, `ct_raw` (sections), `snapshot` (names, ownership, `run`), `bootstrap._run_chroot` (mount / unmount), `power`, `destroy`, `cli.commands.run_destroy` / `run_power` / `run_rollback`, `planfile` (key and file writes), `ct_params` (slots, resize).
Everything below is from reading; nothing was run. There is no lock of this tool's own anywhere (`grep` finds `flock` only in the raw-config write script), so everything depends on Proxmox's own locks and on the digest checks.

### K1. A concurrent change can be overwritten, because of C1 (medium)
- New mount points and networks take their slot (`free_slot("mp"/"net")`) from the state read at plan time. If another run or an admin fills that slot before the config update, Proxmox's digest check is what should stop the write.
- With snapshots on (the default) `_with_fresh_digest` replaces that digest (see C1), so the update goes through and replaces the other entry. Proxmox may keep the old volume as `unusedN`, but the guest's config is no longer what the other party set.
- Same for `delete` lists computed against plan-time state.
- Fix: C1. The check for a slot that is taken is also cheap to repeat just before the call.

### K2. Proxmox's guest locks become hard failures with no wait (medium-low)
- While another task holds the guest's `lock:` (backup, snapshot, rollback, migrate, or a second run of this tool), `PUT config`, snapshot create / delete and power calls fail with Proxmox's "is locked" message. `run_task` passes it on as `ApplyError`, and the apply stops half way (see C4: no retries).
- This tool itself creates snapshots around every step, so a scheduled backup that overlaps an apply is a realistic trigger.
- Fix: treat "is locked" as transient: poll the guest's `lock` up to a limit, then retry the call once or twice; name the lock holder (`lock: backup`) in the message.

### K3. Raw SSH writes ignore the guest's `lock:` (medium-low)
- `WRITE_SCRIPT` takes the flock (`/run/lock/lxc/pve-config-<vmid>.lock`, the file Proxmox uses) and checks the content digest, so a concurrent read-modify-write by Proxmox cannot interleave with the write. It does not check whether the config's main section has `lock: backup|snapshot|rollback|migrate`, which the API refuses to override.
- A raw `lxc.*` / `devN` edit can therefore land in the middle of a snapshot rollback or a backup.
- Fix: inside the locked script, refuse to write when the main section has a `lock:` line (exit status of its own, reported as "locked by <value>").

### K4. `ct rollback` picks the newest snapshot, which may be another run's (low)
- Without `-s` it rolls back to `names[-1]`. During a concurrent apply that is the transient `proxmox-<stamp>-<n>` snapshot of the other run, which the other run will also try to delete.
- The confirmation names the snapshot but not its description or age.
- Fix: show the description (`proxmox-cli: before ...`) and age in the question; refuse (or warn) when the config has a `lock:` or when the newest snapshot is younger than a minute.

### K5. Destroy acts on a different disk list than the user confirmed (low)
- `run_destroy` lists the disks from the config, asks, and then sends `DELETE`. A disk added in between (by anyone) is destroyed with the guest and was never shown. Proxmox's delete call has no digest parameter.
- Fix: read the config again right before the `DELETE` and stop if the disk list differs.

### K6. The plan key can be seen half created (low)
- `load_or_create_key` creates the file with `O_EXCL` and then writes the 32 bytes. A second process that reads it in between sees an empty file and fails with "the plan key is damaged ... remove it to make a new one", which invites deleting a key that is about to be valid.
- Fix: write to a temporary file with mode 0600 and `os.link` / `rename` it into place; the file is then either absent or complete.

### K7. Snapshot names are unique per second, not per run (low)
- The name is `proxmox-<local time>-<counter>`. Two runs on one guest within the same second collide on the first name; the second run fails cleanly before changing anything, so nothing is lost. In local time, the hour repeated at the end of daylight saving time can also repeat a name, which matters only if an old kept snapshot exists.
- Fix: UTC and a short random suffix.

### K8. Two overlapping tool runs on one guest are not stopped, only mostly harmless (informational)
- Nothing prevents two `apply`, `configure` or `power` runs on the same guest. Updates use absolute values (resize sizes, option values), so repeating one is idempotent, and a second create fails when the ID is taken; that is why the overlap is mostly harmless.
- Two `ct configure` runs start two pyinfra processes against the same CT, and nothing orders them.
- Option: a per-guest advisory lock on the node (`flock` on a file next to Proxmox's, held over SSH, or Proxmox's own `lock` field) taken for the whole apply. Costs an SSH login for API-only users, so probably not worth it unless K2 and K1 are fixed first.

### What held up
- Raw config writes: flock on Proxmox's own lock file, content digest check, temp file plus `mv`; edits stay in the main section (`[snapshot]` and `[pve:pending]` sections are never touched).
- Only snapshots this run made are removed; a concurrent run's snapshots are left alone.
- `bootstrap` mounts and unmounts safely: a failed `pct mount` (the CT is locked by another run) raises before the `try`, so its `finally` never unmounts somebody else's mount.
- Power commands and `destroy` read the guest's own state, refuse a running guest or a wrong kind, and wait for the real final state.
- Plan files are written atomically (temp file plus `os.replace`), so a reader never sees a partial diff file.

### Fix checklist (not started)
- [ ] K1 see C1
- [ ] K2 wait and retry on guest locks
- [ ] K3 refuse raw writes while `lock:` is set
- [ ] K4 rollback prompt shows description and age
- [ ] K5 re-read the disk list before `DELETE`
- [ ] K6 atomic key creation
- [ ] K7 snapshot name uniqueness
- [ ] K8 decide whether a per-guest lock is wanted


## CT / VM duplication pass (done)

Method: function-by-function text similarity of the same-named functions in each `ct_*` / `vm_*` pair (`difflib`, run in-process, nothing kept), a diff of the closest pairs, and a search for hard-coded kinds in shared code.
Size: the VM modules (`vm_schema`, `vm_validation`, `vm`, `vm_model`, `vm_params`, `vm_checks`, `vm_planning`, `vm_hcl`) are about 1,400 lines next to about 2,840 for their CT counterparts. Nothing below was run against a node.

Similarity of same-named functions (1.00 = identical text): `_validate_startup` 1.00, `_api_names` 1.00, `step_problem` 0.93, `_validate_memory` 0.82, `_validate_networks` 0.79, `reboot_note` 0.77, `diff_config` 0.71. The rest (`canonicalize`, `config_from_api`, `complete_with_defaults`, `create_steps`, `update_steps`, `run_checks`, ...) are 0.2-0.5 as text but have the same skeleton.

### D1. `step_problem` is a copy (medium)
- `ct_params.step_problem` and `vm_params.step_problem` differ only in the guest type, the shape table, the `_NUMBERED` / `_DISK` patterns and one `password` secret line (a diff shows 3 changed lines in 35).
- This is the function that guards what a plan file can make `apply` run, and security finding 1 needs it changed (check values, not only names and types). The fix would have to be made twice, and a future kind adds a third copy.
- Fix: one `steps_problem(step, node, vmid, spec)` in a shared module, with a small per-kind spec (kind, shape table, numbered pattern, disk pattern, secret-capable parameters).
- Also moves to shared code: `_api_names`, `_api_pairs`, `_validate_startup` (identical) and `_validate_memory`, `_validate_networks` (the common part) into `validation_common` / `model_common`.

### D2. `diff_config`, `complete_with_defaults`, `config_from_api` and `canonicalize` repeat one skeleton (medium-low)
- Each loops over scalars, then blocks, then collections (mount points, devices, networks / disks, networks), then the firewall. The CT adds `lxc`, the VM adds disks and the special EFI / TPM disks.
- The tables already come from the schema, so most of the loop could be driven by a per-kind description of the shape (scalars, blocks, collections, extra handlers).
- Why it matters: the next VM features (cloud-init, `configure`, bootstrap; AGENTS.md lists them as not existing yet) will add blocks and collections. Today that means touching `vm_schema`, `vm_validation`, `vm_model`, `vm_params`, `vm_checks`, `vm_hcl` and `ct_hcl`'s shared writer, plus tests, each with its own copy of the loop.
- Cost / risk: a table-driven rewrite touches the core of plan and convergence. Do it after the stateful-fake convergence test (C6) exists, so it can be checked.

### D3. The shared snapshot code names the CT command for a VM (low-medium)
- `snapshot.report_kept` prints "go back with `proxmox ct rollback <id> --snapshot ...`" for every kind, although the class has `self.noun` and `GuestKind.command` exists (`power._restart` uses it). For a VM the command printed is wrong (`ct rollback` refuses a VM), and it is the message shown after a failed apply, when the user most needs it. Reasoned from the code (`snapshot.py` line 280), not run.
- Other CT-only wording in shared modules is acceptable because those paths are CT-only today (`apply._validate_destroy_step` / `_run_destroy`, `workflow.run_bootstrap`, `_finish_selection`). They become wrong the day a VM can use them.
- Fix: use `GuestKind(self.kind).command`; add a test that runs the failure path for both kinds and asserts the command line.

### D4. Kind-specific branches are scattered instead of being hooks (low-medium)
- `kind == KIND_CT` / `KIND_VM` tests: 12 in `cli/parser.py`, several in `cli/commands.py` (`list`, `show`, SSH login, `--with-lxc`), plus `destroy.py`, `snapshot.py` and `apply._validate_steps`. `GuestType` is the intended place (it has the hooks for planning), but options, help text and SSH needs are decided in the CLI.
- For VMs, CT-only apply options are "hidden defaults on the namespace" (AGENTS.md). A CT-only code path that reads one of those silently gets a default instead of failing.
- Fix: a small capabilities record on `GuestType` (needs SSH, supports bootstrap, supports raw options, removed disks are destroyed or detached, help wording) and have the parser and commands read it; a test that every capability a CT-only function uses is False for the VM type.

### D5. Edge-case tests are mostly written for the CT copy (medium-low; see also test quality)
- Test file sizes (lines), CT / VM: validation 2,325 / 154, model 1,281 / 376, params 782 / 418, checks 406 / 184.
- Coverage is 100% for both, but a rule that exists as a CT-only copy has its edge cases tested for CT only. Moving shared rules into `validation_common` / `model_common` (D1) lets the CT tests cover the VM too; what stays per kind needs its own edge-case list.
- Whether the VM has gaps cannot be told from file sizes alone. Review `test_vm_validation.py` against `vm_validation.py` rule by rule in the test-quality pass.

### Differences that are intended (do not "fix")
- A removed VM disk is detached and stays as `unusedN`; a CT disk can be destroyed with `--destroy-removed-disks`.
- `boot_order` is never reset on a VM; `efi_disk` / `tpm` contents are immutable after creation; a disk may grow but not shrink or move.
- A VM allocating a disk uses `POST config` (a task), a CT `PUT config`; a VM has no SSH steps and no raw options.
- `_NUMBERED` / `_DISK` patterns differ because the slot names differ (`scsi0`, `virtio0`, `efidisk0`, `tpmstate0` against `mp0`, `unused0`).

### What held up
- The firewall is shared (`firewall.py`) and used by both kinds, with one rule set and one step builder.
- The registry (`GuestType`) is used consistently in `plan`, `apply` and the planfile checks; no generic module imports `ct_*` or `vm_*` directly for planning.
- The VM modules are about half the size of the CT modules for good reasons (no raw options, no mount-point / device handling, no bootstrap).
- Fixes for security finding 1, C1, K2 and C4 live in the generic `apply` / `tasks` code and cover both kinds at once. K3 (raw writes) is CT only.

### Fix checklist (not started)
- [ ] D1 one `step_problem`, shared helpers (do this together with security finding 1)
- [ ] D2 table-driven model skeleton (after C6)
- [ ] D3 `GuestKind.command` in `report_kept`, test for both kinds
- [ ] D4 capabilities on `GuestType`
- [ ] D5 review the VM tests rule by rule


## Still to analyse
Reliability, test quality, dependencies, plan-format compatibility, documentation accuracy, HCL input validation, performance, memory.
