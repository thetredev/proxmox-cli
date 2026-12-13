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
Not reviewed in this pass: `configure.py` (beyond `clean_env`), `pyinfra_connector`, `ct_raw` regexes, `selection`. These are covered by the follow-up pass (U1-U5) near the end of this file.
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

### 6. Lab credentials in `.gitlab-ci.yml`: accepted as safe until v0.2.0 (decision of the owner, not a finding)
- The commented-out `.test` job holds an API token and an SSH private key (both base64 or plain in the file, not repeated here). They belong to the owner's own PVE lab, which is not a secret environment, so they are treated as public.
- Decision: **until v0.2.0 (Linux support feature-complete) these CI credentials count as safe. Nobody needs to rotate, remove or scan for them before then.** Revisit at v0.2.0: move them to masked, protected CI/CD variables, remove the lines, and decide about history and a secret scanner then.
- Remaining note for that time: `.gitlab-ci.yml` is shipped in the sdist (DP1), so DP1's include list will keep it out anyway.
- This item is out of the fix order below, and a secret scanner must not be added as a "finding" for it.

### What held up
- Plan files: mode 0600, atomic write, HMAC with constant-time compare, size cap, kind check.
- Remote commands use `shlex.join`; scripts go on stdin; SSH host keys strict; key from the agent.
- Destroy and raw-option steps tightly validated; `clean_env` strips API credentials before pyinfra.

### Fix checklist (done; 6 deferred)
Each fix needs tests, README / `configs/ct.hcl` / AGENTS.md updates and `gen/genall.sh` as the last step.
- [x] 1 steps vs desired: `apply._require_steps_of_desired` plans `desired` again and requires equal steps (digest aside) when the stored steps run (not with `--hcl` / `--replan`, which plan again anyway). It runs after `_validate_steps`, so a forged shape is still refused with its own message. `destroy_volumes` is still taken from the stored steps (it is the user's choice at plan time); a destroy step stays limited to a volume the diff removes and `_validate_destroy_step`'s checks.
- [x] 2 redaction: names are matched by parts and words (`report.SECRET_PARTS`, `SECRET_WORDS`; `keyctl`, `ssh-public-keys` and `password_env` / `password_file` stay visible), and every value of `bootstrap.variables` is hidden.
- [x] 3 TLS origin rule: `PROXMOX_VERIFY_SSL`, `PROXMOX_CA_BUNDLE` and `PROXMOX_SSL_FINGERPRINT` must come from the token's origin. The SSH settings were left as they are: they cannot change which host the token goes to, and the host key is checked strictly.
- [x] 4 secret sources: `password_env` refuses the token variables (validation and apply); `password_file` refuses the plan key and `.env`, and warns outside the home directory.
- [x] 5 smaller items: dangling-link recursion (the key is written to a temporary file and linked into place; this also fixes K6), key owner check, `_Stream` keeps the last 1 MiB and no longer scans the whole buffer (also M3), `pve._pin_fingerprint` checks that the pin took effect, the header version must equal the payload's (PF3, in part). The header is still not covered by the HMAC: that needs a format change, which bumps `PLAN_VERSION`.
- [-] 6 deferred to v0.2.0 on purpose (see above)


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

### C5 notes: reserving an ID, and the stored config path
- **ID.** `cluster/nextid` only says which ID is free at that moment; Proxmox does not reserve it. The tool asks for one at apply time (`apply._next_vmid`) when the configuration has no `vmid`, and the create step comes right after. If another creator (web UI, another run, another tool) takes that ID in between, Proxmox refuses the create with "already exists": the apply stops at step 1 with nothing changed, and running it again picks a new ID. So the failure is clean and the window is short; a retry (ask again, up to three times, when the create fails because the ID is taken) would remove it. A `vmid` set in the file has no such race: the plan checks that it is free, and the apply checks again right before.
- **Config path.** `Plan.config_file` is the path as it was typed (`str(config_file)`, often relative). It is shown by `ct diff` and used by `workflow.apply_again`, the second round after an apply that left something over (the order of firewall rules, for one): that opens `Path(plan.config_file)` relative to where the apply runs and compares its hash with `config_sha256`. A diff file that is applied from another directory, or on another machine (the documented CI use), finds no file, prints "Not planning again: ... it is gone" and exits 1 although the first round worked. An absolute path also carries the user's directory names into a file made to travel. Options: keep the path for display but look for the file as given, then by its name in the current directory, and say where to run `ct apply CONFIG --plan` when it is not found; or store only the name.

### What held up
- Drift detection is sound: the state digest and `api_digest` come from one config read, and moved, re-IDed, deleted and kind-changed guests are all handled before any write.
- A create plan re-checks that the ID or name is still free.
- Selection (`--hcl`) always re-plans against the verified node and refuses to run a selector that picks nothing.
- The error text says how many steps ran and that nothing is rolled back; interrupts name the step that may or may not have taken effect.
- Power commands and `destroy` use the guest's own status (`with_current_status`) instead of the lagging cluster list, and wait for the guest to really be stopped or gone.
- The second round (`apply_again`) is bounded to one extra round and refuses when the config file changed.

### Fix checklist (done)
- [x] C1 digest before snapshot: `apply._ConfigLock` (only with snapshots, only when a step carries a digest) compares the digest read before the snapshot with the one the run expects, which is refreshed after every step, so the run's own changes do not trip it. The window left open is the snapshot task itself: Proxmox holds the guest's lock while it runs, so a writer is refused then, and only the time between the digest read and the snapshot call is unguarded (a snapshot call has no digest parameter, so it cannot be closed from this side). Checked on the lab (PVE 9.3.1, a throw-away CT 9190 created and destroyed by a temporary probe test run through `docker/e2e-alpine.sh`; the probe is deleted):
  - the GET answers carry a `digest`: `firewall/options` (once), and each item of `rules`, `aliases` and `ipset` (the items of an ipset carry one too);
  - a `PUT firewall/options` with a wrong digest is refused (500 "detected modified configuration - file changed by other user? Try again."); with the digest read just before it, it is accepted and the options' digest moves;
  - a `PUT firewall/rules/<pos>` with a wrong digest is refused (500);
  - a firewall write does **not** move the CT's config digest, so the firewall digests and the config digest are independent locks: the config lock does not protect the firewall and the other way round.
  So a firewall step can carry the digest it was planned against (read from the GET of its own resource, as `_ConfigLock` does for the config), and be refused if that resource changed. Measured on the lab (same probe approach, CT 9191): a snapshot moves the CT's config digest and leaves every firewall digest unchanged. Done: `firewall_steps` carries the digest of each object it writes (options, rules, aliases, IP set entries; not POST, not `DELETE ipset`, which the schema does not list), `ct_state` reads them into `CurrentCt.firewall_digests`, `apply._with_fresh_digest` changes only config writes, and `StatefulApi` refuses a stale firewall digest with Proxmox's 500 text. Firewall digests are read at plan time and not re-read around a snapshot: a firewall object changed after the plan is refused by Proxmox at its write, which is the point of the digest.
- [x] C2 a failed removal after a good change is a warning, the name stays in `kept`; `finish` carries on and the nested "removed" message is only printed if all were removed.
- [x] C3 the name goes into `kept` before the POST; after a clean failure it is dropped unless the snapshot list shows it (or cannot be read); a timeout (`TaskUnfinished`) or Ctrl-C keeps it.
- [x] C4 transient failures of a look at a task are repeated (5 in a row); the timeout and give-up messages say the task may still be running. Retries of the calls that start a task: done only for the refusal because of a lock (K2, Proxmox refuses those before doing anything); other failures of a call that starts a task are still not repeated (see R1).
- [x] C5, decided with the owner:
  - `--replan` asks before it applies the plan it made again (shown first; `--yes` answers yes, `--force` does not ask) and before it resumes a bootstrap. Done: `ApplyOptions.confirm_replan`, `prompts.replan_confirmer`.
  - `--replan` resumes a failed bootstrap of an existing CT, confirmed or forced. Done. The place where it stopped is read from the snapshot that the failed run kept before the failed script (`bootstrap script N/M`, `bootstrap boot script N/M`), so it needs a run with snapshots; the scripts before it are not run again, the failed one is, and the snapshots of the failed run are removed after the resume worked (the one exception to "only snapshots of this run are removed"). `--replan` now also goes with `--plan`, because `ct apply CONFIG --plan` is how the second run of a CT that exists looks.
  - A taken ID: done. `ApplyOptions.choose_vmid` / `prompts.vmid_chooser` ask `<noun> ID N is already in use. Use ID: [next]` (the default is what `cluster/nextid` answers; Enter takes it, `--yes` / `--force` take it without asking, no terminal and no `--yes` is an error). Two cases in `apply.py`: a fixed `vmid` that is used by the time of the apply (`_with_free_vmid`: the plan is made again with the chosen ID, which has to pass its checks), and an ID from `cluster/nextid` that was taken meanwhile (`_run_steps` raises `_IdTaken` when step 1 fails and another guest, not one with the plan's hostname, holds the ID; the apply goes on with the chosen ID). Without a chooser (library use) both stay errors.
  - The stored config path: done. The path is kept as it is; when the second round finds no file at it, nothing is looked for elsewhere: it says the file was not found, that the first round was applied, and to apply the configuration file with `--plan` giving its path (for CI: put the path in the job).
  - Kept on purpose (decided with the owner): the config path that `--trust-plan` lets a forged plan choose. Its hash must match the file's, and the result is planned and validated again.
- [x] C6 `tests/stateful_pve.py` (`StatefulApi`: a `FakeApi` that keeps state: `PUT config` with the `digest` lock and the `delete` list, `PUT resize`, the firewall of a guest (options, rules, aliases, IP sets and entries), the creation of a CT or VM (disks allocated, MACs made up, create-only parameters left out) and, with `shell=`, the `devN:` lines of the CT's config file; the raw `lxc.*` lines are `FakeShell`'s) and `tests/test_convergence.py`: plan -> apply -> plan finds no changes and no steps for one-line edits of the almalinux CT and the debian VM, for a CT and a VM created with every option of `tests/ct/snippet.hcl` / `tests/vm/snippet.hcl`, for each of them changed into a minimal guest (everything reset), and for 15 / 11 one-line changes of the full CT / VM (firewall options, rules, aliases, IP sets, raw options, devices, disks). The fake refuses a parameter name that the real API does not define, and a value it would refuse (`tests/pve_api_schema.py`, driven by `tests/pve_api_data.py`: the API schema gathered from the lab VM, Proxmox VE 9.3.1, 2026-12-13T14:31:15Z, by `pytest --end-to-end-only --write-api-schema`, developer-only; it checks names, required parameters, types, ranges, allowed words, patterns, property-string keys and the named formats it knows (MAC, tags, IP configuration, disk size, DNS name, config IDs, ...)). It also keeps a guest's `lock` (also the one a snapshot, rollback, snapshot removal or create task holds until its status has been seen stopped; every change is refused with "CT is locked (backup)"), tasks (`task_polls` answers "running" that often; `fail_task` makes the next task of a call fail, and the change is then not made) the power calls (`status/start|stop|shutdown|reboot`: wrong state refused, status in the cluster resources changes), `DELETE` of a guest (refused while running; config, firewall, snapshots, listing and config file go) and snapshots (a copy of the config and of the CT's config file, the config digest moves as Proxmox's does, rollback restores both). `tests/test_stateful_fake.py` tests the fake and applies against it: snapshots atomic and nested, a failed step that keeps its snapshot and a rollback, applying again what a failed apply left, slow tasks, a locked guest, and somebody else's change after the plan. **It found two bugs, both fixed:** a CT that has a `hookscript` or `timezone` and whose file drops it ended as an internal error / a bogus check (`ct_checks.run_checks` looked up `None`), and a VM `cpu { numa = true }` was sent as a boolean, which `step_problem` refuses at apply time (`vm_params` now converts it with `api_value`; the old test compared `1 == True`).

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

### Fix checklist (done)
- [x] K1 see C1 (fixed by C1: the fresh digest is checked against the one the run expects, and firewall writes carry their own digests)
- [x] K2 wait and retry on guest locks: `tasks.run_task` waits for a guest's `lock` to go (`_wait_for_unlock`, up to `Timing.lock_timeout` = 600 s, the holder named in the timeout message) and makes the call again, up to `MAX_LOCK_RETRIES` = 3 times. It covers every call that goes through `run_task` (apply steps, snapshots, power, destroy). Only a refusal that names a lock on a guest's own path is repeated, because Proxmox refuses it before it does anything.
- [x] K3 refuse raw writes while `lock:` is set: the write script checks the main section (not the `[snapshot]` / `[pve:pending]` sections) for a `lock:` line after taking the flock, and exits 5 with "the CT is locked (<value>) by Proxmox; nothing was written" (`ssh.EXIT_LOCKED`). Tests run the script for real (`tests/test_ssh.py`).
- [x] K4 rollback prompt shows description and age: the question shows `"<description>", <age>` (`snapshot.snapshot_detail`); a snapshot less than a minute old says that another run may still use it; a guest with a `lock:` line is refused before the question. The default snapshot is still the newest one (not changed).
- [x] K5 re-read the disk list before `DELETE`: after the confirmation and any stop, `run_destroy` reads the config again and stops with "the disks of … changed after they were shown; nothing was destroyed" if the referenced disks differ (`tests/test_cli_vm.py`).
- [x] K6 atomic key creation (security item 5: written to a temporary file and linked into place)
- [x] K7 snapshot name uniqueness: the stamp is UTC and each run adds a random 3-byte suffix (`proxmox-YYYYmmdd-HHMMSS-<6 hex>-<n>`, 8 + 15 + 7 + 3 characters at most, within Proxmox's 40). Two runs in the same second therefore cannot pick the same name. Tests pin the suffix (`FIRST_RUN`).
- [x] K8 decided: no per-guest lock for now. K1 and K2 are fixed (the digest check and the lock wait), and K3 now refuses a raw write while Proxmox holds a lock. What remains is two `ct configure` runs against one CT (pyinfra takes no lock) and two applies whose plans are both still valid. The README's "Run one change per guest at a time" says so. Revisit if CI is expected to run two configures on one CT in parallel: then a per-guest `flock` on the node, taken by the SSH path, is the cheapest option.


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

### Fix checklist (done)
- [x] D1 one `step_problem`, shared helpers (done with security finding 1). `src/proxmox/step_check.py`: `check_step(step, node, vmid, spec)` with a `StepSpec` per kind (kind, shapes, numbered and disk patterns, whether a secret root password is allowed); `ct_params.step_problem` and `vm_params.step_problem` are now one line each. The helpers `_api_names` / `_api_pairs` and the validators (`_validate_startup`, `_validate_memory`, `_validate_networks`) were NOT moved: they differ per kind (the CT's `first=` order, the VM's disk and NIC sets and its own option names), so sharing them would hide the differences rather than remove a copy. Finding 1 status: its fix still holds (`apply._require_steps_of_desired` compares the steps with those `desired` gives, and it runs whether or not `--trust-plan` was given; `test_a_forged_create_step_is_refused_even_though_each_part_looks_fine`); `step_check` is the value-independent check in front of it, and now also refuses percent-encoded dot segments.
- [x] D2 table-driven model skeleton. Second step: `canonicalize` and `config_from_api` of both kinds now use the shared steps in `model_common` (`canonical_scalars`, `canonical_blocks`, `labelled`, `read_scalars`: the scalars and the description rule, the single-section blocks, the labelled collections); tests in `tests/test_model_common.py`. What stays per kind, on purpose: the conversions that differ (CT: `lxc` raw lines, `devN`, bootstrap script order, DNS domains, `mp`/`net` slots; VM: disks and CD-ROM skipping, MAC addresses and models, `boot` order, `hotplug`, EFI and TPM disks). A new plain option is a schema entry only, as before. A new block or collection still needs one line in each kind's `canonicalize` and `config_from_api`. First step (earlier): `layout.py` `src/proxmox/layout.py`: `Layout`, `Item`, `diff_layout` and `complete_layout` are the one skeleton (scalars, create-only keys, blocks, items with their defaults, resets, then the firewall) that `ct_model.diff_config` / `complete_with_defaults` and `vm_model.diff_config` / `complete_with_defaults` now call; the VM's disk comparison is an `Item` `compare`. Tests: the existing model tests cover both kinds through these functions; the full suite passes.
- [x] D3 `GuestKind.command` in `report_kept` and `--snapshots` help, test for both kinds (`test_snapshot.py`, `test_cli_vm.py`)
- [x] D4 capabilities on `GuestType`. `guest_types.Capabilities` (`bootstrap`, `configure`, `selection`, `raw_options`, `removed_disks_destroyed`, and a `ping` property: bootstrap or configure) is the field `capabilities` of `GuestType`: all on for `CT_TYPE`, all off for `VM_TYPE`. The CLI reads it: `parser._add_apply_options(parser, capabilities)` leaves out the options of a feature the kind lacks and sets their defaults, `--hcl` on diff and `--destroy-removed-disks` follow the flags too. `apply._validate_steps` refuses an SSH step without `raw_options` and a DESTROY step without `removed_disks_destroyed`, and `commands._live_definition` reads `raw_options` (show's SSH login). Tests: `test_guest_types.py` (the two tables, `ping`), `test_vm_planning.py` (the capability decides which steps are refused, not the kind), `test_cli_capabilities.py` (each option set by its own flag, and the full tree for `diff --hcl` and `plan --destroy-removed-disks`). Still on the kind on purpose: the `ostemplate` / `password` texts of show and the noun in messages.
- [x] D5 review the VM tests rule by rule: the same result as T5. Each raise site of `vm_validation.py` has a message test in `test_vm_validation.py`; the loose table rows were tightened (`tags`, `efi_disk`, disk `size`, `vlan_tag`), and the test helper now has a `base` for top-level rules. No VM rule lacks a test.


## Reliability pass (done)

Reviewed: `pve.create_client` (and proxmoxer's backend), `ssh` / `ssh_session` (connect, run, collect, close), `bootstrap` (`_run`, mounts), `configure` (subprocesses, probes), `cli/main.py` (exit codes), file writes (`planfile`, `scaffold`, `run_import`), `remote`, signal handling.
Run offline: `proxmox vm init` / `ct init` into bad directories, `ct validate` on invalid, binary, directory and missing files, `proxmox man` without `man` installed, and an inspection of proxmoxer 2.3.0's signature. Nothing was run against a node.

### R1. Every API call has a fixed 5 second timeout (medium)
- `pve.create_client` passes no `timeout`. proxmoxer 2.3.0's HTTPS backend defaults to `timeout=5` (confirmed from `Backend.__init__`), for connecting and reading, and nothing in the settings changes it.
- A busy node, a large `cluster/resources`, or a call that works synchronously (config updates) can exceed 5 s. The result is a `ReadTimeout`, shown as `error: ... Read timed out`.
- For a write this is the C4 situation again: the call may well have taken effect, the message does not say so, and nothing is retried or re-read.
- Fix: pass an explicit timeout (for example connect 10 s, read 60 s) with `PROXMOX_API_TIMEOUT` to change it; retry GETs; for POST / PUT / DELETE say "may or may not have taken effect" and re-read before reporting.

### R2. SIGTERM and SIGHUP skip all cleanup (medium)
- There is no `signal` handling anywhere in `src/proxmox`. Ctrl-C is handled (`KeyboardInterrupt` -> `report_kept`, `finally` blocks, exit 130), but `kill`, a CI job cancel (SIGTERM) or a closed terminal (SIGHUP) ends the process at once.
- `bootstrap._run_chroot`'s `finally: _unmount(...)` does not run, so the CT stays mounted and therefore locked (`CT is locked (mounted)`) until someone runs `pct unmount`. `Snapshots.run` does not name the snapshots that are kept, and `apply_plan` does not say how far it got.
- Fix: install handlers for SIGTERM and SIGHUP in `cli.main.main` that raise the same exception Ctrl-C does (`KeyboardInterrupt`), with exit codes 143 / 129.

### R3. A script that times out keeps running on the node (medium)
- The bootstrap timeout is checked locally in `_collect`; on a timeout the channel is closed and `ShellError` is raised ("abandoned", as the docstring says). Nothing on the node limits the script: the commands are `systemd-nspawn ... sh -e -c` and `pct exec ...` with no `timeout`.
- The `finally` then runs `pct unmount`, which fails while the script still uses the file system. That is only logged as a warning, so the CT stays mounted and locked while the abandoned script keeps writing into its root file system, unsupervised, after the tool has reported a failure.
- `check_internet` already wraps `ping` in the node's `timeout` (exit status 124 is handled), so the pattern exists.
- Fix: run bootstrap commands under `timeout -k 10 <seconds>` on the node and treat status 124 as the timeout. When `pct unmount` fails after a failed script, report it as an error with the command to run, not as a warning.

### R4. File system errors end as "internal error", exit 2 (medium-low)
- `user_errors()` has no `OSError`, so any I/O error that a command does not convert is reported as `internal error: ... (run with --debug for details)` with exit 2, which AGENTS.md reserves for bugs.
- Confirmed: `proxmox vm init --name x /nonexistent/dir` gives `PermissionError`, `proxmox ct init --name x /proc/foo` gives `FileNotFoundError`, and `ct init --name x <a file>` gives `FileExistsError`; all exit 2.
- By reading: `ct import` (`run_import`) uses `path.write_text` with no handler either, for an unwritable directory or a full disk.
- Fix: convert at the source (`scaffold`, `run_import`) to `ConfigError("cannot write X: <reason>")`, and consider mapping `OSError` in `main` as a last resort to `error:` with exit 1.

### R5. File writes can leave partial or unexpected files (low)
- `run_import` and `scaffold_*` check `exists()` and then write. That is a race, and it follows symlinks: a dangling symlink at the target passes `exists()` and the write creates its target. Use exclusive creation (`open(path, "x")`, or `O_EXCL | O_NOFOLLOW`).
- `scaffold_ct` writes `NAME.hcl` first and `infra/deploy.py` second; if the second write fails, `NAME.hcl` stays and a retry says "already exists". Write both to temporary names and move them into place, or remove what was written on failure.
- `planfile.write_plan`: the temporary file `.<name>.XXXX` holds the whole plan, including a root password in the steps. If the process is interrupted between `mkstemp` and `os.replace` (Ctrl-C, SIGTERM, R2) the file stays behind. The error path's `os.unlink(temporary)` can also raise and hide the original error. Use `try / finally` with `contextlib.suppress(FileNotFoundError)`, catching `BaseException`.

### R6. No keepalive on the SSH connection (medium-low)
- Neither `PublicKeySession` nor `NodeShell` sets a keepalive (`set_keepalive` appears nowhere). If the connection goes half open (NAT timeout, laptop sleep, VPN switch) during a long script, `_collect` waits for output that never comes until the local deadline: the default is `bootstrap.SCRIPT_TIMEOUT` = 1800 s, up to `MAX_SCRIPT_TIMEOUT`.
- Fix: `transport.set_keepalive(30)` after connecting, and treat a dead transport (`not transport.is_active()`) in `_collect` as a `ShellError` at once.

### R7. Smaller items (low)
- `configure.inventory_has_hosts` runs the user's inventory file in a subprocess with no timeout (a file that hangs hangs the command); `run_pyinfra` also has none, which is acceptable for an interactive deploy but should be documented.
- `NodeShell` and `PublicKeySession` have no `close()`; sessions end with the process. Fine for a short-lived command, but a library user or a test that opens many shells leaks transports.
- `ct exec` and `configure` return the inner command's exit status, which can be 1, 2 or 130, the same numbers the tool uses for errors, internal errors and interrupts. This is inherent to passing a status through; worth one sentence in the README.
- Piping a large result to a command that exits early (`proxmox ct show ID | head`) was not tested here (it needs a node); `print` raises `BrokenPipeError`, which `main` would report as an internal error. Handle `BrokenPipeError` in `main` (exit quietly, as `ls | head` does).

### What held up
- Exit codes: 0 / 1 / 2 / 130 as documented; user errors are `error: ...` with control characters made safe (`sanitize`); invalid, binary, directory and missing config files all give a clear `error:` and exit 1 (tested).
- A missing `man` or `ssh` is a `ConfigError` with a clear message (`run_man`, `run_local`); both were tested or read.
- Every SSH command has a timeout (default 120 s); `proxmox check` uses 30 s; the connect timeout is 10 s; the ping in the CT is limited to 30 s on the node.
- Waits take a `Timing` and are bounded (`wait_until`, `wait_until_online`, the stop / gone waits), and they never sleep in tests.
- Plan files and the plan key are created with restrictive modes; `write_plan` replaces the target atomically.
- `Snapshots.run` names kept snapshots on every failure path it can see (status or exception, including `KeyboardInterrupt`).

### Fix checklist (done)
- [x] R1 API timeout setting, retry GETs, wording for writes: `PROXMOX_API_TIMEOUT` (seconds, 1 to 3600, default 60; the connect timeout is 10 s, `pve.CONNECT_TIMEOUT`), passed to proxmoxer as `(connect, read)`. A GET that gets no answer or a 5xx is tried up to `GET_ATTEMPTS` = 3 times, pauses of 1 s and 2 s (`GET_PAUSE`, injectable `sleep`). A change (POST / PUT / DELETE) is never repeated; one that gets no answer raises `pve.UnknownOutcome`: "POST <path> got no answer (...): it may or may not have taken effect; check the state of the guest before repeating the command", which `run_task` wraps with the failure text. Done (option b, decided with the owner): after a change gets no answer, `tasks.run_task` reads the guest once more and reports what it shows (`_state_now`): a settings write names the settings already in place or not as written, a guest delete says whether the guest is gone. A read that fails too leaves the error as it was. The change itself is still never repeated. Tests: `tests/test_tasks.py` (the last six tests). Tests: `tests/test_pve.py`, `tests/test_config.py`, `tests/test_tasks.py`.
- [x] R2 SIGTERM / SIGHUP handlers: `interrupts.py` raises `Terminated`, a `KeyboardInterrupt`, while a command runs, so the cleanup that handles Ctrl-C (bootstrap's unmount, the kept snapshots, `ApplyInterrupted`) runs for them too; exit 143 (SIGTERM) / 129 (SIGHUP). Tests: `tests/test_interrupts.py` (a real `SIGTERM` to the process; handlers restored), `test_cli.py` (exit status, cleanup ran), `test_apply.py` (status carried by `ApplyInterrupted`). Limit: a second signal during the cleanup raises again inside it, as a second Ctrl-C does.
- [x] R3 node-side `timeout` for bootstrap scripts: every script runs as `timeout -k 10 <seconds> ...` on the node, the tool waits 30 s longer, status 124 is reported as "ran longer than N seconds and was stopped on the node". Unmount: a failure after good scripts is an error (`pct unmount N failed ...; run pct unmount N`); after a failed script it is logged and the script's error is raised. Limits: a `boot` script runs under `pct exec`, so the node's stop ends that client but may leave processes started inside the CT running; a script that exits 124 itself is reported the same way; `timeout` must exist on the node (coreutils, standard on PVE).
- [x] R4 `OSError` -> `ConfigError` (scaffold, import) and a catch-all in `main`: `scaffold.create_file` turns an unwritable target into `ConfigError("cannot write <path>: <reason>")` (used by `ct init`, `vm init` and `ct import`); `main` reports any other `OSError` as `error: <path>: <reason>` with exit 1, and `--debug` re-raises it. Behaviour change: such errors exit 1, not 2. Tests: `tests/test_scaffold.py`, `tests/test_cli.py`.
- [x] R5 exclusive creation, atomic scaffold, temp-file cleanup in `write_plan`: `create_file` creates with `open("x")`, so a dangling symlink is "already exists" and nothing is written through it. `scaffold_ct` takes back the config it made when the deploy file cannot be made (a retry then works); a deploy file that exists is kept, also when it appears in between. `write_plan` removes its temporary file on any error and on an interrupt (`BaseException`), and a failing removal does not hide the write's error. Tests: `tests/test_scaffold.py`, `tests/test_planfile.py`.
- [x] R6 SSH keepalive and dead-transport detection: a keepalive every 30 s (`ssh_session.KEEPALIVE_INTERVAL`), and `_collect` gives up at once with "the connection to the node was lost while <command> ran; it may still run" when `transport.is_active()` is False, instead of waiting for the deadline. Limit: paramiko does not check the keepalive replies. A path that goes silent without a reset is noticed only when TCP gives up on it, which closes the socket. Tests: `tests/test_ssh.py`.
- [x] R7 smaller items, `BrokenPipeError`: the inventory probe has a 60 s timeout (`configure.INVENTORY_TIMEOUT`, a hang is a `ConfigError`); `NodeShell.close()` and `PublicKeySession.close()` close the connection (the next command reconnects); `main` exits 1 quietly on `BrokenPipeError` and points stdout at the null device so the flush at exit does not fail again; the README says that the exit status of `ct exec` and `configure` is the command's, and that the pyinfra deploy has no time limit. Tests: `tests/test_configure.py`, `tests/test_ssh.py`, `tests/test_cli.py`.


## Test quality pass (done)

Method:
- Mutation experiment: 20 hand-picked one-line bugs in security- and correctness-critical code (signature check, drift check, step validation, redaction, TLS origin rule, task status, snapshot removal, digest refresh, destroy guards, SSH host keys, terminal escapes, secret sources, ...) applied one at a time to a throw-away copy of the repository (`/tmp`, removed afterwards; the working tree was never touched), each followed by `pytest --no-cov -x` (no end-to-end tests, as AGENTS.md requires; the suite takes about 30 s: 4,288 passed, 166 skipped).
- A scan of the test files with `ast` (assertions, `pytest.raises` without `match`), a read of `FakeApi`, and a rule-by-rule look at `test_vm_validation.py`.
- The sample is small and chosen by me, so the score is a signal, not a measurement. Nothing was run against a node.

Result: 19 of 20 mutants were killed, by a test that names the behaviour (for example `test_a_changed_node_stops_the_apply_without_force`, `test_the_script_refuses_a_file_that_changed`). The one that survived is T1.

### T1. The `..` guard in `step_problem` is untested, in both kinds (medium)
- `if ".." in below.split("/")` in `ct_params.step_problem` and in `vm_params.step_problem` can be replaced by `if False` and all 4,288 tests still pass (checked for each copy separately).
- It matters: the firewall step shapes accept any name (`firewall/aliases/[^/]+`, `firewall/ipset/[^/]+/[^/]+(?:/[0-9]+)?`), and `firewall/ipset/../..` and `firewall/aliases/..` both fullmatch a shape (checked). urllib3 removes dot segments from a URL path (`parse_url` turns `.../lxc/100/firewall/ipset/../..` into `/api2/json/nodes/pve/lxc/100/`), so without the guard a forged `DELETE` step would be sent to `nodes/<node>/lxc/<id>/`, the call that destroys the CT. With the guard, the three paths I tried are refused.
- So the only defence against that is a line no test notices. This ties into security finding 1 and D1.
- Fix: parametrised tests of `step_problem` (both kinds) with `..` in each shape's position, `%2e%2e`, a double slash and an empty segment; and a direct test that each firewall step shape rejects them. Do this before refactoring `step_problem` (D1).

### T2. The fakes cannot tell a wrong call from a right one (medium)
- `FakeApi` answers every write with `None` (or a canned value) whatever the path or parameters, has no state, no digest lock, no guest `lock:` and no task queue. A step with a wrong parameter name or format passes every unit test; only the end-to-end lab, which is developer-only, would see Proxmox reject it.
- This is the same gap as C6 (no unit test of plan -> apply -> plan) seen from the test side.
- Fix: a stateful `FakeApi` (apply writes to its stored config, honour `digest`, reject parameters that are not in the real API's schema, an optional `lock:`) shared by the CT and VM tests. It would also make C1, K1, K2 and K3 testable.

### T3. Some tests pin behaviour that this plan calls a bug (low, but it will bite)
- `test_snapshot.py::test_every_step_of_an_update_is_guarded_and_the_digest_follows_the_snapshot` asserts that the digest is refreshed after the snapshot (it killed the mutant that removed that). That is exactly C1. The fix for C1 has to change this test on purpose; expect it to fail, and write the new expectation (compare before the snapshot, then refresh) first.
- Likewise, any fix for R4 (exit codes for I/O errors), R2 (signals) and R1 (timeouts) needs new tests: today none covers them (no test sends a signal, none asserts the exit status of `init` into an unwritable directory, none asserts the timeout passed to proxmoxer).

### T4. Assertion style (low)
- By `ast`: 1,988 test functions; 315 have no direct `assert`. Sampled ones are helper-based (`assert_invalid(...)`, `invalid(...)`, `assert_valid`) or "must not raise" tests, so this is mostly fine.
- 70 of 375 `pytest.raises` have no `match` (most in `test_configure.py` 17, `test_apply.py` 14, `test_power.py` 5). Several are `StateChangedError` / `ApplyError`; they pass for any message of that type. Check that each has a follow-up assertion on the message or the state, and add `match` where it has none.
- Some table rows match loosely (`"storage"`, `"size"`, `"vlan_tag"` in `test_vm_validation.py`), so a row passes for any message that contains the word.

### T5. D5 revisited: the VM validation tests are less thin than the file sizes suggested (informational)
- `vm_validation.py` has 6 raise sites of its own; the rest goes through `validation_common`, which the CT tests cover. `test_vm_validation.py` is table-driven with message matches (top level, blocks, disks, networks, duplicates), and every VM option is exercised by `snippet.hcl`.
- D5 can be downgraded to "the loose `match` strings in T4", unless D1 moves more rules out of the VM module (which makes this better, not worse).

### What held up
- Security- and convergence-critical behaviour is well pinned: signature, drift, step method and destroy guards, snapshot ownership, redaction, TLS origin rule, SSH host keys, terminal escapes and secret sources each have a test that fails when the code is broken (19 of 20).
- The tests are deterministic: autouse guards forbid real clients, sockets and sleeping, so a failure is not flaky.
- The coverage gate (98, at 100 % lines and branches) plus schema-exhaustiveness tests (`assert_uses_every_schema_option`, `test_schema.py`) keep new options from being added without tests.
- The end-to-end suite is large and organised by risk (snapshots, command paths, `--hcl`, VMs); AGENTS.md names what is not yet run (VM power commands, VM snapshot / rollback).

### Fix checklist (done)
- [x] T1 tests for `..` and other path tricks, both kinds (`tests/test_step_check.py`: every call shape of both kinds with `..`, `%2e%2e` (any case), `.%2e`, `%2f..`, `%5c..`, an empty segment and a slash inserted at every position; disabling the guard makes 4 of them fail). Finding: `%2e%2e` in an alias or ipset name was accepted before; it is refused now (the guard decodes each segment first).
- [x] T2 stateful `FakeApi` (also unblocks C6, C1, K1-K3): config, resize, firewall and create writes with the digest lock, a guest's `lock` (also the ones Proxmox's own snapshot / rollback / create tasks hold), tasks, snapshots, start / stop / shutdown / reboot and destroy are done (`tests/stateful_pve.py`), and every write is checked against the API schema gathered from the lab (`tests/pve_api_data.py`, `tests/pve_api_gather.py`; Proxmox VE 9.3.1, 2026-12-13T14:31:15Z; regenerate with `pytest --end-to-end-only --write-api-schema`, developer-only; `tests/e2e/test_lab_api_schema.py` fails when the lab's schema differs from the file). Not done: a `backup` lock (no backup call is modelled), formats the schema names but does not spell out (only the ones `pve_api_schema.py` implements are checked), and the other calls (migrate, clone, move disk).
- [x] T3 write the new expectations before changing C1, R1, R2, R4. Checked before the changes were made: each of them already has its expectation in the suite, so nothing was left to write: C1 `test_snapshot.py::test_every_step_of_an_update_is_guarded_and_the_digest_follows_the_snapshot` (the digest is refreshed after the snapshot), R1 `test_pve.py` (the timeout tuple, retries of GETs, `UnknownOutcome` for a change with no answer), R2 `test_interrupts.py` (`Terminated`, exit 128 + signal), R4 `test_cli.py` (an `OSError` is `error: <path>: <reason>`, exit 1).
- [x] T4 add `match` / follow-up assertions; tighten loose table rows. 510 `pytest.raises` calls; about 50 got a `match` in this pass, and the last five that checked only a type got one too. Left without `match` on purpose (36): 32 `SystemExit` and 3 `KeyboardInterrupt`, which check the exit status (the status is their message), and 1 `Terminated`. The four `SystemExit` tests that had no follow-up assertion now check the exit status. The loose table rows in `test_vm_validation.py` now name the rule.
- [x] T5 re-check D5 after D1 (the rule-by-rule review is recorded under D5).


## Dependencies and supply chain pass (done)

Reviewed: `pyproject.toml`, `uv.lock` (read with `tomllib`; `uv lock --check --offline` passes), the installed metadata of the main packages, the imports in `src/` and `tests/`, `.gitlab-ci.yml`, `docker/Dockerfile`, `versioning.py`, and the build output: I built the sdist and the wheel offline into temporary directories (removed afterwards) and listed their contents. Nothing was installed, published or sent anywhere.
Not done: a vulnerability audit. `uv audit` / `pip-audit` send the package list to an external service, so I left that for you to decide (see DP6).

Facts:
- Runtime: 8 direct dependencies (`lark`, `msgpack`, `paramiko`, `proxmoxer`, `pyinfra`, `python-dotenv`, `python-hcl2`, `requests`), 55 packages in the runtime tree, 79 in the lock with the dev and docs groups. All come from the PyPI registry; every wheel and sdist has a hash; CI installs with `uv sync --locked`.
- Every lower bound equals the locked version (for example `paramiko>=5.1.0` locked at 5.1.0), and none of the runtime dependencies has an upper bound.
- `proxmoxer` 2.3.0 declares no dependencies of its own, so the direct `requests` and `paramiko` entries are needed and correct; `pyinfra` 3.11.3 caps `paramiko<6`.
- All 8 direct dependencies are really imported (`lark.exceptions`, `dotenv.dotenv_values`, `hcl2`, ...); none is unused.

### DP1. A local build ships files that are not in git (medium)
- `uv build` on this working tree produced an sdist of 501 files that includes `.claude/settings.local.json`, `.claude/scheduled_tasks.lock` and 148 files of `.cache/` (untracked and not ignored by the root `.gitignore`; hatchling reads only that one), plus the internal documents `AGENTS.md`, `PLAN_*.md` (including this analysis), the tests, `docker/`, `.gitlab-ci.yml` and `docs/`. I did not open `settings.local.json`; AGENTS.md says it must never be committed.
- A CI build starts from a clean checkout, so the exposure is a build on a developer machine, and the publish job that the CI file lists as a TODO. The wheel is clean (64 files: the package and the three manual pages).
- Fix: an explicit `[tool.hatch.build.targets.sdist] include = [...]` (source, `README.md`, `LICENSE`, `pyproject.toml`, `versioning.py`, and the tests if wanted) instead of "everything not ignored"; publish only from CI.

### DP2. No upper bounds on the packages this tool is built against (medium-low)
- `pip install proxmox-cli` ignores `uv.lock` and takes the newest `proxmoxer`, `pyinfra`, `paramiko` and `python-hcl2`. This code depends on details of all four: a subclass of proxmoxer's `SshParamikoSession`, pyinfra's `BaseConnector` / `connectors.util`, and the `python-hcl2` parser's heredoc escaping (AGENTS.md documents it).
- Because the floors equal the locked versions, no older release is tested either.
- Fix: caps at the next major (`proxmoxer<3`, `pyinfra<4`, `paramiko<6`, `python-hcl2<9`); a CI job with `uv sync --resolution lowest-direct` and a scheduled job that upgrades the lock and runs the suite, so a break shows up before a user hits it.

### DP3. The unit tests cannot see a break in the libraries' internals (medium-low)
- The code uses `api._store["session"]` (`pve.py`: fingerprint pinning), `SshParamikoSession._connect` / `ssh_client` (`ssh_session.py`) and pyinfra's connector classes. `tests/conftest.py` fakes `_store` itself, so an upgrade that renames it passes every unit test and silently drops certificate pinning (see security finding 5).
- Fix: a unit test per internal that checks the real class (introspection only, no network): the attribute or method exists with the expected shape. It fails at upgrade time, in CI, instead of in the lab or in production.

### DP4. The build requirements are unpinned (low-medium)
- `build-system.requires = ["hatchling", "hatch-vcs"]` has no bounds, and `versioning.py` imports `setuptools_scm` directly (it comes in through `hatch-vcs`; the dev group's `setuptools-scm>=10.3.4` does not apply to an isolated build). A new `setuptools-scm` or `hatchling` major can break every build without any change in this repository.
- Fix: list `setuptools-scm` explicitly and bound all three (for example `setuptools-scm>=10,<11`).
- Checked and fine: a wheel builds from the sdist in a directory without git (setuptools-scm falls back to `PKG-INFO`), so the version survives a source install.

### DP5. Python 3.15 only (informational, with a cost)
- `requires-python >=3.15`, 18 `lazy import` lines (PEP 810 syntax). Every tool that reads the source needs a 3.15 parser: the `ast` module of Python 3.14 raises `SyntaxError` on these files (I hit this while measuring duplication). That matters for code scanners, mutation tools and documentation generators.
- Users need a 3.15 interpreter (uv can fetch one). AGENTS.md pins `cpython-3.15.2`; the CI images are `python3.15`.
- Nothing to fix; add a line to the README install section and check each new tool for 3.15 support before adopting it.

### DP6. No automated dependency, vulnerability or image hygiene (low-medium)
- `.gitlab-ci.yml` has no audit, renovate or dependabot step (no match for audit / renovate / sbom / outdated), no scheduled upgrade job, and no build, publish or install-from-package job (listed as TODOs in the file).
- Images are tags, not digests: `astral/uv:python3.15-alpine3.23`, `alpine:3.25`; `apk add` is unpinned, and the e2e Dockerfile builds on the same floating tag.
- Fix: a scheduled pipeline that runs `uv audit` (or `pip-audit`) against `uv.lock` and a lock upgrade with the suite; a renovate-style bot for `uv.lock` and the image tags; pin the images by digest when a release job exists. Decide first whether sending the package list to the audit service is acceptable for this project.

### DP7. Smaller items (low)
- Test and docs tools are loose (`pytest`, `pytest-cov` without bounds; `zensical>=0.0.34` is a 0.x project). The lock holds them, so only a lock upgrade moves them; keep upgrades deliberate, as is done for `ty==1.2.0`.
- `python-dotenv` is used for one call (`dotenv_values`); the 8 packages are all small, but `pyinfra` brings the largest tree (gevent, greenlet, cryptography, pydantic, rich, ...). The lazy imports keep that out of the offline commands, which is the right trade.

### What held up
- Lock file complete and consistent with `pyproject.toml`; hashes present; all packages from the registry; `uv sync --locked` in CI.
- The lazy-import invariant is applied everywhere (18 lines); network libraries load only when a command needs them.
- The wheel is minimal and clean; the version works from git and from an sdist.
- Direct dependencies are declared and used, with no reliance on transitive imports except `setuptools_scm` (DP4).

### Fix checklist (done)
- [x] DP1 explicit sdist include list
- [x] DP2 upper bounds (`paramiko<6`, `proxmoxer<3`, `pyinfra<4`, `python-hcl2<9`) and lower bounds on the dev tools, so `uv sync --resolution lowest-direct` installs; the suite passes there (4687 passed, measured in a copy of the repository). The CI jobs are written as commented-out jobs at the bottom of `.gitlab-ci.yml` (`unit-tests-lowest`, `upgrade-lock-and-test`), meant for the future; they are not active. The upgrade job tests the new lock but does not yet open a merge request with it.
- [x] DP3 `tests/test_library_internals.py` checks the real proxmoxer, paramiko and pyinfra classes and signatures the code uses (no network)
- [x] DP4 build requirements bounded (`hatchling>=1.33.0,<2`, `setuptools-scm>=10.3.4,<11`); hatch-vcs removed (not used)
- [x] DP5 README install section says that Python 3.15 is required and why
- [x] DP6 audit: `audit` job (scheduled, non-blocking, commented out at the bottom of `.gitlab-ci.yml`), accepted by the owner. Not done: a renovate-style bot and pinning the images by digest (both belong to the release job, which does not exist yet)
- [x] DP7 AGENTS.md: upgrades are deliberate, the caps and lower bounds are explained


## Plan-format compatibility pass (done)

Reviewed: `plan_model` (`PLAN_VERSION`, `to_payload`, `from_payload`), `planfile` (`loads`, `check_plan`), the git history of `PLAN_VERSION`, `tests/test_planfile.py`, the README section on diff files, and how `config_file` and `created` are used.
Run offline in-process (nothing written): one real plan from the test fixtures, re-framed with a valid checksum and signature in nine ways (missing field, other header version, extra keys, truncation, ...) to see what `loads` says.

Facts:
- `PLAN_VERSION` is 4. History: 1 on 2026-12-06 (first plan mode), 2 on 12-07 (signed, config stored), 3 on 12-09 (bootstrap options renamed), 4 on 12-11 (the `kind` field). It was bumped with every change of the format so far.
- Only the exact version is accepted; there is no migration. The README says an older diff file is refused with "make the plan again".

Results of the nine probes:
- Header 3 or 5: "diff file version N is not supported (expected 4); make the plan again".
- A version-3-shaped payload (no `kind`) under a valid version-4 header: "the diff file is damaged: 'kind'".
- A change entry with an extra field, or a step with a missing field: "damaged: too many / not enough values to unpack (expected 5, got 6)".
- Empty file, magic only, truncated header: clean, distinct messages.
- Header version 4 with payload `version` = 99: loads, and `plan.version` is 99 (the payload's version is never compared with the header's or with `PLAN_VERSION`).
- An unknown extra key in the payload: loads, and the key is dropped silently.

### PF1. Nothing enforces a version bump (medium-low)
- The discipline held for four versions in six days, but only by memory: the test pins `PLAN_VERSION == 4`, which reminds a developer who already knows to bump it, and nothing fails when the payload shape, the schema or the canonical form changes without a bump.
- Fix: (a) a committed golden diff file made with a fixed key and time, which must load; (b) a fingerprint test over the payload keys, `GUEST_KINDS`, the step / change shapes and the schema tables, whose failure message says "bump PLAN_VERSION and update this fingerprint". Both are cheap; (a) also pins the signature framing.

### PF2. A tool upgrade can invalidate a plan without a version change (low-medium)
- Two checks depend on the tool's own canonical form, not on the file format: `prior_digest` (a hash of the canonical live state) and `check_plan` (`canonicalize(config) == desired`).
- If an upgrade starts reading another option, changes a default or normalises a value differently, a plan made before it either reports "the node changed since the plan was made" (false drift, fixable with `--replan`) or is refused with "the diff file's desired state is not what its configuration gives", which sounds like tampering.
- Both fail safe (nothing wrong is applied), but the message sends the user down the wrong path. Same shape as PF1.
- Fix: treat a canonical-form change as a format change (bump), or store a short "canonical form" tag in the payload and, when it differs, say "made by a different version of this tool: make the plan again".

### PF3. Messages for a file from a newer tool, and unchecked payload version (low)
- A file with a higher header version (a plan made by a newer tool) gets the same "make the plan again" text as an old one; for a newer file the useful advice is to upgrade this tool.
- `Plan.version` comes from the payload and is not compared with the header or `PLAN_VERSION`. The header is not covered by the HMAC (security finding 5), so the two can disagree and nothing notices.
- Fix: compare the payload's version with the header's and refuse a mismatch; word the message for "newer" and "older" separately.

### PF4. Format-mismatch errors read like corruption (low)
- A payload with the right header but another shape ends as "damaged: 'kind'" or "too many values to unpack". Unknown extra keys are dropped without a word.
- Fix: catch these in `from_payload` and say "this diff file has a different format than this tool expects (expected version 4)"; log dropped unknown keys at debug level.

### PF5. The config path is stored as typed, so a plan applied elsewhere half-fails (low-medium)
- `config_file` is `str(config_file)` as given on the command line (often relative). `workflow.apply_again` reopens it with `Path(plan.config_file)` relative to the current directory at apply time.
- Using a plan from another directory or machine is the documented use (copy the key, apply in CI). If the first round leaves something to do (for example firewall rule order), the second round prints "Not planning again: ... it is gone" and the command exits 1, although the first round succeeded.
- The stored path also carries a local directory name into a file that is meant to travel.
- Fix: store the path as given for display plus a content hash, and make "the file is not here" a warning that names `ct plan` / `ct apply` to run from the source directory, with a clear exit status; consider storing only the file name.

### PF6. A signed plan never expires (low)
- `created` is shown by `ct diff` and never checked. A plan is valid for as long as the live state equals `prior`: after a manual revert, an old plan applies again (replay), and a plan from last month is applied without a word about its age.
- Fix: warn above an age (for example 24 h) and refuse with `--max-age` / ask without `--yes`; show the age in the apply summary.

### PF7. Policy is not written down (informational)
- The comment above `PLAN_VERSION` lists versions 2-4 but not 1; the README covers "older" only. State the rule once (README and `planfile` docstring): a plan is applied by the same tool version that made it, there is no migration, and a plan is a short-lived artifact. This matters for CI setups where plan and apply run on different images.

### What held up
- The version has been bumped with every real format change in the history.
- The frame is checked in a sensible order: size cap, magic, version, truncation, checksum, signature, payload shape, kind, `check_plan`; each failure has its own message (tested).
- `from_payload` is strict about types (`_expect`), the action, the kind and the shape of changes, checks and steps, so a malformed payload cannot reach `apply`.
- A plan of the other kind of guest, or of an unknown kind, is refused with a clear message.

### Fix checklist (done)
- [x] PF1 `tests/golden/plan-v5.bin` (loads, and is written again byte for byte) and `EXPECTED_FORMAT_TAG` (the pin; its failure message says what to do). Version is 5.
- [x] PF2 (accepted gap, decided with the owner) the payload carries `format`, a digest of the plan fields, `GUEST_KINDS` and both option tables (`planfile.format_tag`); a file whose tag differs is refused as "made by another version: make the plan again" (after the signature, before anything is read from it). **Not covered:** changes to the canonical-form code (`ct_model.canonicalize`, `vm_model`) alone. The golden file and the `desired` check catch those in the test suite; at runtime a plan made before such a change is still refused only as false drift or as "desired state is not what its configuration gives". Adding a canonical sample to the tag was not done, since it would pull the model modules into `planfile`.
- [x] PF3 a newer header version says "made by a newer proxmox-cli ... upgrade this tool"; an older one says "make the plan again". The payload's own version is checked against the header, as before.
- [x] PF4 a payload of another format is refused by its tag before any field is read, so unknown keys cannot come from another version. A payload that is signed but has a bad shape is "damaged" (it can only be a bug). The debug log of dropped keys was not added: with the tag there is nothing to drop.
- [x] PF5 accepted as decided: the second round asks for the path (`apply_again`), no search elsewhere, exit 1. The stored path still carries the directory it was given in; that is kept, since it is what the message names.
- [x] PF6 `ct apply` of a stored diff file older than 24 h (`planfile.MAX_PLAN_AGE`) asks first (`commands._check_plan_age`, the `replan_confirmer` pattern: `--yes` / `--force` answer yes, no terminal without `--yes` is an error). Not done: showing the age in `ct diff`, and a replay check against the revert of a node; both would need a decision of their own.
- [x] PF7 the policy is written down in the README ("Diff files") and in the `planfile` docstring: a diff file is applied by the version that made it, no migration, a short-lived artifact.


## HCL input validation pass (done)

Method (all offline; the scripts and test files were temporary and are removed):
- Injection fuzz: every string leaf of `tests/ct/snippet.hcl` (89) and `tests/vm/snippet.hcl` (65) was replaced, one at a time, by 8 payloads (a comma plus a second key, a newline plus a second key, a trailing newline, `;`, a space, `../`, quotes, shell metacharacters). Each result went through `validate`, `canonicalize` and `create_steps`, and the step parameters were searched for the raw payload. The same was done with every dict key renamed (block labels, mount paths, device paths, network names, alias and ipset names).
- Type fuzz: every leaf replaced by 11 odd values (bool, float, negative, 10**30, NaN, None, empty list / map, nested list, empty string, a 100,000-character string): 1,661 CT and 1,221 VM mutations.
- CLI probes of `ct validate` on crafted files: duplicate keys, include loops, absolute and `..` includes, includes of files that are not HCL, deep nesting, a NUL byte, a 20 MiB file, 20,000 variables.
Reviewed by reading: `ct_validation.render_script` and the bootstrap command builders.

### H1. `includes` can read any file, and the parse error prints its content (medium-high)
- `includes = [...]` accepts absolute paths and `..` paths; any readable file is opened and parsed as HCL.
- A file that is not valid HCL produces `invalid HCL2 in <file>: Unexpected token Token('STRING_CHARS', '...')`, and the token text is the file's own content. Confirmed with a file shaped like `.env` (fake values): the error showed `PROXMOX_TOKEN_NAME=ci` and `PROXMOX_TOKEN_VALUE=FAKE-SECRET-123`. With `/proc/self/environ` the error printed the process's whole environment in one token.
- Who this matters for: anyone who runs `proxmox` on configuration they did not write alone (a merge request in CI, a shared repository, a downloaded example). A one-line `includes = [".env"]` or `["/proc/self/environ"]` puts the API token in the job log. `report.sanitize` neutralises control characters, not secrets.
- Fix: (1) confine includes to the directory of the top-level file (resolve the path, refuse anything that is not below it, also through symlinks) and refuse absolute paths; (2) make parse errors show only `file:line:column` and the expected tokens, never the offending token's text, or cut it to a few characters.

### H2. No limit on the size of configuration input (medium-low)
- A 20 MiB file made `ct validate` use 4.1 GiB peak memory (about 200 times the input) and 1.9 s before the 8,192-character rule on `description` rejected it. There is no size limit on the file or on an include, so a large file or a chain of includes exhausts memory on the machine that runs the tool (CI runners especially). A map with 20,000 variables is accepted (2.1 s, 155 MiB).
- Fix: check the file size before parsing (for example 1 MiB; configurable), a limit on the number of includes and on collection sizes. Also listed in the memory pass.

### H3. Numbers without an upper bound crash the plan file writer (medium-low)
- `memory.dedicated`, `memory.swap`, `startup.up` / `down` / `order`, `device.uid` / `gid` and `network.rate_limit` accept 10**30. The plan builds with no failed check, then `planfile.dumps` raises `OverflowError: Integer value out of range` (msgpack), which `main` reports as `internal error` with exit 2. Applying without a plan file would send the number to Proxmox, which rejects it at apply time instead of at validation.
- Fix: bounds from the Proxmox API limits in each validator, and a default maximum (for example 2**53) in `check_int`; also convert `OverflowError` and `ValueError` from `dumps` into `PlanFileError`.

### H4. A duplicated attribute silently keeps the last value (low-medium)
- `hostname = "first"` then `hostname = "second"` validates and `--json` shows `second`. A duplicated block is rejected ("only one memory block is allowed"), so the two cases are inconsistent. A copy-and-paste mistake (two `memory` values, two `tags` lines) changes the configuration without a message.
- Fix: detect repeated attribute names at parse time (the parser returns a merged dict, so this needs a look at the syntax tree, or a pre-scan of top-level attribute names per block) and report `duplicate attribute hostname at line N`.

### H5. Deep nesting ends as an internal error (low)
- `tags = [[[...]]]` nested 5,000 deep raises `RecursionError` -> `internal error`, exit 2. The map variant is reported as a clean `invalid HCL2` error, so the list case is just not caught.
- Fix: catch `RecursionError` in the loader and report "nested too deeply"; optionally cap the depth.

### H6. Where configuration values reach a shell (informational, by reading)
- Bootstrap scripts and `bootstrap { variables }`: shell by design. Variables are inserted raw by `{{ NAME }}`; the YAML-style operators (`{{ NAME | }}`, `plain`, ...) exist for quoting. A variable that contains a quote or `$()` is the author's responsibility (the docs say so); only a trailing newline was accepted in a fuzzed variable.
- `bootstrap.internet.host` is checked by `PING_HOST`; host names by `validate_hostname`; scripts and config text travel on stdin, never in argv (`STDIN_SCRIPT`, `WRITE_SCRIPT`).
- `password_file` / `password_env` read from the machine that applies (security finding 4).
- Values in a plan file bypass all of this (security finding 1).

### What held up
- Injection: of 154 string leaves x 8 payloads, only 17 (CT) and 7 (VM) leaves accept any payload, and they are free-text options whose API parameter is a plain value: `description`, `entrypoint`, `environment` values (joined with NUL; control characters are rejected), passwords, firewall comments, and `vga` (a property string by design). No block label, mount path, device path, network name or alias name accepted any payload.
- Types: 0 crashes outside `ConfigError` in 2,882 type mutations; booleans, floats and negative numbers are accepted only where the option is of that type.
- A NUL byte in a host name is rejected with a clear message; include loops are detected and named; duplicate blocks are rejected; the 8,192-character limit on text works.

### Fix checklist (done)
- [x] H1 no token text in parse errors (done: a syntax error says `syntax error at line N, column M` only, and a file that is not UTF-8 says so without its bytes). Confinement of includes (the fix suggested above) was **not** adopted: the owner wants system-wide HCL files includable, as with C's `#include`, so absolute paths and `..` stay allowed. The remaining risk is what the finding describes: an include of a secret file reads it, which the owner accepts as the price of that feature; only a parse error would have shown its content, and that is gone.
- [x] H2 size limit before parsing: `MAX_CONFIG_BYTES` (1 MiB) per file, read with a bound before parsing; `MAX_CONFIG_VALUES` (10,000 list items and map entries per file, counted after parsing, iteratively) instead of per-field caps, which covers `environment`, `tags`, `bootstrap.variables` and the rest in one rule (see M1).
- [x] H3 upper bounds: `check_int` without a maximum ends at `MAX_INT` (2**53, the largest exact JSON number), and its message says so; `rate_limit` has a ceiling of 1000000 MB/s (`MAX_RATE_LIMIT`, documented in `configs/ct.hcl` and `configs/vm.hcl`); `planfile.dumps` turns a number msgpack cannot store into `PlanFileError`. Tests: `test_validation_common.py`, `test_ct_validation.py`, `test_vm_validation.py`, `test_planfile.py`.
- [x] H4 duplicate attributes: refused on the parse tree (`ct._refuse_repeated_attributes`), at top level and in any block, with both line numbers. Tests: `test_ct.py`.
- [x] H5 nesting too deep for the parser is `ConfigError` (`RecursionError` caught in `_parse`). Test: `test_ct.py` (5000 levels).
- [x] H6 README and `configs/ct.hcl` now say that a variable is shell code unless the script quotes it, and that the layout operators quote nothing.


## Documentation accuracy pass (done)

What counts: `AGENTS.md`, `README.md`, `configs/ct.hcl` and `configs/vm.hcl`, the `--help` text of every command (the manual pages are generated from it), docstrings, comments, and messages that name commands.
Method (read-only; the checking scripts were temporary and are removed):
- Every file, directory and module name in backticks in `AGENTS.md` and `README.md` exists (the module table lists exactly the modules on disk); every dotted identifier and constant in `AGENTS.md` exists in the source; every link and anchor in the four documents resolves.
- Numeric claims: `DEFAULT_WAIT_TIMEOUT` 10, `INTERNET_TIMEOUT` 300, `SOFTWARE_BOOT_TIMEOUT` 900, `SOFTWARE_SHUTDOWN_TIMEOUT` 300, `SOFTWARE_MAX_CPUS` 8, `END_TO_END_COVERAGE` 80, the 2 second poll interval, the 1800 s script timeout, the defaults and ranges in `configs/ct.hcl` / `vm.hcl` (CPU, memory, tty, ...), and `--wait-timeout` / `--timeout` / `--ping` / `--snapshots` defaults in the help text all match the code.
- `AGENTS.md` claims about the tool chain were run: `ruff check`, `ruff format --check` and `ty check` pass; `uv run pytest` gives 4,291 passed, 166 skipped and 100.00 % total coverage (gate 98).
- CLI: every `--option` the README names that is not a parser option belongs to another tool (`pveum`, `pyinfra`, `systemctl`); every command it names exists; the commands and options that messages in `src/` name exist.
- Double-backtick names in all docstrings and comments of `src/`: the 28 that are not defined anywhere are patterns or shell words (`devN`, `unusedN`, `sha256sum`, ...), not stale references. No `TODO` / `FIXME` / "no longer" in the code (only in `.gitlab-ci.yml`).
Not checked: the generated reference under `docs/` and the manual pages beyond the staleness tests (they come from the same help text, so they carry DA4); the e2e-only coverage figure (80.14 %) in `AGENTS.md`, which needs the lab.

Overall: identifiers, paths, numbers and links are accurate to a degree that is unusual. The gaps are in what the text *promises* (DA2-DA3), in a few stale or inconsistent statements (DA4-DA6) and in what is missing (DA7).

### DA1. Lab credentials in `.gitlab-ci.yml` (deferred to v0.2.0, see security finding 6)

### DA2. `AGENTS.md` describes CI jobs that do not exist (medium-low)
- It says CI "runs two jobs ... `lint` ... and `test` (`uv run pytest`)" and "`pages` job". The file has `lint`, `unit-tests-and-docs` (which also builds the documentation and the coverage artifacts) and `pages:public` (extends `.pages`).
- It names the `docker/` files as "the `.test` job of `.gitlab-ci.yml`" and "keep it in step with the job"; that job is commented out, so nothing keeps it in step.
- The line "`ruff` rules: E,F,W,I,B,UP,SIM,RUF,PL,S,T20" leaves out `D100-D107`, which `pyproject.toml` selects and the same file relies on elsewhere.
- Fix: state the real job names and that the e2e job is disabled (or re-enable it); add the D rules.

### DA3. Security and robustness wording promises more than the code does (medium)
Until the fixes land, the text should say what is true (or the code should be fixed first):
- README "Diff files": "every step must be an API call this tool makes, on this CT, with parameters it sets" and AGENTS.md "`apply._validate_steps` restricts methods, paths and parameters": only the parameter *names* and types are checked, not the values (security finding 1). AGENTS.md also says `--trust-plan` "skips only the signature", which is literally true but suggests the rest protects the node.
- README feature list: "Safe by default: ... secrets never printed" (findings 2 and H1 show where they can be) and "verified TLS" (a `.env` can turn it off, finding 3).
- AGENTS.md "Error handling": "Raise one of the user-facing errors ... instead of letting a raw exception escape". R4, H3 and H5 are raw exceptions that do escape.
- AGENTS.md "every command has a timeout" is true for SSH commands only: API calls have proxmoxer's fixed 5 s (R1) and pyinfra none (R7). The README has no word about the API timeout.
- `ct.hcl` documents `includes` as "pull in other files" without saying that any path, also absolute or `..`, is read (H1). Done: `ct.hcl`, `vm.hcl` and the README now say where includes may point and what the limits are.

### DA4. Rollback guidance for VMs is inconsistent (low-medium; generated text, so it is also in the man pages)
- `--snapshots` help (`cli/parser.py` line 320) says that for a VM the snapshot of a failed change is kept "to roll back to (in the Proxmox web interface)". `vm rollback` exists, and `vm snapshot --help` says "`vm rollback` goes back to it".
- `Snapshots.report_kept` prints `proxmox ct rollback <id> --snapshot ...` for every kind (D3); the module docstring of `snapshot.py` also names only `ct rollback`.
- Fix: one place (`GuestKind.command`) for all three; then run `gen/genall.sh` so the man pages follow.

### DA5. The README short-option table is incomplete (low)
- It covers `validate`, `plan`, `apply`, `configure` and `destroy` of the CT. 27 other short options are not in it: `list -j`, `show` / `import -u -d` (and `import -o`), `snapshot -n -m`, `rollback -s`, `diff -l`, `init -n`, and the same families for every `vm` command (`vm plan -i -o`, `vm apply -b`, `vm destroy -i`, ...). The help text shows them all, so only the table is behind.
- Fix: add the missing rows (or generate the table from the parser, like the man pages).

### DA6. Small inaccuracies (low)
- `ct import` help says the default file is `HOSTNAME.hcl`; when the name is not file-safe the file is `ct-<id>.hcl` (`vm-<id>.hcl`).
- "Never overwrites" (`ct import`, `init`) is a check-then-write (R5), not a guarantee.
- `ssh.py` says the host key must be in `~/.ssh/known_hosts`; paramiko's `load_system_host_keys` also reads the system-wide file.
- `apply.py` says "The steps are plain Proxmox API calls", but SSH and destroy steps exist (and are described further down).

### DA7. Behaviour that is documented nowhere (low-medium)
- The 5 second API timeout (R1), what happens on SIGTERM / SIGHUP (R2), what a timed-out bootstrap script leaves on the node (R3), the lack of any lock between two runs on one guest (K8), and that a signed plan does not expire (PF6).
- Where a plan applied from another directory cannot find its configuration file (PF5), and that a plan must be applied by the same version that made it (PF7).
- Fix: a short "Limits and guarantees" section in the README, fed from this plan as each item is fixed or accepted.

### What held up
- `AGENTS.md` module table, identifiers, constants and file references are exact; a module added later without a table entry is the only failure mode, and nothing is missing today.
- `README.md` and the `.hcl` references: links, anchors, defaults, ranges and examples (the examples are also parsed by the tests) are exact.
- Help text: defaults match the parser, `-h` is documented once per command, and the staleness tests keep the man pages equal to the help.
- Docstrings: every public module, class, function and method has one (`ruff D100-D107` clean); none refers to a name that no longer exists.
- The documented tool chain claims (lint, types, 100 % coverage, gate 98) are true.

### Fix checklist (done; DA1 deferred)
- [-] DA1 deferred to v0.2.0 (see security finding 6)
- [x] DA2 CI paragraph (real job names, the e2e job is commented out) and the D100-D107 rules in `AGENTS.md`
- [x] DA3 reworded: README diff files, "Safe by default", the SSH command timeout, and the AGENTS error-handling and `--trust-plan` statements (the code is unchanged; the R4, H3 and H5 fixes are their own entries)
- [x] DA4 the rollback command comes from `GuestKind.command` for `--snapshots` help, the kept-snapshot message and the `snapshot.py` docstring; `gen/genall.sh` run
- [x] DA5 the short-option table lists every short option of `ct` and `vm`
- [x] DA6 the four corrections (`import` default name, check-then-write wording, known_hosts, apply.py steps)
- [x] DA7 README "Limits and guarantees" section


## Performance pass (done)

Method: unit-side measurements with the repo's fakes (request counts, import time, startup, a micro-benchmark of `_Stream.feed`) and two real end-to-end runs through `docker/e2e-alpine.sh`, one with KVM and one without (`--software`).
The e2e runs were done at the owner's explicit request for this pass; AGENTS.md otherwise forbids agents to run them.
To run them I used a copy of the script in `/tmp` that differs from `docker/e2e-alpine.sh` only by dropping `set -x` (it would print the API token and the private key as `docker run -e` arguments) and `-it` (no terminal here); the no-KVM copy also skipped the `--device /dev/kvm` option. Both logs were checked and contain no token or key text. The repo script was not changed.
Host: 16 CPUs, 31 GB RAM, rootless podman, lab image on local disk. One run per mode, so numbers are indicative, not statistics.

### Measured results

**End to end** (`pytest --end-to-end-only --durations=...`; the same 166 tests are selected, a different number skips itself):

| | KVM | no KVM (`--software`) | ratio |
| --- | --- | --- | --- |
| wall time | 534.9 s (8 min 55 s) | 1896.4 s (31 min 36 s) | 3.5x |
| passed / skipped | 163 / 3 | 156 / 10 | |
| `check --prepare-e2e` boot + check + shutdown | 23.4 s | 77.7 s | 3.3x |
| first lab-dependent setup (VM boot) | 13.9 s | 75.3 s | 5.4x |

- Per test (23 tests are in both top-lists): median slow-down 5.7x, from 1.1x to 9.7x.
- Tests that boot a CT (bootstrap, power, configure) are the slowest in both modes: `a_chroot_script_is_snapshotted...` 11.3 s -> 110.1 s (9.7x), `nested_bootstrap_snapshots...` 9.2 s -> 86.4 s (9.4x), `every_bootstrap_script_has_its_own_snapshot` 9.1 s -> 71.5 s (7.9x).
- Tests that only plan and apply configuration (API calls, no guest boot) slow down only 1.7x-2.1x (`every_layer_of_a_ct_can_be_picked` 37.0 s -> 62.7 s, `atomic_snapshots_each_step...` 29.2 s -> 61.3 s). So the tool's own API work is not what the emulation slows down; booting guests is.
- With KVM the slowest test takes 37 s; the 8 slowest tests (all in `test_lab_hcl_parts`, `test_lab_snapshots`, `test_lab_command_paths`) are about 40% of the summed call time.
- Teardown (destroying CTs, shutting down the guest) is a sizeable share: in the KVM top 40, teardown phases add 76 s against 398 s of call time (setup 14 s); in software mode single teardowns reach 25 s.
- Nothing failed in either mode. The e2e-only run left no changes in the working tree (`git status` shows only `FINDINGS.md`).

**Unit side**

| measurement | result |
| --- | --- |
| unit suite (`pytest --no-cov`) | 4291 passed, 166 skipped in 30.9 s; the slowest test takes 1.0 s |
| start of the CLI (`proxmox version`, `--help`) | about 112-116 ms, against 10 ms for a bare interpreter |
| `ct validate tests/ct/snippet.hcl` / `vm validate` | 158 ms / 153 ms |
| `import proxmox.cli` | 86-110 ms, 301 modules; `hcl2` (with `lark`) 42 ms and `dotenv` 18 ms are loaded at import |
| a command that connects (adds `proxmoxer`, `requests`, `paramiko`) | +87 ms (197 ms in total); the network libraries are not loaded by offline commands (the lazy-import rule holds) |
| `ct plan`, existing CT | 6 sequential GETs: `cluster/resources`, `config`, firewall `ipset`, `options`, `rules`, `aliases` |
| `ct plan`, CT with changes | 8 GETs (adds `nodes/<n>/network`, `cluster/firewall/groups` for the checks) |
| `ct plan`, new CT | 6 GETs (resources, `nodes`, `storage`, storage content, `network`, firewall groups) |
| `vm plan`, existing VM | 6 GETs |
| `ct show` | 6 GETs; `ct list` 1 GET |
| `ct apply`, 6 steps (one round) | atomic snapshots: about 40 requests, 18 of them writes (6 changes + 6 snapshot creates + 6 snapshot deletes); `--snapshots off`: about 26 requests, 6 writes. These are the counts of the fake, which returns no task IDs, so the 12 snapshot tasks and their polling are not in the numbers |
| `_Stream.feed` with newlines | 58 ms for 32 MiB |
| `_Stream.feed` with no newline at all | 181 ms for 32 MiB (the `rfind` over the whole buffer is real, but small) |

### P1. Each guarded step costs two extra Proxmox tasks and polling, and the polling schedule overshoots (medium)
- With the default `--snapshots atomic`, every step of an apply creates a snapshot and deletes it again. Both are Proxmox tasks the tool waits for, so a plan with N steps waits for 3N tasks instead of N, plus one extra config read per config step (`_with_fresh_digest`).
- `tasks.Timing.intervals` looks at the status at 0, 0.25, 0.75, 1.75, 3.75 s and then every 2 s. This is a model (I have no measured task durations, see below): a task that takes 0.8 s is noticed at 1.75 s (0.95 s lost), one that takes 2.0 s at 3.75 s (1.75 s lost). If a snapshot task takes about 1 s, the 12 snapshot waits of a 6-step plan lose about 9 s of 21 s.
- Fix options: poll at a flat 0.5 s for the first few seconds (the cost is a few more cheap GETs), and add jitter-free `exitstatus` shortcuts where the POST already returns the result. Check the real durations first (P5).
- Do not remove the snapshots; the safety is the point. Batch only where C1's fix allows it (one snapshot for all steps is what `nested` does).

### P2. Plan reads are sequential (low-medium)
- `ct plan` of an existing CT does 6-8 GETs one after the other; firewall `ipset`, `options`, `rules` and `aliases` are independent and could be read together (4 in parallel instead of in sequence). A 20 ms round trip to a node makes 6 reads about 120 ms; over a VPN or to a remote node the plan is noticeably slower than needed.
- `apply` reads the whole state again at the start (`_verified_plan`), after every round, and at the end (`apply_plan` re-plans to confirm). The first-round counts above show the 6-GET read set 3 times for one apply.
- Fix: a small thread pool or `concurrent.futures` for the independent firewall reads, or cache the node-wide lists (`nodes`, `storage`, `network`, `firewall/groups`) within one command: they are read again by the checks of each plan.
- Caveat: the fake cannot show real latency. I did not measure the round trip to the lab; the e2e API runs on localhost.

### P3. Offline commands still pay for `hcl2`, `lark` and `dotenv` (low)
- `proxmox version` and `--help` take 112-116 ms, of which about 60 ms is `hcl2` + `lark` + `dotenv`, loaded at import although only validate, plan and apply parse HCL. `--help` and `version` do not need them.
- Fix: `lazy import hcl2` and `dotenv` (PEP 810) like the network libraries; the test `test_importing_the_cli_loads_no_network_library` can then also name `hcl2`. Gain: about 60 ms per `version`/`--help`/`ct list` call, which matters in shell completion or scripts that call the tool in a loop; it does not matter for a plan or apply.

### P4. The e2e suite spends most of its time booting and destroying CTs (low; developer experience)
- 31 min 36 s without KVM, 8 min 55 s with. Tests that boot a CT are 5-10x slower without KVM.
- AGENTS.md already shares CTs between tests in software mode. The next savings are in teardown (destroying CTs one by one) and in the three snapshot tests that each build a CT with the same options (`test_lab_snapshots.py`).
- A test that is `(skipped)` in one mode and not in the other is run once per mode in CI; that is intended.

### P5. Task durations can be had from the debug log, but nothing summarises them (low)
- Correction of my first write-up: `pve.LoggedResource` already logs every API call with its duration at debug level (`api GET <path> {...} (0.03 s)`), and `wait_for_task` logs `task <upid> finished (N s)`. So the real task durations that P1 depends on are available with `-v --log-file FILE` on any run; I did not collect them because that needs one more e2e run than the two asked for in the performance step.
- What is missing is a summary: no line at the end of `plan` / `apply` says how many requests were made and how long was spent in the API and in waiting for tasks.
- Fix: count requests and time in `LoggedApi` and print one summary line at debug level (or with `-v`) at the end of a command. A short script over the log gives the P1 numbers meanwhile.

### P6. Items checked and found fine
- Plan building: CPU time is a few milliseconds in-process (6-47 ms for a full plan with the fake, the first call includes imports).
- The unit suite takes 31 s for 4,291 tests; no single test takes more than 1 s (the longest checks a real lock timeout).
- `_Stream.feed` is quadratic without newlines but 181 ms for 32 MiB makes that irrelevant; the earlier note in security finding 5 should be read as a memory concern (see the memory pass), not a speed one.
- The lazy-import rule works: offline commands do not load `requests`, `paramiko`, `proxmoxer` or `msgpack`.
- Task polling starts early (0.25 s) and backs off, and `wait_for_task` has a task timeout (1,800 s default).

### Fix checklist (partly done: P4 is open)
- [x] P1 polling schedule: 0.25 s pauses for the first 2 s (was 0.25, 0.5, 1, 2 s: a task that ended at 0.8 s was seen at 1.75 s), 0.5 s until 10 s, then doubling to the 2 s cap. Costs more cheap GETs in the first 10 s of a wait; a task that ends after 10 s is seen up to 2 s late, as before. Not done: fewer snapshot tasks (kept on purpose: the safety is the point); real task durations are still unmeasured (P5). Tests: `test_tasks.py` (the schedule, the lock wait).
- [x] P2 the four firewall lists (options, rules, aliases, IP sets) are read at the same time, on `FIREWALL_READS` = 4 threads (`ct_state._read_firewall`); the IP set details follow their list. Tests: `test_ct_state.py` (a barrier shows the four reads overlap; a failed read raises). Risk to check on a real node: the threads share one proxmoxer client and its requests session; only GETs run there, and requests sessions are generally fine for that, but this is not proven. Not done: the node-wide lists (`nodes`, `storage`, `network`, firewall groups) are still read once per check.
- [x] P3 `hcl2` (with `lark`) and `dotenv` are `lazy import`s; `--help`, `version` and `import proxmox.cli` load neither. `import proxmox.cli` went from about 86-110 ms to about 81 ms in a measurement of 7 runs (median), so the gain is small. Tests: `test_cli.py`.
- [~] P4 faster e2e teardown, shared CTs in the snapshot tests. Shared: the four power tests (`test_lab_snapshots.py`) now use one CT (90011, module scope, `power_ct`), each starting with `stop` or `start --snapshots off` and asserting no snapshot is left. Not shared, on purpose: the bootstrap tests (bootstrap runs once, at creation) and the change tests (exact step counts on a fresh CT) each need their own create. Done: `Cts.destroy_all` stops each CT first (`ct stop --snapshots off`), so the destroy no longer waits for a clean shutdown, which `destroy --force` (implies `--yes`) would start and which fails on the software lab when it takes longer than Proxmox's 60 s timeout; `tests/test_e2e_cts.py` checks the order. Tests: `test_e2e_cts.py`. E2e run by hand on the host (KVM, the lab VM): `tests/e2e/test_lab_snapshots.py` 15 passed in 262.8 s. Two things it showed and that are fixed: a module-scoped fixture runs outside the per-test isolation, so it must chdir to an empty directory with its own `XDG_CONFIG_HOME` (the repository's `.env` holds the developer's API token), and the lab's SSH key has to be in the agent.
- [x] P5 a summary line per command (`usage.py`): API requests and changes, time in the API, tasks waited for and the time waiting; logged at debug level when the command ends (`-v` or `--log-file`). The real task durations for P1 can now be read from that log. Tests: `test_usage.py`, `test_pve.py`, `test_cli.py`.


## Memory pass (done)

Method: peak resident memory (`ru_maxrss`) of throw-away processes, in-process with the repo's fakes; nothing talked to a node and no e2e run was needed (the unbounded-read questions are about local parsing and buffering, and the e2e lab only returns small answers). Temporary files were created in `/tmp` and removed.
The tool is short-lived, so only peak size matters, not leaks.

### Measured

| input | size | peak RSS | time |
| --- | --- | --- | --- |
| HCL file with one long `description` (rejected by the 8,192 character rule after parsing) | 1 / 2 / 5 MiB | 244 / 450 / 1,064 MiB | 0.2-0.5 s |
| HCL file with a 100,000-entry `environment` map (accepted) | 1.2 MiB | 592 MiB | 13.0 s |
| the same with 220,000 entries | 2.6 MiB | 1,154 MiB | 26.9 s |
| include chain, every file includes the next one twice (17 files) | 2^16 include paths | 46 MiB | 26.9 s (8 levels: 0.3 s, 12 levels: 1.8 s) |
| plan file, payload padded to 10 / 50 MiB (cap is 64 MiB) | 10 / 50 MiB | 70 / 230 MiB | 0.02 / 0.11 s |
| `ct list`, `ct plan` on a node with 50,000 guests | | 93 / 98 MiB (start 61) | 0.17 / 0.20 s |
| `_Stream` collecting remote output | 64 MiB | 129 MiB (buffer + decoded text) | |
| a real plan file for the sample CT | 3,757 bytes | | |

### M1. HCL parsing uses about 200-450 times the file size, and the file size is not limited (medium)
- Confirms and extends H2. A 5 MiB file needs 1 GiB; a 20 MiB file needs about 4 GiB (measured earlier). The cost is python-hcl2's parse tree, before any rule of this tool runs.
- The tool never limits the file size, the number of `includes` or the number of entries in a map. The `environment` map with 100,000 entries is accepted as valid and takes 13 s and 592 MiB; the time is linear, about 130 microseconds per entry.
- Real definition files are a few KiB (`tests/ct/snippet.hcl`, which uses every option, is the largest sample), so a limit costs nobody anything.
- Fix: refuse files above a limit (for example 1 MiB, one `stat` and one bounded read) before parsing, also for includes; cap map and list sizes in validation (`environment`, `bootstrap.variables`, `tags`, firewall rules, devices already have 256). Report the limit in the message and in `configs/ct.hcl`.

### M2. Include expansion is exponential in time (medium-low; belongs to HCL input validation)
- Every `includes` entry is read, parsed and merged again, also when the same file was already included. A chain where each of 17 tiny files includes the next one twice takes 27 s (2^16 paths, 0.4 ms each); at 24 levels it would be about an hour. Memory stays flat (46 MiB), so this is CPU, not RAM.
- Include loops are detected, but the depth and the number of files are not limited, and a repeated file is not cached.
- Fix: cache the parsed and merged result per resolved path within one load, and limit the depth (for example 16) and the total number of files (for example 64).

### M3. Remote output is collected without a limit and held twice (low-medium)
- `ssh_session._Stream` keeps all of a command's output in a `bytearray`; `text()` then makes a decoded `str` of it. 64 MiB of output peak at 129 MiB. Output also goes line by line to `on_output` (the progress display), so the collected copy is only needed for the return value and for error messages.
- Callers that use the return value only look at the last line or a few lines (`bootstrap._last_line`, `configure.ping`), or at short results (`id -u`, `pct mount`). The one large read is `read_ct_config` (`cat` of the CT config file, limited by what Proxmox allows).
- A bootstrap script that prints a lot (a verbose package build, `yes`) therefore grows the tool's memory for as long as it runs, up to the script's timeout (30 minutes by default, 24 hours at most).
- The speed concern from security finding 5 is negligible (181 ms for 32 MiB without newlines, see the performance pass).
- Fix: keep only the tail of the output (for example the last 1 MiB, which covers every `_last_line` use) and say so ("output truncated") when it was cut; stream the rest through `on_output` as now.

### M4. The plan file limit is far above any real plan (low)
- `planfile.MAX_PLAN_SIZE` is 64 MiB, for files and for standard input; a real plan for the sample CT is 3.7 KB. A plan of the full size loads without trouble (50 MiB payload: +50 MiB RSS, 0.11 s), so there is no amplification problem, only a generous limit.
- Fix (optional): lower the limit to something like 8 MiB. Changing it needs the README, AGENTS.md and `tests/test_planfile.py` updated, and old larger plans cannot exist in practice.

### M5. Checked and fine
- `tasks._task_log_tail` asks for `limit=20` and shows 10 lines; task logs are not read in full.
- The debug log (`-v`) records the path, the parameters (redacted) and the duration of each API call, never the response body; scripts are logged as size and SHA-256 (`ssh.loggable`).
- A node with 50,000 guests costs `ct list` and `ct plan` only about 35 MiB extra and 0.2 s.
- A plan file read from a file or from standard input is read with a bound (`MAX_PLAN_SIZE + 1`) before it is parsed or checked.
- No module-level caches or growing global state (short-lived process), the plan key and the config digest are small.
- Parsing a config reads each file once (`load_ct_config_with_digest`).

### Fix checklist (done)
- [x] M1 file size limit before parsing, entry caps: the same limits as H2. A 20 MiB file is refused after reading 1 MiB + 1 byte, before parsing.
- [x] M2 include cache, depth and file count limits: a file is loaded and merged once per configuration (`_Loader`, the cache of finished loads; loops are still detected while a file is in progress), `MAX_INCLUDE_DEPTH` 16, `MAX_INCLUDED_FILES` 64.
- [x] M3 keep only the tail of remote output (security item 5: `_Stream` keeps the last 1 MiB)
- [x] M4 `MAX_PLAN_SIZE` lowered from 64 MiB to 8 MiB (a real plan is a few KiB); README and `tests/test_planfile.py` updated.


## Follow-up pass: modules no earlier pass reviewed (done)

Reviewed: what the security pass listed as not reviewed (`configure.py` beyond `clean_env`, `pyinfra_connector`, `ct_raw`, `selection`), plus `remote`, `manual`, `ssh` (`WRITE_SCRIPT`), the SSH-related parts of `config`, `bootstrap` and `ct_planning`, and `run_plan` / `run_rollback` in `cli/commands.py`. I also read pyinfra 3.11.3's SSH connector defaults in `.venv`.
Run offline, nothing kept: `ct validate` on three small files in `/tmp` (an interpolation, a mount point label with an apostrophe) and in-process calls of `Selection.parse` and `ct_hcl.Writer`. Nothing was run against a node.

### U1. SSH to the CT trusts a new host key, and the CT itself picks the address (medium-low)
- `configure.build_argv` sets `ssh_strict_host_key_checking=yes` for `--via pct` only. For SSH to the CT it sets nothing, so pyinfra's default applies. That default is `accept-new` (`pyinfra/connectors/ssh.py`, `DataMeta("SSH strict host key checking", "accept-new")`): an unknown key is accepted and saved to `~/.ssh/known_hosts`.
- The address comes from `GET lxc/<id>/interfaces`, which reports what is configured inside the CT's network namespace. Root in the CT can add any address, and `find_ssh_address` tries RFC 1918 addresses first. A compromised or foreign CT can therefore point `ct configure` at another machine on the LAN. If the user's agent key is accepted there (common in a homelab), the deploy runs on that machine, along with the files and secrets it pushes, and that machine's host key is saved as trusted.
- Side effects:
  - A CT that is recreated with the same IP and a new host key then fails with a key mismatch from pyinfra.
  - The README documents only the pct path's host-key policy (line 1075).
  - The AGENTS.md invariant "SSH is strict" reads as if it covered this path too.
  - pyinfra also offers every agent key and `~/.ssh/id_*` (`ssh_allow_agent` and `ssh_look_for_keys` default to True), which is not the tool's "only the `PROXMOX_SSH_PUBKEY` key" rule.
- `ct exec --via ssh` uses the system `ssh` with the user's own `StrictHostKeyChecking` (usually `ask`), so a person sees the question. The address comes from the same source.
- Fix: pass `ssh_strict_host_key_checking=yes` explicitly, with an opt-in option for a freshly created CT. Prefer, or require, an address that the CT's configuration sets (static `network.ip`) over one the CT reports. Document the policy of each path.

### U2. SSH work assumes the guest is on the node `PROXMOX_HOST` names (medium-low; clusters only)
- The SSH host is `PROXMOX_HOST` (`SshConfig.from_env`). Nothing compares the guest's node with the node behind that host: `grep` finds no such check in `plan`, `ct_planning`, `bootstrap` or `workflow`.
- Raw `lxc.*` / `devN` writes: `conf_path(node, vmid)` is the cluster-wide path, so the read and the write work from any node. The flock on `/run/lock/lxc/pve-config-<vmid>.lock`, however, is local to the SSH host, while Proxmox takes that lock on the CT's own node. In a cluster the lock therefore synchronises with nothing, and only the digest check remains, with its window open from `sha256sum` to `mv`. That contradicts the AGENTS.md invariant that raw writes "take Proxmox's lock" (see also K3).
- Bootstrap: a new CT on node B with `PROXMOX_HOST` on node A is created, then `pct mount` / `pct exec` run on A and fail. A failed bootstrap cannot be resumed (C5), so the new CT stays unbootstrapped. `ct exec --via pct` and `configure --via pct` fail late with `pct`'s own message. The README mentions this for `configure` only.
- Fix: when a plan needs SSH or bootstrap, ask the SSH host once for its node name (`hostname`, or `nodename` in `/etc/pve/.members`). A mismatch with the guest's node becomes a failed check with a clear message. Do the same before `ct exec` / `configure --via pct`.

### U3. `ct plan -o -` writes the binary plan to a terminal (low-medium)
- `run_plan` writes `dumps(plan, key)` to `sys.stdout.buffer` without checking `isatty()`. The only `isatty` checks are for prompts, colour and `ct exec`.
- The payload holds node text raw (`prior`: description and other free text), so control sequences from the node reach the terminal unsanitised. That breaks the AGENTS.md invariant "Text from the node cannot drive the terminal". An inline `password` (in `config` and in the create step) also ends up in the scrollback.
- The mirror case is `ct apply -` / `ct diff -` with a terminal on stdin: the tool waits for binary input without saying so.
- The closing message says "Plan saved to -".
- Fix: refuse `-o -` when stdout is a terminal, and `-` as input when stdin is one ("redirect it to a file or a pipe"), as `gzip` does. Word the message "Plan written to standard output".

### U4. `--hcl` cannot handle a quote inside a label or an unquoted value (low)
- `selection._split` treats `'` and `"` anywhere as the start of a quoted part. Confirmed in-process:
  - `description=it's fine` gives "unbalanced quotes" (the workaround `description="it's fine"` works).
  - `mount_point[/srv/it's].size` gives "unbalanced brackets", which is misleading because the brackets are balanced. `ct validate` accepts that label, so the mount point can be defined but never selected, and no workaround exists.
- Fix: a quote opens a quoted part only at the start of a value (right after `=`). Inside brackets it is an ordinary character. Add tests for both cases.

### U5. Smaller items (low)
- `manual._user_directory` compares paths without resolving them (`path == wanted`). Reasoned, not run:
  - A trailing slash or a symlink in `XDG_DATA_HOME` or in `manpath`'s output makes a per-user install refuse.
  - A relative `XDG_DATA_HOME` is used, although the XDG spec says to ignore it, so the pages land below the current directory.
  - `man_search_path` runs `manpath` with no timeout and ignores its exit status.
- pyinfra parses every `--data` value (`pyinfra_cli.util.parse_cli_arg`): `true` / `false` become booleans, digits an integer, and JSON is decoded. `host.data.pve_hostname` is therefore not always a `str` (a CT named `123` or `true`). The README table (line 1088) suggests it is the name as text. Fix: document it, or pass the values in a way pyinfra does not reinterpret.
- `ct_hcl` writes `${...}` as it is, and python-hcl2 reads `${foo}` back literally and does not unescape `$${` (confirmed with `ct validate --json`). Files round-trip with this parser but mean something different to any other HCL2 tool. A user who escapes as the HCL spec says sends a literal `$${` to Proxmox. This is parser-specific behaviour like DP2; note it in `configs/ct.hcl` and pin it with a test.

### What held up
- `pyinfra_connector`:
  - Commands are wrapped in `sh -c` as one quoted word, so pipes and redirects run in the CT, never on the node.
  - Transfers go through a `mktemp -d` directory, which is removed on success and only warned about after an earlier error.
  - `_temp_name` refuses `.` and `..`.
  - `connect` checks `pct status` for `running`.
- `ct_raw`: edits stay in the main section; `is_device_entry` refuses `..` and unknown options; `id_map` accepts only the one shape `systemd-nspawn` can express; `replace_raw_options` refuses unmanaged keys.
- `selection`:
  - Assignments to `vmid`, `password`, `lxc` and `bootstrap` are refused with a reason.
  - The whole configuration is validated again after the assignments.
  - Left-out firewall rules are restored by position, with an error for a gap.
- `remote`: the node login uses `IdentitiesOnly` with the public key and `StrictHostKeyChecking=yes`, and the remote command is `shlex.join`ed after `--`.
- `configure`: `clean_env` strips the token by name and by suffix (`*_TOKEN_VALUE`). `.env` values never enter `os.environ`, so they cannot leak to pyinfra (`grep` finds no `os.environ[...] =` or `putenv`). The inventory probe runs in `python -I`.

### Fix checklist (done)
- [x] U1 explicit host-key policy for SSH to the CT: `ssh_strict_host_key_checking=yes` is passed to pyinfra for the SSH path (it was pyinfra's `accept-new`); `--accept-new-host-key` (`ct configure`, `ct apply --configure`) opts in for a CT just created; the README documents both paths. Tests: `test_configure.py` (argv of both policies, a `pct` login stays strict), `test_cli_configure.py` and `test_cli_plan.py` (the flag reaches `configure`). Also done (second round): the static addresses of the CT's configuration (`ip=` of its `netN` lines, `configured_addresses`) are probed before the reported ones (`find_ssh_address`); pyinfra gets `ssh_look_for_keys=false`, so `~/.ssh/id_*` are no longer offered (the agent still is, pyinfra's `ssh_allow_agent`, since the tool cannot pick one agent key without reading a private key). Tests: `test_configure.py` (parsing, preference order, pct node check), `test_remote.py` (`ct exec` refused before running).
- [x] U2 the SSH login's node is checked against the guest's: `NodeShell.ensure_node` reads `readlink /etc/pve/local` once; raw-option writes refuse a guest on another node, and `apply` does so before any change when it needs SSH or creates a CT with a `bootstrap` block; `bootstrap_ct` checks before mounting. Tests: `test_ssh.py` (lookup once, refusal before read or write, unnamable node), `test_apply.py` (refused before the first change; a plan without SSH is not checked), `test_bootstrap.py`. Also done (second round): `ct exec --via pct` and `ct configure --via pct` run the same node check before a pct login (`check_node`), so a wrong node is named by the tool, not by `pct`. Not done: the lock-file point of U2 (`/run/lock/lxc` is per node, the lock Proxmox takes is on the guest's node) is only avoided by refusing, not fixed. The `/etc/pve/local` behaviour is from PVE's layout and is not yet run on a node: the next lab run should confirm it.
- [x] U3 `ct plan -o -` refuses a terminal on standard output and `ct apply -` / `ct diff -` one on standard input, before connecting; the success message says "Plan written to standard output". Tests in `test_cli_plan.py`.
- [x] U4 a quote opens a quoted part only after `=`, `[` or `,` (`selection._starts_quoted`): `description=it's fine` and `mount_point[/srv/it's].size` work, and the README says so. Tests in `test_selection.py`.
- [x] U5 `man`: a relative `XDG_DATA_HOME` is ignored (XDG), directories are compared by `resolve()` (symlinks), `manpath` runs with a 10 s timeout and a failing one is an error. pyinfra `--data`: the text values are passed JSON-encoded, so a hostname `123` or `true` arrives as text (`test_configure.py`, real pyinfra, parametrised). The `${` / `$${` behaviour is noted in `configs/ct.hcl` and pinned by `test_ct.py`.


## Summary of the analysis

Every area is analysed, and the follow-up pass (U1-U5) covered the modules no area had reviewed. Each finding has a fix checklist, where `[x]` means fixed, `[~]` partly done and `[-]` deferred on purpose. The checklists are the source of truth: when a summary and a checklist disagree, the checklist wins. A "Not done" note inside a `[x]` item is a real open point, and it is listed below, not counted as fixed.

Open in the code (each with its reason):
1. P4, partly done: the four power tests of `test_lab_snapshots.py` share one CT (`power_ct`), and `Cts.destroy_all` stops a CT before destroying it. The bootstrap and change tests keep their own create, on purpose (bootstrap runs once, at creation; the change tests assert exact step counts on a fresh CT). The speed-up is not measured against a baseline.
2. P1: no fewer snapshot tasks (kept on purpose: the safety is the point). The real task durations are not measured yet; P5 now logs a summary per command, so `-v --log-file` on a run gives them.
3. P2: the node-wide lists (`nodes`, `storage`, `network`, firewall groups) are still read once per check. The four parallel firewall reads share one requests session; that is not yet shown safe on a real node.
4. PF6: `ct diff` does not show the age of a stored plan, and there is no replay check against a node that was reverted.
5. C1: the time between the digest read and the snapshot call stays unguarded. The snapshot API has no digest parameter, so this cannot be closed from this side.
6. K8: no per-guest lock. Two `ct configure` runs on one CT can still overlap (the README says to run one change per guest at a time).
7. DP6: no update bot, and the container images are not pinned by digest. Both belong to a release job that does not exist yet.

Deferred on purpose:
- Security finding 6 and DA1: lab credentials in `.gitlab-ci.yml`, until v0.2.0.

Accepted gaps (decided with the owner, recorded in their entries):
- PF2: the plan format tag does not cover the canonical-form code (`ct_model.canonicalize`); a change there is caught by the golden file and the tests, not at runtime.
- C5: under `--trust-plan`, a forged plan can still choose the config path. The result is planned and validated again.

CI, all commented out at the bottom of `.gitlab-ci.yml` (written for the future, not run):
- DP2: `unit-tests-lowest` (the suite on the lowest allowed versions) and `upgrade-lock-and-test` (a scheduled lock upgrade and suite run). The upgrade job tests the new lock but does not open a merge request with it.
- DP6: `audit` (scheduled, non-blocking `uv audit`), accepted by the owner.
- The end-to-end jobs (`.test`, `test:lab`, `test:end2end`) are commented out too.
