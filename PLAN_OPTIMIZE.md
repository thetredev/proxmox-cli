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


## Still to analyse
Concurrency, CT/VM duplication, reliability, test quality, dependencies, plan-format compatibility, documentation accuracy, HCL input validation, performance, memory.
