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

## Still to analyse
Correctness and convergence (suggested next; relates to finding 1), concurrency, CT/VM duplication, reliability, test quality, dependencies, plan-format compatibility, documentation accuracy, HCL input validation, performance, memory.
