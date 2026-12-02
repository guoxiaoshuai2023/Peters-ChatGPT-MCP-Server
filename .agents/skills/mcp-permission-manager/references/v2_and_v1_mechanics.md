# Policy Mechanics Reference (`v2` & `v1` Hosts)

Never migrate a host between `v2` and `v1` during routine permission management. Always verify live state via `perm_delta.py status` (without `--cache-only`) before previewing or applying changes.

---

## 1. Capability & Restart Truth Table (`v0.5.8` Verified Semantics)

Distinguish **adapters supported by `v0.5.8`** (`codex`, `antigravity`, `codeg`, `deepseek_harness`) from **sources currently registered & configured on the local host** (always inspect live host config before offering changes).

| Change Scope | `v2` Host Behavior | `v1` Host Behavior | Activation / Restart Rule |
| :--- | :--- | :--- | :--- |
| Add/remove/edit projects (`id`, `name`, `root`, `exclude`, `candidate_directory`) | Unified `projects[]` in `v2` generation document | `projects.json` (`--config`) | **Hot-reloaded** (zero restart) |
| Toggle `enabled` / `inherit_projects` / `actors` / `threads` / `denied_threads` on an **already-registered** source | `sources.<id>.enabled`, `denied_threads`, `exceptions`, `path_aliases` (host-wide per enabled source across all projects) | Codex in `history-access.json`; AG/Codeg/DeepSeek in `agent-history-access.json` (`sources.<id>.actors.<actor>` is a **JSON array of project IDs**) | **Hot-reloaded** (zero restart) |
| **Add or remove a registered source key** (e.g., registering `codeg` or `deepseek` for the first time) | Adding/removing a key in `sources{}` | Adding/removing a top-level source key in `agent-history-access.json` | **`restart_required`** (origin-only restart; live process rejects new registration until restart) |
| Change **immutable source fields** (`adapter`, `root`, `format`, `links`; plus `v2` `instance_id`, `root_identity`, `link_instances`) | Rejected without restart | Rejected without restart | **`restart_required`** (origin-only restart) |
| `native_file_save` (`--file-config`, `--file-inspection-only`), `original_file_export` (`--file-export-config`), `chunked_file_export` (`--chunked-export-config`), `--access-config` | Startup-frozen config/flag | Startup-frozen config/flag | **`restart_required`** (origin-only restart; never touch Cloudflare tunnel) |

---

## 2. Exact `v1` Schema & Adapter Inheritance Reference (`agent-history-access.json`)

Per `versions/0.5.8/peters_mcp/agent_history_policy.py` and `agent_history.py`, each non-legacy source key (`antigravity`, `codeg`, `deepseek` — never `codex`, which lives in `history-access.json`) uses this exact schema:

```json
{
  "version": 1,
  "sources": {
    "antigravity": {
      "adapter": "antigravity",
      "root": "/Users/<user>/.gemini/antigravity",
      "enabled": true,
      "inherit_projects": false,
      "actors": {
        "<verified-remote-principal-or-local>": ["project-a", "project-b"]
      },
      "threads": {
        "<explicit-thread-uuid>": "project-a"
      },
      "denied_threads": []
    }
  }
}
```

- **CRITICAL (`v1` adapter `supports_inheritance`)**: In `v0.5.8`, `antigravity` declares `supports_inheritance = False` (`agent_history_antigravity.py`), and non-unified `v1` policy (`agent_history.py`) denies any thread not present in explicit `threads` when `supports_inheritance` is `False`. By contrast, `codex`, `codeg`, and `deepseek_harness` support `inherit_projects: true` in `v1`.
  - **NEVER replace approved explicit AntiGravity `threads` with `inherit_projects: true` + empty `threads` on a `v1` host** — `v1-prepare-approval` and `v1-apply-approval` query the local runtime package's real adapter capability and block unfulfillable inheritance transitions before writing any file.
  - Intentional pure revocation on `v1` AntiGravity (`inherit_projects: false` or `enabled: false` while removing explicit thread IDs) remains allowed through normal approval.
  - If a host is already in `enabled: true, inherit_projects: true` on an unsupported adapter, `status` and `v1-prepare-approval` surface a truthful advisory warning without auto-restoring or silently expanding permissions.
- **CRITICAL (`actors` schema)**: `actors.<actor>` MUST be a **JSON array of project ID strings** (`["project-a", "project-b"]`). A nested object like `{"projects": [...]}` fails with `agent_policy_invalid`!
- Always inspect the host's actual existing `agent-history-access.json` to preserve real remote authenticated actor principal(s) — never invent or drop an existing principal without Owner confirmation.
- For `codeg` / `deepseek_harness` sources, check `format` and optional `links` (`{"codex": "codex", "deepseek_harness": "deepseek"}` on `codeg`).

---

## 3. `v2` Host Safe Change Procedure

Always run with `PYTHONDONTWRITEBYTECODE=1` and `PYTHONPATH="$RUNTIME_DIR"`.

1. **Capture verified live baseline** into an R6-verified private run directory `$RUN_DIR` (`private/perm-runs/<YYYYMMDD-HHMMSSZ>`):
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" capture-baseline \
     --profile "$PROFILE" --out-dir "$RUN_DIR" --prefix before
   ```
2. **Export active `v2` document** (`0600`):
   ```sh
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
     -m peters_mcp.agent_history_admin show \
     --descriptor "$POLICY_DESCRIPTOR" > "$RUN_DIR/current-policy.json"
   chmod 600 "$RUN_DIR/current-policy.json"
   ```
3. **Build candidate document** (`$RUN_DIR/candidate-document.json`, `0600`):
   - Revoking a project: remove from `projects[]` and prune any `sources.*.exceptions` / `path_aliases` referencing that `project_id`; keep all preserved projects' pins/excludes/aliases untouched.
   - Adding a project: verify canonical absolute non-symlink directory exists and does not overlap existing projects/worktrees, history sources, `state_dir`, or `output_dir`.
4. **Lint, Preview & Pre-Activate Candidate Boundary Check (Dry-Run)**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
     -m peters_mcp.agent_history_admin lint --document "$RUN_DIR/candidate-document.json"

   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
     -m peters_mcp.agent_history_admin preview \
     --descriptor "$POLICY_DESCRIPTOR" \
     --document "$RUN_DIR/candidate-document.json" > "$RUN_DIR/preview.json"
   chmod 600 "$RUN_DIR/preview.json"

   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" v2-check-candidate-boundaries \
     --profile "$PROFILE" \
     --preview "$RUN_DIR/preview.json" \
     --run-dir "$RUN_DIR"
   ```
   Confirm `lint` returns `{"findings": []}` AND `v2-check-candidate-boundaries` returns `ok: true, candidate_boundary_verified: true` (verifying that under the candidate's project roots, worktrees, and excludes, R6 `state_dir`, dashboard `output_dir`, host profile, `perm-runs/`, and `$RUN_DIR` stay protected). If boundary verification fails or any candidate project cannot be verified, STOP at preview and do NOT call `activate`. Present the exact diff + `preview_sha256` to the Owner.
5. **Activate (Only After Owner Confirmation)**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
     -m peters_mcp.agent_history_admin activate \
     --descriptor "$POLICY_DESCRIPTOR" \
     --preview "$RUN_DIR/preview.json" \
     --preview-sha256 "$PREVIEW_SHA256"
   ```
   `activate_preview` natively rejects stale previews with `generation_conflict` if a concurrent change occurred. If `restart_required` (new source registration or immutable source field change), perform origin-only restart; otherwise zero restart.

---

## 4. `v1` Host Safe Change Procedure (Approval-Bound & Drift-Safe)

Never edit `v1` files directly without approval binding and pre-write drift checks.

1. **Capture verified live baseline + `v1` structural context**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" capture-baseline \
     --profile "$PROFILE" --out-dir "$RUN_DIR" --prefix before
   ```
2. **Prepare candidate file(s)** inside `$RUN_DIR/candidates/` (`0600`).
3. **Validate with `--check` & bind full-baseline `approval_sha256`**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" v1-prepare-approval \
     --profile "$PROFILE" \
     --file-pair "$LIVE_FILE_1=$RUN_DIR/candidates/file1.json" \
     --file-pair "$LIVE_FILE_2=$RUN_DIR/candidates/file2.json" \
     --out "$RUN_DIR/v1-approval.json"
   ```
   - Every `LIVE_FILE` MUST be a unique, active, editable `v1` permission config used by the running host (explicit plist flag or `v0.5.8` default `runtime/projects.json` / `runtime/history-access.json`; arbitrary paths, `access_config`, and `origin_plist` are rejected).
   - Binds live verified `runtime_fingerprint`, `baseline_full_policy_digest`, `baseline_security_boundary_digest`, `baseline_project_ids`, SHA-256 of **ALL** active config files (edited and unedited dependencies alike), `expected_after_*` digests, live `run_release.py ... --check` (covering every candidate including default-path overrides), **local runtime adapter `supports_inheritance` compatibility** (blocking unfulfillable `inherit_projects=true` transitions on unsupported adapters such as `v0.5.8` AntiGravity), **candidate-scope whole-subtree boundary protection** (verifying R6 `state_dir`, `output_dir`, host profile, `perm-runs/`, and approval file stay protected under the candidate's post-change roots/worktrees/excludes), and `restart_required`.
4. **Present exact diff, `approval_sha256`, baseline/after scope, and `restart_required` to Owner** and wait for confirmation.
5. **Apply atomically with full-baseline drift guard, adapter inheritance re-check, candidate-scope boundary re-check & pre-verified journaling**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" v1-apply-approval \
     --profile "$PROFILE" \
     --approval "$RUN_DIR/v1-approval.json" \
     --approval-sha256 "$APPROVAL_SHA256" \
     --backup-dir "$RUN_DIR/backups" \
     --receipt "$RUN_DIR/v1-apply-receipt.json"
   ```
   - **Pre-write adapter & boundary guards**: re-checks local runtime adapter `supports_inheritance` (`aborted_before_write_due_to_unsupported_v1_inheritance`) AND whole-subtree protection for `state_dir`, `output_dir`, `perm-runs/`, `approval`, `backup_dir`, and `receipt` against the **candidate's** post-change roots/worktrees/excludes BEFORE writing any backup or live config (`aborted_before_write_due_to_candidate_boundary` if unsafe or unverified).
   - **Concurrent drift before write** (in ANY active config file, live runtime binding, or candidate): aborts with zero bytes modified (`status: "aborted_before_write_due_to_drift"`). Re-inspect and re-preview; never overwrite concurrent valid edits.
   - **Partial write failure or pending restart**: `backup_dir` and `receipt` are boundary-verified BEFORE modifying any live file, so readable `0600` backups and `$RUN_DIR/v1-apply-receipt.json` are ALWAYS preserved even if live config is half-applied or awaiting restart. On partial failure (`status: "partial_failure_halt_and_reconcile"`), HALT immediately, reconcile live hashes vs backups with the Owner, and do NOT record any passing verdict.
6. **Restart ONLY when `restart_required == true`**:
   - Origin-only restart (`launchctl kickstart -k gui/$(id -u)/<origin_label>`), never touching the Cloudflare tunnel.

---

## 5. Post-Change Refresh & Single-State Anchor Freeze (Both `v2` and `v1`)

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$PROFILE"
PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" capture-baseline \
  --profile "$PROFILE" --out-dir "$RUN_DIR" --prefix after --freeze-published
```
Verify `refresh` returns `ok: true`, `health.ok: true`, `runtime_binding_verified: true`, and `boundary_check.scope_verified: true`. `capture-baseline --freeze-published` verifies zero live drift against the just-published snapshot and freezes `$RUN_DIR/after-snapshot.json` (identical `self_sha256` to published `snapshot.json`), `$RUN_DIR/after-targets.json`, and (on `v1`) `$RUN_DIR/after-v1-policy-context.json` bound to that exact `snapshot_self_sha256` — eliminating snapshot/context SHA mismatch while keeping strict digest verification intact. Use `$RUN_DIR/after-snapshot.json` consistently for both `plan-delta --after` and `ops/mcp_ops.py record --snapshot-file`.
