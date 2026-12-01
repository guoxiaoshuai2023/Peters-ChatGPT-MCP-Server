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

## 2. Exact `v1` Schema Reference (`agent-history-access.json`)

Per `versions/0.5.8/peters_mcp/agent_history_policy.py`, each non-legacy source key (`antigravity`, `codeg`, `deepseek` — never `codex`, which lives in `history-access.json`) uses this exact schema:

```json
{
  "version": 1,
  "sources": {
    "antigravity": {
      "adapter": "antigravity",
      "root": "/Users/<user>/.gemini/antigravity",
      "enabled": true,
      "inherit_projects": true,
      "actors": {
        "<verified-remote-principal-or-local>": ["project-a", "project-b"]
      },
      "threads": {},
      "denied_threads": []
    }
  }
}
```

- **CRITICAL**: `actors.<actor>` MUST be a **JSON array of project ID strings** (`["project-a", "project-b"]`). A nested object like `{"projects": [...]}` fails with `agent_policy_invalid`!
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
4. **Lint & Preview (Dry-Run)**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
     -m peters_mcp.agent_history_admin lint --document "$RUN_DIR/candidate-document.json"

   PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
     -m peters_mcp.agent_history_admin preview \
     --descriptor "$POLICY_DESCRIPTOR" \
     --document "$RUN_DIR/candidate-document.json" > "$RUN_DIR/preview.json"
   chmod 600 "$RUN_DIR/preview.json"
   ```
   Confirm `lint` returns `{"findings": []}` and present the exact diff + `preview_sha256` to the Owner.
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
3. **Validate with `--check` & bind cryptographic `approval_sha256`**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" v1-prepare-approval \
     --profile "$PROFILE" \
     --file-pair "$LIVE_FILE_1=$RUN_DIR/candidates/file1.json" \
     --file-pair "$LIVE_FILE_2=$RUN_DIR/candidates/file2.json" \
     --out "$RUN_DIR/v1-approval.json"
   ```
   This binds `host_id`, `origin_plist_sha256`, every original file's SHA-256, every candidate's SHA-256, live `run_release.py ... --check`, and exact `restart_required` / `restart_reasons`.
4. **Present exact diff, `approval_sha256`, and `restart_required` to Owner** and wait for confirmation.
5. **Apply atomically with concurrent-drift guard & journaling**:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" v1-apply-approval \
     --profile "$PROFILE" \
     --approval "$RUN_DIR/v1-approval.json" \
     --approval-sha256 "$APPROVAL_SHA256" \
     --backup-dir "$RUN_DIR/backups" \
     --receipt "$RUN_DIR/v1-apply-receipt.json"
   ```
   - **Concurrent drift before write**: aborts with zero bytes modified (`status: "aborted_before_write_due_to_drift"`). Re-inspect and re-preview; never overwrite concurrent valid edits.
   - **Partial write failure or origin-restart failure**: HALT immediately (`status: "partial_failure_halt_and_reconcile"`). Do NOT blindly auto-rollback over concurrent live changes and do NOT record any passing verdict. Present `$RUN_DIR/v1-apply-receipt.json` (showing per-file applied/failed hashes and backup paths) to the Owner to reconcile live state safely.
6. **Restart ONLY when `restart_required == true`**:
   - Origin-only restart (`launchctl kickstart -k gui/$(id -u)/<origin_label>`), never touching the Cloudflare tunnel.

---

## 5. Post-Change Refresh & Anchor Freeze (Both `v2` and `v1`)

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$PROFILE"
cp "$STATE_DIR/hosts/$HOST_ID/snapshot.json" "$RUN_DIR/frozen-snapshot.json"
cp "$OUTPUT_DIR/acceptance-targets.json" "$RUN_DIR/frozen-targets.json"
chmod 600 "$RUN_DIR/frozen-snapshot.json" "$RUN_DIR/frozen-targets.json"
```
On `v1` hosts, also capture post-change structural context for exact `plan-delta` attribution:
```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" capture-baseline \
  --profile "$PROFILE" --out-dir "$RUN_DIR" --prefix after
```
Verify `refresh` returns `ok: true`, `health.ok: true`, `runtime_binding_verified: true`, and `boundary_check.scope_verified: true`.
