# Policy Mechanics Reference (`v2` & `v1` Hosts)

Never migrate a host between `v2` and `v1` during routine permission management. Detect `policy_mode` dynamically via `perm_delta.py status`.

---

## 1. Capability Truth Table (Do Not Offer Unsupported Options)

| Capability / Scope | `v2` Host Behavior | `v1` Host Behavior | Activation Model |
| :--- | :--- | :--- | :--- |
| Authorized projects (`id`, `name`, `root`, `exclude`) | Unified `projects[]` in v2 generation document | `projects.json` (`--config`) | Hot-reloaded (no restart) |
| Agent history sources (`codex`, `antigravity`, `codeg`, `deepseek`) | Host-wide `sources.<id>.enabled` applies uniformly to all authorized projects (per-thread denial via `denied_threads`, migration via `path_aliases` / `exceptions`) | Codex via `history-access.json` (`inherit_projects` or explicit `threads`); AG/Codeg/DeepSeek via `agent-history-access.json` (per-source `enabled`, `inherit_projects` vs explicit `threads`, per-actor `projects`) | Hot-reloaded (no restart) |
| `project_files_read` | Enabled automatically for projects without full-path exclude (`*` / `?*`) | Same | Hot-reloaded (no restart) |
| `candidate_markdown` | Enabled per project (`candidate_directory`, default `docs/candidates/chatgpt` when not disabled/excluded) | Enabled per project when `candidate_directory` is explicitly configured in `projects.json` | Hot-reloaded (no restart) |
| `native_file_save` | `--file-config` + absence of `--file-inspection-only` + `enabled: true` | Same | **Startup-frozen** (requires origin-only restart after config/plist change) |
| `original_file_export` | `--file-export-config` + `enabled: true` | Same | **Startup-frozen** (requires origin-only restart) |
| `chunked_file_export` | `--chunked-export-config` + `enabled: true` | Same | **Startup-frozen** (requires origin-only restart) |

---

## 2. `v2` Host Safe Change Procedure

Always run with `PYTHONDONTWRITEBYTECODE=1` and `PYTHONPATH="$RUNTIME_DIR"` (so `peters_mcp.agent_history_admin` matches the live runtime package).

### Step A — Export Active Document (Read-Only)
```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
  -m peters_mcp.agent_history_admin show \
  --descriptor "$POLICY_DESCRIPTOR" > "$RUN_DIR/current-policy.json"
chmod 600 "$RUN_DIR/current-policy.json"
```

### Step B — Build Candidate Document (`0600`)
Edit only the confirmed fields inside `document` (extract `.document` from `current-policy.json` into `$RUN_DIR/candidate-document.json`, mode `0600`):
- **Revoking a project**:
  - Remove its object from `projects[]`.
  - Check `sources.*.exceptions` and `sources.*.path_aliases`: if any entry references the revoked `project_id`, remove it so `validate_generation` stays clean.
  - Preserve all kept projects (including `repository_id` or `directory_identity` pins, `exclude`, `allow_hidden`, `candidate_directory`) byte-for-byte.
- **Adding a project**:
  - Verify canonical absolute directory exists and is not a symlink (`Path(root).resolve() == Path(root)` and `is_dir()`).
  - Verify it does NOT overlap any existing authorized project/worktree, any history source root, `state_dir`, or `output_dir`.
  - If it is a standalone Git repository and should be repo-pinned, include `repository_id` from `repository_probe(root)`; if it is a general directory or container with nested repos, omit `repository_id` so `compile_generation` pins `directory_identity`.
  - Include `exclude` rules for any private/runtime/venv/secret subdirectories.
- **Enabling/disabling a source**:
  - Toggle `sources.<source_id>.enabled`. Keep `root`, `root_identity`, `links`, `link_instances` intact.

### Step C — Lint & Preview (Dry-Run)
```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
  -m peters_mcp.agent_history_admin lint \
  --document "$RUN_DIR/candidate-document.json"

PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
  -m peters_mcp.agent_history_admin preview \
  --descriptor "$POLICY_DESCRIPTOR" \
  --document "$RUN_DIR/candidate-document.json" > "$RUN_DIR/preview.json"
chmod 600 "$RUN_DIR/preview.json"
```
- Confirm `lint` returns zero warnings/errors (`findings: []`) before proceeding.
- Extract `sha256` from `$RUN_DIR/preview.json` and present the exact diff + `preview_sha256` to the Owner for confirmation.

### Step D — Activate (Only After Owner Confirmation)
```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$RUNTIME_DIR" "$PY" -B \
  -m peters_mcp.agent_history_admin activate \
  --descriptor "$POLICY_DESCRIPTOR" \
  --preview "$RUN_DIR/preview.json" \
  --preview-sha256 "$PREVIEW_SHA256"
```
- `v2` activation is atomic and **hot-reloaded** — do NOT restart the origin service or Cloudflare tunnel!

---

## 3. `v1` Host Safe Change Procedure

Discover exact file paths from `origin_plist` (`perm_delta.py status` prints `--config`, `--history-config`, `--agent-history-config`, `--file-config`, etc.).

1. **Backup** every file to be edited into `$RUN_DIR/backups/` with mode `0600`.
2. **Prepare candidate file(s)** in `$RUN_DIR/candidates/` (`0600`):
   - **Add/revoke project or excludes/candidate_directory**: update `projects.json` (`--config`).
   - **Codex project-level history**: set `inherit_projects: true` in `history-access.json` (or manage explicit `threads` / `denied_threads`).
   - **AntiGravity / Codeg / DeepSeek history**: update `agent-history-access.json` (`sources.<id>.enabled`, `inherit_projects` vs explicit `threads`, and `actors.<actor>.projects`). Remember: in `v1`, if a source uses `inherit_projects: true`, ensure the authorized actor(s) include the target `project_id` in their `projects` list!
3. **Validate BEFORE touching live files** using the live runtime's `--check` flag with the candidate path(s) substituted:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$RUNTIME_DIR/run_release.py" <all-plist-args-with-candidate-paths> --check
   ```
4. **Present exact diff to Owner** and wait for confirmation.
5. **Atomically write** confirmed file(s) (`0600`) to live path(s).
6. **Restart rule**:
   - Changes ONLY to `projects.json`, `history-access.json`, or `agent-history-access.json` are **hot-reloaded** — do NOT restart!
   - Changes to `--file-config` / `--file-export-config` / `--chunked-export-config` / plist args are **startup-frozen** — explicitly tell the Owner and perform an **origin-only** restart (`launchctl kickstart -k gui/$(id -u)/<origin_label>`), never touching the Cloudflare tunnel.

---

## 4. Post-Change Refresh & Anchor Freeze (Both `v2` and `v1`)

Immediately after live change succeeds:
```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$PROFILE"
cp "$STATE_DIR/hosts/$HOST_ID/snapshot.json" "$RUN_DIR/frozen-snapshot.json"
cp "$OUTPUT_DIR/acceptance-targets.json" "$RUN_DIR/frozen-targets.json"
chmod 600 "$RUN_DIR/frozen-snapshot.json" "$RUN_DIR/frozen-targets.json"
```
Verify `refresh` returns `ok: true`, `health.ok: true`, `runtime_binding_verified: true`, and `boundary_check.scope_verified: true`.
