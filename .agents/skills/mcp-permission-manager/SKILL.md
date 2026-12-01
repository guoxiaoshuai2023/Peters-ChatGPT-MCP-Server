---
name: mcp-permission-manager
description: >-
  Use this skill whenever the user asks in natural language to manage, add,
  revoke, audit, or align Peters ChatGPT MCP Server permissions on the local
  host — including adding a repository or directory to the MCP whitelist,
  removing or revoking project access, enabling or disabling Agent history
  sources (Codex, AntiGravity, Codeg, DeepSeek Harness), adjusting exclude
  rules, candidate Markdown, native file save, or export permissions, and
  running minimal real ChatGPT Web verification plus dashboard updates.
  Do not use for core MCP server feature development or version upgrades.
---

# MCP Permission Manager (`mcp-permission-manager`)

End-to-end, lightweight permission management workflow for **Peters ChatGPT MCP Server** (works identically on both `v2` and `v1` hosts without forcing mode migration).

> **First Principles**: Permission management has exactly two jobs:
> 1. Apply the exact permission intent confirmed by the Owner (zero silent expansion, zero unrelated restarts).
> 2. Verify only the changed/affected scope through real ChatGPT Web usage + read-only native cross-check, then record honest verdicts and refresh the dual-host dashboard.

---

## Core Safety & Honesty Rules (Always Enforce)

1. **Zero implicit context**: Never assume host ID, paths, policy mode (`v2` vs `v1`), or plugin name from memory. Always discover live state from the local `host-profile.local.json` and `origin_plist`.
2. **Never force mode migration**: Keep `v2` hosts on `v2` and `v1` hosts on `v1`. Never offer options the host's underlying policy mode cannot enforce (see [references/v2_and_v1_mechanics.md](./references/v2_and_v1_mechanics.md)).
3. **Never silently expand privileges**: Skill activation is NOT approval to modify live policy. Always present a concrete **Change Preview** and get Owner confirmation before activating changes.
4. **Revocation never deletes user data**: Revoking a project removes MCP authorization only — never delete directories, worktrees, Git data, or Agent history files.
5. **Never touch frozen releases, tunnels, or live scratch**: Never edit `versions/*/`, never call `deployment/manage_services.py install/stop`, never touch Cloudflare tunnels, and never point auxiliary scripts at live `serving-v2/scratch`. Always run Python with `PYTHONDONTWRITEBYTECODE=1` and `-B`.
6. **Honest acceptance only (anti-fake-green)**: Follow `ACCEPTANCE_SPEC.md`. Never fabricate dummy conversations to get green lights; never mark `verified_no_sample` without a read-only native audit; never forge `verified_by codex`; never mark `passed_real` without real ChatGPT Web evidence.
7. **Public repo privacy**: Never write personal paths, real project IDs/names, private configs, or verification reports into the Git repository; keep all private run artifacts under `private/perm-runs/` with mode `0600`.

---

## Five-Phase Closed-Loop Workflow

### Phase 0 — Auto-Discover Local Host State (Read-Only)

Run the bundled helper script (compatible with both macOS system `python3` and the host's venv Python) to inspect the local host profile, live policy mode (`v2`/`v1`), plist config paths, current authorized projects, sources, capabilities, and dashboard counts:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" status
```

*(Pass `--profile /path/to/host-profile.local.json` if the workspace root does not contain `private/host-profile.local.json`. For `status`, this command is strictly read-only and never writes snapshots or modifies configs.)*

### Phase 1 — Parse Intent & Single-Round Minimal Confirmation

Compare the Owner's request against the live `status` output:

1. **Do not re-ask already specified items.** If the Owner already named exact projects to keep/add/revoke, Agent sources, or write/exclude boundaries, accept them directly.
2. **Identify only genuinely missing decisions**, such as:
   - Adding a new repo/folder: canonical absolute path, project `id` & display `name`, private `exclude` patterns (if any), and whether `candidate_directory` should be enabled.
   - `v1`-specific ambiguity: whether a newly enabled source should use `inherit_projects` (project-level automatic inheritance) vs explicit threads, or which actor scope applies.
   - Capability changes: if requesting `native_file_save` / `original_file_export` / `chunked_file_export`, clearly note that these are `startup_frozen` and require an origin-only restart (while `v2` policy and `v1` `projects.json` / history rules are hot-reloaded with zero restart).
3. **Prepare the real dry-run preview BEFORE asking for final confirmation** (when intent is already clear):
   - On `v2`: generate the candidate document in a private `0600` run folder, run `lint` and `preview` to obtain the exact diff and `preview_sha256`.
   - On `v1`: prepare the candidate config diff and validate with `run_release.py ... --check`.
4. **Consolidate into ONE concise confirmation turn**:
   - Always display the concise **Keep / Add / Revoke / Modify** table + capability boundary check ("write/save/export unchanged" or explicit delta) + `preview_sha256` (on `v2`) + restart requirement + **Minimal Delta Test Plan** visibly in your message BEFORE or alongside the confirmation prompt.
   - Ask ONLY for a single go/no-go decision (and answers to any genuinely missing fields) — never split into multiple confirmation rounds or re-ask choices the Owner already gave.

### Phase 2 — Apply Controlled Change, Refresh & Freeze Anchor

Follow exact mode-specific steps in [references/v2_and_v1_mechanics.md](./references/v2_and_v1_mechanics.md):

1. Create a private run directory (`mkdir -p "$BASE/private/perm-runs/<YYYYMMDD-HHMMSSZ>" && chmod 700 ...`) and save a copy of the pre-change snapshot as `before-snapshot.json` (`0600`).
2. Activate the Owner-confirmed change (`v2`: `agent_history_admin activate --preview ... --preview-sha256 ...`; `v1`: atomic replace + `--check` + origin-only restart ONLY if startup-frozen flags/configs changed).
3. Immediately publish the updated host state and redraw local outputs:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$PROFILE"
   ```
4. Immediately freeze start-of-verification anchors (`0600`) inside the run directory BEFORE starting any ChatGPT test:
   - Copy `$STATE_DIR/hosts/$HOST_ID/snapshot.json` -> `frozen-snapshot.json`
   - Copy `$OUTPUT_DIR/acceptance-targets.json` -> `frozen-targets.json`

### Phase 3 — Compute Minimal Delta Test Plan (Cost Guardrails)

Run the deterministic delta planner against the before/after snapshots:

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "<SKILL_DIR>/scripts/perm_delta.py" plan-delta \
  --profile "$PROFILE" \
  --before "$RUN_DIR/before-snapshot.json" \
  --after "$RUN_DIR/frozen-snapshot.json" \
  --targets "$RUN_DIR/frozen-targets.json" \
  --out "$RUN_DIR/delta-plan.json"
```

Strict testing guardrails (never violate):
- **Unchanged cells**: Trust existing `passed_real` / `passed_controlled` / `verified_no_sample` / known `coverage_unconfirmed` cells whose `item_scope_digest` did not change — **do NOT retest**.
- **Added project / newly enabled source**: Run a read-only native pre-check first (`perm_delta.py native-check`). If 0 native business sessions exist, verify & record `verified_no_sample` (`native_audit`) — never create dummy chats. If real sessions exist, test **at most 1 representative business session** per changed `(project, source)`.
- **Revoked project**: Verify in real ChatGPT Web that `list_projects` excludes it and direct file/history access fails closed (`revocation_and_denied_threads` / `unauthorized_project_isolation`).
- **Affected enabled capabilities**: Test only changed, enabled read/exclude capabilities (e.g., 1 public file read + SHA-256 check for `project_files_read`, 1 excluded path check for `private_exclude_isolation`). Do NOT expand or fake-test untouched write/export capabilities.
- **No infinite search or retries**: Stop on genuine failure, record `failed` with exact `failure_reason`, and treat as a concrete bug.

### Phase 4 — Execute Real ChatGPT Web Verification (Lowest-Cost Path)

See [references/testing_and_recording.md](./references/testing_and_recording.md) for full details and native cross-check rules. Choose the lowest-friction working path:

1. **Path A (Preferred — Built-in Browser Subagent)**: Launch the `browser` subagent (`Model: "flash"`) against `https://chatgpt.com` using the host's `chatgpt_plugin_name` and the single compact prompt generated in `delta-plan.json`. If ChatGPT asks for login or triggers a human/CAPTCHA gate, pause cleanly (never bypass!) and offer the Owner BOTH options in one message: (a) paste the single compact prompt directly in their already-logged-in browser (Path B), OR (b) sign in inside the open browser pane and reply "已登录" to resume in the same tab via `send_message`.
2. **Path B (Zero-Friction Fallback — Single Copy-Paste Prompt)**: Present the single compact prompt from `delta-plan.json` to the Owner; the Owner runs it once in ChatGPT Web and pastes back the response (or confirms outcome).
3. **Path C (Optional — Codex Independent Audit)**: Only when the Owner explicitly requests Codex or during major core version/security-architecture changes.

After ChatGPT Web returns results, run read-only local cross-checks (verify exact file bytes & SHA-256, verify tail of `$RUNTIME_DIR/work/remote-audit.jsonl` confirms real RPC calls and zero write/export invocations, and verify first/last public message against native storage for any newly tested threads) and write a private `0600` evidence summary at `$RUN_DIR/REPORT.md`.

### Phase 5 — Record Honest Verdicts, Sync & Refresh Dashboard

1. Record ONLY the delta targets actually verified in Phase 4 (using the exact pre-bound commands from `delta-plan.json` with `--snapshot-file "$RUN_DIR/frozen-snapshot.json"` and `--verification-started-at`):
   - Real ChatGPT Web + local cross-check verified with Owner in the loop -> `--verifier-role independent --verified-by owner` (never claim `codex`; never self-approve without real ChatGPT Web evidence).
   - Honest verdicts only (`passed_real`, `passed_controlled`, `verified_no_sample`, `coverage_unconfirmed`, `failed`).
2. Update sync probe and render final dashboard:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" probe-sync --profile "$PROFILE"
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" render --profile "$PROFILE"
   ```
3. Verify the rendered `acceptance-targets.json` and `dashboard.html` show zero warnings, exact expected projects, and accurate statuses.
4. Deliver a concise closeout summary to the Owner with clickable links to `dashboard.html` and `$RUN_DIR/REPORT.md`.
