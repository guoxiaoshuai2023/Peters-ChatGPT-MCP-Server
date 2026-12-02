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

End-to-end, lightweight permission management workflow for **Peters ChatGPT MCP Server** (supports both `v2` and `v1` hosts without forcing mode migration).

> **First Principles**: Permission management has exactly two jobs:
> 1. Apply the exact permission intent confirmed by the Owner against a verified live baseline (zero silent expansion, zero concurrent-drift overwrites).
> 2. Verify only the genuinely changed/affected scope (both positive and negative directions) through real ChatGPT Web usage + independent read-only cross-checks, then preserve honest evidence and sign formal verdicts ONLY after explicit Owner per-item confirmation.

---

## Core Safety & Honesty Rules (Always Enforce)

1. **Verified live baseline only**: Never assume host ID, paths, policy mode (`v2` vs `v1`), or plugin name from memory, and NEVER preview or apply changes against a stale/unverified cache. `perm_delta.py status` performs a live full-detail read-only R6 inspection and fails closed on health/binding/scope/host errors.
2. **Never force mode migration**: Keep `v2` hosts on `v2` and `v1` hosts on `v1`. Distinguish adapters supported by `v0.5.8` from sources actually registered and configured on the local host (see [references/v2_and_v1_mechanics.md](./references/v2_and_v1_mechanics.md)).
3. **Never silently expand privileges or overwrite concurrent changes**: Skill activation is NOT approval to modify live policy. Both `v2` (`agent_history_admin preview/activate`) and `v1` (`perm_delta.py v1-prepare-approval / v1-apply-approval`) cryptographically bind the approved baseline and candidate bytes and abort on concurrent drift.
4. **Revocation never deletes user data**: Revoking a project removes MCP authorization only — never delete directories, worktrees, Git data, or Agent history files.
5. **Verified private write boundaries (before AND after candidate scope)**: Every Skill artifact (`delta-plan.json`, baselines, approvals, backups, receipts, `REPORT.md`) MUST live in an R6-verified local private directory (`private/perm-runs/`) excluded from MCP and disjoint from `state_dir`, `runtime_dir`, and public `repo_dir`. Before activating ANY `v2` or `v1` scope change, verify that R6 `state_dir`, `output_dir`, host profile, and Skill private materials remain protected under the **candidate's** post-change roots/worktrees/excludes (stop at preview if unsafe or unverified — zero config writes). Never overwrite existing files without explicit `--overwrite`.
6. **Never touch frozen releases, tunnels, or live scratch**: Never edit `versions/*/`, `ops/`, `RELEASES.json`, or `ACCEPTANCE_SPEC.md`; never call `deployment/manage_services.py install/stop`; never touch Cloudflare tunnels; never point auxiliary scripts at live `serving-v2/scratch`. Always run Python with `PYTHONDONTWRITEBYTECODE=1` and `-B`.
7. **Honest evidence & provenance (anti-fake-green)**:
   - `native-check` (`preview_coverage`) shares `AgentHistoryCore` with MCP — it is a **diagnostic hint only** and MUST NEVER be used alone to sign `verified_no_sample`.
   - When coverage is incomplete (`coverage_complete=false`, `association_unverified`, `unverified_project_candidates > 0`, or source unavailable), keep `coverage_unconfirmed` — NEVER mark `verified_no_sample`.
   - Only mark `verified_no_sample` after an **independent read-only audit of native local storage** confirms zero legitimate business sessions for that project.
   - Developer/maintenance-Agent checks preserve factual observations in `$RUN_DIR/REPORT.md` (and any dev note uses `--verifier-role developer_self_check`). Writing `--verifier-role independent --verified-by owner` requires **explicit Owner per-item verdict confirmation AFTER reviewing the actual observed results** (approving the change or logging into ChatGPT does NOT count as signing off verdicts).

---

## Five-Phase Closed-Loop Workflow

### Phase 0 — Live Read-Only Host Discovery (Fail-Closed)

Run the bundled helper script (works under both macOS system `python3` and the host's venv Python; bridges into R6 `ops.inspect_host` read-only):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" status
```

- **External profile resolution (zero guessing)**: Profile lookup precedence is (1) explicit `--profile /path/to/host-profile.local.json`, (2) env var `PETERS_MCP_HOST_PROFILE`, (3) local workspace pointer `.agents/host-profile-path.local.json` (`{"profile_path": "/abs/path/to/host-profile.local.json"}`), (4) unique auto-discovery across cwd/4 parents and 1-level `~/Library/Application Support/*/`. If multiple candidates exist, `perm_delta.py` fails closed rather than guessing — pass `--profile` or bind `.agents/host-profile-path.local.json` (recommended for external Application Support profiles).
- Confirm `ok == true` and `baseline_usable_for_preview == true` before proceeding.
- If `cached_snapshot_comparison.cache_matches_live == false`, trust the **live baseline** (never the stale cache) and note the cache drift clearly.
- On `v1` hosts, inspect `v1_adapter_capabilities` and `v1_runtime_warnings`: in `v0.5.8`, AntiGravity declares `supports_inheritance=False`, so `v1` non-unified policy only loads explicit `threads` (not `inherit_projects`). If a host is already in that state, report it truthfully — never auto-restore or silently expand permissions.
- **Acceptance view freshness**: `baseline_source: "live_verified_readonly"` applies to live authorization, whereas `acceptance_counts` and `pending_targets_for_host` are sampled from local rendered `acceptance-targets.json` (explicitly labeled under `acceptance_view_source`). If `acceptance_view_source.may_be_stale_vs_ledger == true` or after recording/syncing events, run `ops/mcp_ops.py render --profile "$PROFILE"` (or `perm_delta.py status --refresh-acceptance-view`) before reporting latest acceptance verdicts.
- If `status` fails (`ok == false` / non-zero exit), STOP immediately and resolve the health/binding/scope/host issue first.
- `--cache-only` is for offline diagnostics only and is explicitly marked `baseline_usable_for_preview: false`.

### Phase 1 — Parse Intent, Prepare Bound Preview & Single-Round Confirmation

Compare the Owner's request against the live `status` output:

1. **Do not re-ask already specified items.** Identify only genuinely missing decisions (e.g., new repo canonical path, `exclude` rules, `candidate_directory`, remote actor principal(s) on `v1`, or whether an origin-only restart is approved when adding a newly registered source or changing immutable/startup-frozen settings).
2. **Prepare the real dry-run preview BEFORE requesting confirmation** (when intent is clear):
   - First capture the verified pre-change baseline (plus structural `v1-policy-context.json` on `v1` hosts) into a verified private run folder `$RUN_DIR` (`private/perm-runs/<YYYYMMDD-HHMMSSZ>`):
     ```sh
     PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" capture-baseline \
       --profile "$PROFILE" --out-dir "$RUN_DIR" --prefix before
     ```
   - On `v2`: export active policy, build candidate JSON (`0600`), run `lint` (`findings: []`), `preview` -> obtain `preview_sha256`, AND run `perm_delta.py v2-check-candidate-boundaries --profile "$PROFILE" --preview "$RUN_DIR/preview.json" --run-dir "$RUN_DIR"` (must return `candidate_boundary_verified: true` before requesting confirmation or activating).
   - On `v1`: build candidate config file(s) (`0600`) and run `perm_delta.py v1-prepare-approval` -> runs live `run_release.py ... --check`, verifies local runtime adapter `supports_inheritance` compatibility (blocks replacing explicit threads with unfulfillable `inherit_projects=true` on unsupported adapters such as `v0.5.8` AntiGravity while still allowing intentional pure revocation via `inherit_projects=false`/`enabled=false`), verifies candidate scope protects R6 `state_dir` / `output_dir` / Skill private subtrees, detects `restart_required`, and outputs `approval_sha256`.
3. **Consolidate into ONE concise confirmation turn**:
   - Always render the concise **Keep / Add / Revoke / Modify** table + capability/write boundary check + `preview_sha256` (v2) or `approval_sha256` (v1) + exact restart requirement (`none` vs `origin-only restart`) + **Minimal Delta Test Plan** visibly in your message BEFORE or alongside the confirmation prompt.
   - Wait for Owner's single go/no-go confirmation before modifying live files.

### Phase 2 — Apply Confirmed Change, Refresh & Freeze Verification Anchors

Follow exact mode-specific steps in [references/v2_and_v1_mechanics.md](./references/v2_and_v1_mechanics.md):

1. Activate the Owner-confirmed preview:
   - `v2`: `agent_history_admin activate --descriptor ... --preview ... --preview-sha256 ...` (fails closed on `generation_conflict`).
   - `v1`: `perm_delta.py v1-apply-approval --approval ... --approval-sha256 ... --backup-dir ... --receipt ...` (aborts before touching any file on concurrent drift, unsupported `v1` inheritance transition, or unsafe candidate boundary; halts with traceable journal on partial failure).
2. Restart ONLY if `restart_required == true` (origin-only restart; NEVER touch Cloudflare tunnel; if restart fails, halt & reconcile — never claim pass).
3. Immediately publish updated state and redraw local outputs:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$PROFILE"
   ```
4. Immediately freeze the **exact published post-change anchor set** (`0600`) inside `$RUN_DIR` in ONE command (verifies zero live drift against published `snapshot.json`, freezes `$RUN_DIR/after-snapshot.json` with identical `self_sha256`, matching `$RUN_DIR/after-targets.json`, and on `v1` `$RUN_DIR/after-v1-policy-context.json` strictly bound to that exact published snapshot):
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" capture-baseline \
     --profile "$PROFILE" --out-dir "$RUN_DIR" --prefix after --freeze-published
   ```

### Phase 3 — Compute Exact Minimal Delta Test Plan

Run `plan-delta` against the exact frozen anchors (on `v1` hosts, ALWAYS include `--before-policy-context` and `--after-policy-context`):

```sh
# v2 host:
PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" plan-delta \
  --profile "$PROFILE" \
  --before "$RUN_DIR/before-snapshot.json" \
  --after "$RUN_DIR/after-snapshot.json" \
  --targets "$RUN_DIR/after-targets.json" \
  --out "$RUN_DIR/delta-plan.json"

# v1 host (exact per-project & host-unscoped attribution bound to the same frozen snapshot):
PYTHONDONTWRITEBYTECODE=1 python3 -B "<SKILL_DIR>/scripts/perm_delta.py" plan-delta \
  --profile "$PROFILE" \
  --before "$RUN_DIR/before-snapshot.json" \
  --after "$RUN_DIR/after-snapshot.json" \
  --targets "$RUN_DIR/after-targets.json" \
  --before-policy-context "$RUN_DIR/before-v1-policy-context.json" \
  --after-policy-context "$RUN_DIR/after-v1-policy-context.json" \
  --out "$RUN_DIR/delta-plan.json"
```

Strict guardrails enforced by `plan-delta`:
- **Exact direction & mode-aware refusals**: Tests newly authorized items (positive) AND revoked projects / revoked `(project, source)` cells / disabled sources / disabled capabilities / single-project capability narrowing / added excludes / revoked `!allowlist` exceptions (negative/read-only refusal — never substituting positive file reads for a narrowing). Preserves raw server error codes (`v1` `[unknown_project]` vs `v2` `scope_revoked`) and never counts auth/OAuth, tunnel/network, wrong-host, or timeout errors as revocation proof.
- **Grant-mode transition accuracy (`v1`)**: When a supported source (`codex`, `codeg`, `deepseek`) moves explicit thread(s) to project inheritance without adding them to `denied_threads`, classifies them as attribution-dependent transitions rather than assuming every removed ID is revoked or readable; a matching-attribution old thread may serve as the 1 representative positive sample.
- **Host-level unscoped grants (`v1` Codex `project_id=null`)**: Targets removed/added unscoped explicit UUID(s) directly at host scope without folding them into the project matrix or re-testing unchanged projects, distinguishing explicit-entry removal from final effective visibility when project inheritance is active.
- **Exact target & bound context**: Tests ONLY the project(s) and rule(s) that actually changed (never tests an unrelated project's old exclude rule; strictly validates `v1-policy-context.json` `snapshot_self_sha256` & digests and falls back to `ambiguous_v1_attribution` on mismatch).
- **Separated file vs history refusal**: Whole-project revocation verifies discovery absence, file refusal, AND history refusal separately — never letting file refusal alone stand in for history/denied-thread revocation.
- **Zero fake samples & zero unapproved writes**: Max 1 representative real business session per changed `(project, source)`; newly enabled write/export capabilities default to read-only availability check unless Owner explicitly approves actual delivery.

### Phase 4 — Real ChatGPT Web Verification & Independent Local Cross-Checks

See [references/testing_and_recording.md](./references/testing_and_recording.md):

1. Execute the compact prompt from `delta-plan.json` via the lowest-cost path:
   - **Path A (Browser Subagent, `Model: "flash"`)**: Run on `https://chatgpt.com` targeting `chatgpt_plugin_name`. If login or CAPTCHA appears, pause cleanly without bypassing and offer BOTH Path B (paste prompt in Owner's already-logged-in browser) and Path A resume (sign in on open tab & reply "已登录").
   - **Path B (Single Copy-Paste Prompt)**: Owner runs the single prompt in ChatGPT Web and pastes back the response.
   - **Path C (Optional Codex Independent Audit)**: Reserved for major core upgrades, high-risk boundary changes, or explicit Owner request.
2. Perform independent read-only local cross-checks:
   - Exact file bytes & SHA-256 on disk for file-read checks.
   - Read-only tail of `$RUNTIME_DIR/work/remote-audit.jsonl` confirming actual read/refusal RPCs and zero unapproved write/export calls.
   - Independent read-only inspection of native local Agent storage before ever classifying a 0-hit cell as `verified_no_sample` vs `coverage_unconfirmed` vs `failed` (`mcp_missing_native_session`).
3. Write the complete, factual private evidence report to `$RUN_DIR/REPORT.md` (`0600`).

### Phase 5 — Explicit Owner Sign-Off, Honest Recording & Dashboard Refresh

1. **Present item-by-item observed results & cross-checks to the Owner** (including any non-ledger operational observations such as revoked sources/disabled capabilities or host-level unscoped revocations recorded in `$RUN_DIR/REPORT.md`).
2. **Sign formal ledger entries ONLY according to actual provenance**:
   - If the Owner explicitly confirms the per-item verdicts after reviewing the results -> record ONLY the actually proven targets using `--snapshot-file "$RUN_DIR/after-snapshot.json"`, `--verification-started-at`, `--verifier-role independent --verified-by owner` (matching each claim's exact `ACCEPTANCE_SPEC.md` threshold; never over-claiming partial observations).
   - If the Owner has NOT yet signed off per-item verdicts (or wants Codex to adjudicate) -> do NOT write `--verifier-role independent --verified-by owner`; preserve factual evidence in `$RUN_DIR/REPORT.md` (optional `--verifier-role developer_self_check` dev note only).
3. Update sync probe and render final dashboard (ALWAYS `render` before reporting latest acceptance verdicts via `status` or `acceptance-targets.json`):
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" probe-sync --profile "$PROFILE"
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" render --profile "$PROFILE"
   ```
4. Deliver a concise closeout summary with clickable links to `dashboard.html` and `$RUN_DIR/REPORT.md`.
