# Real ChatGPT Web Verification & Honest Recording Reference

This reference enforces `ACCEPTANCE_SPEC.md` (`acceptance_contract_version = "v1"`) without modifying R6's state machine while keeping daily verification minimal, direction-accurate, and strictly honest.

---

## 1. Minimal Delta Test Matrix (Positive & Negative Directions)

| Change Type | Required Real Verification | Explicitly Skipped / Guardrail |
| :--- | :--- | :--- |
| **Revoke project(s)** | 1) `list_projects` confirms revoked ID(s) absent and exact remaining count. 2) **File refusal (mode-aware)**: direct `list_files`/`read_file` on each revoked project fails closed with zero file content delivered — preserve the exact raw server error code (`v1` catalog removal typically returns `[unknown_project]`, while `v2` unified scope typically returns `scope_revoked` or `unknown_project` depending on entrypoint). 3) **History refusal** (if history enabled): direct history search on each revoked project fails closed with zero history content delivered (preserve raw error code). 4) If `project_files_read` scope changed, 1 representative readable public file check + local SHA-256 verification. | Unchanged kept projects' `repo_agent` cells; unrelated projects' old `exclude` rules; untouched write/export capabilities. **Auth/OAuth errors, tunnel/network failures, wrong host/plugin, or timeouts MUST NEVER count as revocation proof. Never extrapolate file refusal to history refusal or mid-pagination revocation (and disclose if mid-pagination / `denied_threads` was not exercised).** |
| **Add new project** | 1) `list_projects` includes the new project. 2) 1 readable public file check + local SHA-256 verification. 3) If the new project defines `exclude` rules, probe its actual exclude rule(s). 4) For each **actually authorized** Agent source on the new project: test at most 1 representative real business session to last page (`has_more=false`) + independent native cross-check; if 0 MCP hits, see §3 below. | Existing untouched projects' `repo_agent` cells; unrelated projects' old `exclude` rules; untouched write/export capabilities; creating dummy chats. |
| **Grant single `(project, source)` or enable source** | Test ONLY the newly authorized `(project, source)` cell(s) (max 1 representative real business session per cell + native cross-check). On `v1`, pass `--before-policy-context` and `--after-policy-context` so unchanged sibling projects in the same source are NOT expanded. | Unchanged sibling projects in the same source; unrelated old `exclude` rules; untouched file capabilities. |
| **Revoke single `(project, source)` or disable source** | Run a **negative history-refusal check** on the exact revoked `(project, source)` or disabled source confirming zero threads returned / source disabled (preserve raw error code; auth/network/timeout errors do not qualify). Record factual refusal in `$RUN_DIR/REPORT.md` (bound to frozen snapshot). | Unchanged sibling projects; unrelated old `exclude` rules. |
| **Switch `v1` explicit thread(s) to supported project inheritance** | Distinguish added, truly revoked (`denied_threads`, inheritance off, or adapter `supports_inheritance=False`), attribution-dependent continued readability, and `attribution_unverified`. Do **not** assume every ID removed from explicit `threads` is revoked, and do **not** assume every ID remains readable: verify real native attribution & visibility — if attribution matches the project, the old thread may remain readable and serve as the 1 representative positive sample for that `(project, source)` cell. | Unchanged sibling projects; contradictory "old UUID must be refused" + "positive read" expectations on matching-attribution threads. |
| **Revoke/add host-level unscoped Codex explicit thread (`project_id=null`)** | Test ONLY the exact host-level UUID(s) at host scope, preserving unscoped semantics (`project_id=null`) outside the project matrix. When Codex `inherit_projects=true` is active and the thread was not added to `denied_threads`, distinguish "explicit host-level entry revoked" from "final effective visibility" (if the thread's native workspace sits inside an authorized project's roots, it may still be readable via that project's inheritance; otherwise direct lookup/read must be refused with zero content). | Expanding into whole project matrix or fabricating project attribution for an unscoped thread. |
| **Replace `v1` explicit thread(s) (same count)** | With paired snapshot-bound `v1` policy contexts: verify **revoked old thread fails closed** AND **new thread reads cleanly** ONLY on the affected project; skip unchanged sibling projects. If `v1` context is missing, stale, or mismatched against snapshot digests: `plan-delta` rejects the mismatched context and flags `ambiguous_v1_attribution` — resolve via local `v1` config diff before testing; never silently claim "unchanged". | Unchanged sibling projects once localized. |
| **Modify `exclude` rules or revoke `!allowlist` on project B** | Probe **project B's actual added exclude rule(s) OR revoked `!allowlist` subdirectory** (confirm `configured_exclusion`, never substituting positive file reads for a revoked exception!) + 1 readable public file control on **project B** (or verify relaxed path if an exclude was removed). | Other projects' old `exclude` rules (e.g., never test project A's old `private` rule for project B's `billing` edit); unchanged history cells when worktrees/roots did not change. |
| **Narrow enabled capability off project B (e.g., disable `candidate_markdown` on B while A keeps it)** | For `candidate_markdown` (`list_projects` only returns id/name in `v0.5.8`), verify narrowing on **project B specifically** via a no-write candidate preview (`preview_only` when allowed, explicit rejection when revoked — never confirming any file write); if you prefer not to invoke candidate tools, document the explicit coverage gap honestly rather than substituting positive `project_files_read`. | Unchanged project A; unapproved actual writes/deliveries. |
| **Disable capability (e.g., `original_file_export` off)** | Verify the disabled capability is absent from tool list or explicitly refused (`export_disabled` / `write_not_enabled`). Record factual refusal in `$RUN_DIR/REPORT.md`. | Unrelated old `exclude` rules; untouched history cells. |
| **Enable write/export capability** | Split into two stages: (1) read-only availability/visibility check first; (2) actual file save / candidate write / export delivery ONLY after explicit Owner confirmation for that delivery action. Filter out downstream disabled capability digest ripples (e.g., disabled `chunked_file_export` when enabling `original_file_export`). | Unrelated projects/capabilities. |

---

## 2. Three Execution Paths for Real ChatGPT Web Verification

1. **Path A — Built-in Browser Subagent (`Model: "flash"`)**:
   - Open `https://chatgpt.com`, select the exact `chatgpt_plugin_name` from `host-profile.local.json`, and send the compact prompt from `delta-plan.json`.
   - If login or CAPTCHA/Turnstile appears, pause immediately without bypassing and offer the Owner BOTH options in one message: (a) run the prompt in their already-logged-in browser (Path B), OR (b) sign in inside the open browser pane and reply "已登录" (resume the SAME browser subagent via `send_message`).
   - Never click Allow/Confirm on any unapproved write/save/export tool call.
2. **Path B — Single Copy-Paste Prompt Fallback**:
   - Present the single compact prompt from `delta-plan.json` directly to the Owner; Owner runs it once in ChatGPT Web and pastes back the response.
3. **Path C — Optional Codex Independent Audit**:
   - Use for major core version upgrades, high-risk security boundary changes, or whenever the Owner explicitly requests Codex independent verification.

### Mandatory Local Read-Only Cross-Checks
After ChatGPT Web returns results, verify locally (read-only) BEFORE writing `$RUN_DIR/REPORT.md`:
- Exact file bytes & SHA-256 on disk for every `project_files_read` sample.
- Read-only tail of `$RUNTIME_DIR/work/remote-audit.jsonl` confirming the live local origin received the exact read/refusal RPCs during the test window and invoked ZERO unapproved write/save/export tools.
- Independent read-only native storage comparison (first/last public turn) for any newly tested `repo_agent` thread.

---

## 3. Native No-Sample Rule (Zero Contradictions)

- `perm_delta.py native-check` invokes `peters_mcp.agent_history_admin.preview_coverage`, which **shares `AgentHistoryCore` search logic with MCP**. It is a **diagnostic hint ONLY** (`independent_native_proof: false`).
- **NEVER sign `verified_no_sample` based on MCP returning 0 hits or `preview_coverage` returning `thread_count: 0`!**
- Classification rules when MCP returns 0 hits:
  1. If `coverage_complete == false`, `state != "complete"`, `warnings` is non-empty (e.g., `association_unverified`), `unverified_project_candidates > 0`, or source unavailable -> keep **`coverage_unconfirmed`**.
  2. Perform an **independent read-only audit of the native local store** (e.g., Codex `~/.codex/state_*.sqlite` + rollout JSONL, Antigravity `~/.gemini/antigravity/conversations` & `brain/`, Codeg SQLite, DeepSeek `~/.dsh/sessions`, matching canonical project root & valid worktrees):
     - If native storage **DOES** contain a legitimate business session for that project that MCP failed to return -> record **`failed`** with `--failure-reason mcp_missing_native_session` (real bug!).
     - If independent native storage inspection confirms **zero** legitimate business sessions for that project -> eligible for **`verified_no_sample`** (`evidence_tier = "native_audit"`, with traceable `report_path` & `sample_summary`).

---

## 4. Honest Verdict & Provenance Rules (`verifier_role` & `verified_by`)

- **Approving a permission change or logging into ChatGPT Web is NOT per-item verdict sign-off.**
- **Developer/maintenance-Agent execution**:
  - Always record full factual evidence in `$RUN_DIR/REPORT.md` (`0600`), including operational checks for revoked items/disabled capabilities that have no active ledger slot.
  - If writing a developer-side note to the ledger, use `--verifier-role developer_self_check` (safely excluded from green lights by R6).
- **Owner independent sign-off (`--verifier-role independent --verified-by owner`)**:
  - Allowed **ONLY AFTER** presenting the exact item-by-item observed results, local cross-checks, and any scope limitations to the Owner AND receiving the Owner's **explicit per-item confirmation** of each verdict.
  - Every recorded verdict must match the exact threshold in `ACCEPTANCE_SPEC.md` (e.g., never record `revocation_and_denied_threads` as `passed_controlled` from file refusals alone without history revocation evidence; never record `private_exclude_isolation` from an unrelated project's unchanged rule).
- **Codex sign-off (`--verifier-role independent --verified-by codex`)**:
  - NEVER written by the maintenance Agent; strictly reserved for Codex itself.
- **Immutable ledger**: Never edit or delete prior acceptance events in `state_dir/acceptance/`.

---

## 5. Closure Sequence

1. Write private evidence report `$RUN_DIR/REPORT.md` (`0600`).
2. Present per-item observations and obtain explicit Owner confirmation before writing any `independent`/`owner` records (always bound to `--profile "$PROFILE"`, `--snapshot-file "$RUN_DIR/after-snapshot.json"`, and `--verification-started-at`).
3. Refresh sync probe and render final dashboard (note: `perm_delta.py status` reads `acceptance_counts` and `pending_targets_for_host` from local rendered `acceptance-targets.json`, so ALWAYS run `ops/mcp_ops.py render` — or `perm_delta.py status --refresh-acceptance-view` — before reporting latest acceptance verdicts after recording or syncing events):
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" probe-sync --profile "$PROFILE"
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" render --profile "$PROFILE"
   ```
4. Verify `$OUTPUT_DIR/acceptance-targets.json` shows `global_warnings == []`, expected project list, and accurate honest statuses.
