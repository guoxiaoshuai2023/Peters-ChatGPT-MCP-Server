# Real ChatGPT Web Verification & Honest Recording Reference

This reference enforces `ACCEPTANCE_SPEC.md` (`acceptance_contract_version = "v1"`) while minimizing daily maintenance cost.

---

## 1. Minimal Delta Test Matrix

| Change Type | Required Real Verification | Explicitly Skipped (Cost Guardrail) |
| :--- | :--- | :--- |
| **Revoke project(s)** | 1) `list_projects` shows exact remaining projects (revoked IDs absent). 2) Direct file/history access on revoked project(s) fails closed (`revocation_and_denied_threads` + `unauthorized_project_isolation`). 3) If `project_files_read` scope changed, 1 representative public file read + SHA-256 check (`project_files_read`) + 1 excluded-path check (`private_exclude_isolation`). | All unchanged kept projects' `repo_agent` cells (their `item_scope_digest` is unchanged and stays green/verified); untouched write/export capabilities. |
| **Add new project** | 1) `list_projects` includes the new project. 2) 1 public file read + SHA-256 check (and exclude check if `exclude` rules were set). 3) For each enabled Agent source: run read-only `native-check` first; if 0 native sessions -> record `verified_no_sample` (`native_audit`); if real sessions exist -> test **at most 1 representative business session** end-to-end to last page (`has_more=false`) + native first/last turn cross-check. | Existing untouched projects' `repo_agent` cells; untouched write/export capabilities; creating fake chats for empty sources. |
| **Enable new Agent source** | Run read-only `native-check` across authorized projects for that source; `verified_no_sample` for truly empty projects; **at most 1 representative business session** per project that actually has real sessions. | Already-verified other sources; file capabilities unless changed. |
| **Modify `exclude` or `candidate_directory` on project X** | 1) Verify newly excluded path fails closed (`configured_exclusion`) and a readable public file in X still succeeds. 2) Only test `candidate_markdown` if Owner explicitly requested testing writes. | Other untouched projects. |
| **Enable/modify write or export (`startup_frozen`)** | After origin-only restart & `refresh`, test ONLY the changed capability on 1 representative authorized project with Owner's explicit confirmation. | Untouched history cells and other capabilities. |

---

## 2. Three Execution Paths for Real ChatGPT Web Verification

Always choose the lowest-cost path that actually works in the current session:

### Path A — Built-in Browser Subagent (Preferred)
1. Pass the exact `chatgpt_plugin_name` (from `host-profile.local.json`) and the single consolidated prompt from `delta-plan.json` to the `browser` subagent (`Model: "flash"`).
2. Instruct the browser subagent to:
   - Open `https://chatgpt.com`, verify login state (if login or CAPTCHA/Turnstile appears, pause immediately without bypassing).
   - Start a fresh chat with the official MCP plugin (`chatgpt_plugin_name`) enabled.
   - Send the single verification prompt and wait until tool calls + final reply finish completely.
   - Return the exact observed ChatGPT output (project list, file content/bytes/hash, revocation refusal codes, representative thread page/last-turn details) and keep a host-verified screenshot.
3. Cross-check every claimed fact locally via read-only commands:
   - Exact file bytes & SHA-256 on disk for any `project_files_read` sample.
   - Read-only tail of `$RUNTIME_DIR/work/remote-audit.jsonl` confirming the live local origin received the exact read/refusal RPCs during the test window and executed zero write/save/export tool calls.
   - Native thread first/last public message comparison for any newly tested `repo_agent` thread.
4. When the browser pauses on `LOGIN_REQUIRED`, do NOT open a new browser subagent after the Owner signs in — resume the existing browser subagent in the same open tab via `send_message`.

### Path B — Single Copy-Paste Prompt Fallback (Zero Automation Overhead)
When `chatgpt.com` is not logged in, gated by anti-bot protection, or the host has no interactive browser available:
1. Present the single compact prompt from `delta-plan.json` directly to the Owner in a fenced Markdown block, naming the exact plugin (`chatgpt_plugin_name`) to use.
2. Owner pastes it into ChatGPT Web once and pastes back the reply (or confirms each check).
3. Agent performs the same read-only local native cross-checks before writing any acceptance record.

### Path C — Optional Codex Independent Audit
Only use when the Owner explicitly requests Codex, or during major MCP core version upgrades / security architecture changes. Hand off the frozen `frozen-targets.json` and `frozen-snapshot.json`.

---

## 3. Honest Verdict & Provenance Rules

Never violate `ops/acceptance.py` and `ACCEPTANCE_SPEC.md`:

| Verdict | Required `evidence_tier` | Required Fields & Rules |
| :--- | :--- | :--- |
| `passed_real` | `real_chatgpt_business` | Real ChatGPT Web via official plugin + local read-only cross-check passed. Must include `report_path`, `sample_summary`, and (for `capability`) non-empty `tested_projects`. |
| `passed_controlled` | `real_chatgpt_controlled` | Real ChatGPT Web negative security check (revocation / unauthorized / exclude refusal) or controlled sample when no business sample exists. Must include `report_path` and `sample_summary`. Never disguise as `passed_real`. |
| `verified_no_sample` | `native_audit` | Only for `repo_agent` cells! Forbidden for `capability` and `negative_security`. Must be backed by independent read-only inspection of local native source storage confirming 0 legitimate business sessions for that project. |
| `coverage_unconfirmed` | Any valid tier | Use honestly when `coverage_complete=false`, backend link is incomplete, or an optional capability (like write/export) was not tested. |
| `failed` | Any valid tier | Record exact `failure_reason` (`mcp_missing_native_session`, `incomplete_read_or_pagination`, `wrong_content_or_last_turn`, `capability_failure`, `security_boundary_violation`, `service_or_auth_failure`, `other`) + `report_path`. |

### Provenance (`verifier_role` & `verified_by`)
- Under `ACCEPTANCE_SPEC.md` §1, `verifier_role = "independent"` is reserved for **Codex or Owner** (`verified_by = "owner"` when verified in real ChatGPT Web with Owner confirmation / Owner-visible session; `verified_by = "codex"` ONLY when Codex actually ran it).
- NEVER write `verified_by = "codex"` unless Codex ran the verification.
- NEVER write `verifier_role = "independent"` based purely on local Python unit tests or curl without real ChatGPT Web evidence (except `verified_no_sample` with `evidence_tier = "native_audit"` backed by a real read-only native storage audit).

---

## 4. Standard Recording & Closure Sequence

1. Write private evidence report to `$RUN_DIR/REPORT.md` (`0600`) recording:
   - UTC start/end timestamps, `host_id`, `snapshot_seq`, `snapshot_self_sha256`, `runtime_fingerprint`, `policy_digest`.
   - Exact change summary (kept / added / revoked projects & capabilities).
   - Real ChatGPT Web observed results + local read-only cross-check hashes (no secrets, no full private chat dumps).
   - Final verdict table for every recorded target + list of intentionally skipped unchanged targets.
2. Execute the exact pre-bound `ops/mcp_ops.py record` command(s) for each verified target using `--profile "$PROFILE"`, `--snapshot-file "$RUN_DIR/frozen-snapshot.json"`, and `--verification-started-at "<UTC>"`.
3. Update sync probe and re-render dashboard:
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" probe-sync --profile "$PROFILE"
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" render --profile "$PROFILE"
   ```
4. Inspect `$OUTPUT_DIR/acceptance-targets.json` to confirm `global_warnings == []`, expected project count, and zero false greens.
