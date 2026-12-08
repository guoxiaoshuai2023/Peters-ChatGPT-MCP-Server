# Peters ChatGPT MCP Server — v0.6.5 Release Notes

## v0.6.5 Maintenance Release — Continuous Workspace Discovery & History Availability (Derived from Frozen v0.6.4)

Resolves [Issue #33](https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server/issues/33): prevents normal authorized directory-project growth, hot `v2` policy activations, and linked Git worktree additions from triggering background QoS workspace-discovery step timeouts (`step_timeout` / `processing -> restart_required` loops) or multi-second latency across unrelated authorized projects, while preserving every existing authorization, revocation, `exclude`, cross-project overlap, and FD-budget invariant:

- **Fast, cooperative, live-stamp-verified directory workspace discovery (`peters_mcp/workspaces.py`)**:
  - Replaced repeated per-directory full-path `_open_path()` / `AgentPolicy.excludes()` ancestor walks / `_overlap()` calls in `_contained_primary_repos_iter()` with parent-grouped relative `dir_fd` no-symlink opens (strictly bounded to <= 4 open FDs), one-time per-root policy and sibling-project prefix precomputation, and cooperative `authorization_check` yields every 128 visited directories.
  - Added zero-TTL live `lstat` directory witnesses (`_verify_contained_scan_iter`) so warm directory-mode cache hits verify unchanged directory trees in milliseconds instead of re-walking thousands of subdirectories on every tool call; ordinary file writes inside a few subdirectories refresh only those directories' live stamps when the directory inode, `.git` presence, and child-directory membership are unchanged, while any directory creation/removal, replacement, symlink swap, or `.git` change immediately triggers a full no-follow rescan.
  - Added cooperative `authorization_check` yields across contained Git repositories and linked worktrees inside `_discover_iter()`, plus a bounded per-repository live-stamp-verified cache (`_repo_discovery_cache`) so adding or modifying one repository/worktree only re-probes the affected repository.
  - Attached a process-local, bounded, live-stamp-verified discovery cache holder to each `scope_policy` instance via `WeakKeyDictionary` (`_policy_discovery_cache`), eliminating empty-cache cold storms across transient `Catalog.from_policy()` views (including `project_guard._reservation` commit-time rechecks) without affecting worker pickling or cross-generation isolation.
- **Hot `v2` activation view caching (`peters_mcp/catalog.py`)**:
  - Fixed `Catalog._current_view()` so hot `v2` policy activations (adding/updating/revoking projects without server restart) cache and reuse the newly activated generation view keyed by `(generation_digest, project_tokens)` inside bounded `_generation_views`, preventing every subsequent HTTP request from discarding its catalog view and forcing a cold multi-project discovery.
- **Parent delivery topology budget & single-project Codex scope isolation (`peters_mcp/history_process.py`, `peters_mcp/history.py`, `peters_mcp/server.py`)**:
  - Separated parent-side whole-topology `_verify_delivery_topology()` from the worker's single-step `3.0s` heartbeat budget (`max(self._step_seconds, 12.0)` for standard `>= 1.0s` budgets while preserving tight synthetic test bounds `< 1.0s` and caller `_reply_deadline`), eliminating false `restart_required: The physical scope deadline expired.` failures on cold multi-project topology verification after successful worker delivery.
  - Scoped `v2` single-project Codex cursor fingerprints in `HistoryAccess._configuration_iter()` to the requested project's overlap-resolved fingerprint so unrelated non-overlapping worktree additions in other projects do not break active single-project Codex cursors.
  - Bumped server advertised version to `0.6.5` in `peters_mcp/server.py`.
- **Regression coverage**: Added `tests/test_v065_workspace_discovery_availability.py` covering hot `v2` activation view/cache reuse, ordinary file-write witness refresh vs new contained repo / symlink / overlap / revocation fail-closed enforcement, `exclude` carve-outs, bounded slow-validation cooperative continuation without worker stops or restart loops, single-project Codex cursor resilience across unrelated worktree additions, and real macOS `taskpolicy -b` background-QoS multi-project E2E verification.

---

# Peters ChatGPT MCP Server — v0.6.4 Release Notes

## v0.6.4 Maintenance & Gemini Full-Capability Closure Release (Derived from Frozen v0.6.3)

- **Issue #22 follow-up — home-anchored shorthand path (`~/...`) redaction & shell-operator boundary fidelity (`peters_mcp/agent_history.py`)**:
  - Unified POSIX home-shorthand paths (`~/...`, including dotfile/dotdir prefixes such as `~/.codex/...`, space-containing macOS paths such as `~/Library/Application Support/...`, CJK-adjacent prose, inline code `` `~/...` ``, paired delimiters, CLI/env assignments `HOME=~/...` / `--config=~/...` / `${HOME:-~/...}`, and POSIX `PATH`-list entries) directly into the existing linear-time `ABS_PATH`, `_PATH_LIST_PRIVATE_MEMBER`, `_SAFE_LOCAL_PATH_SCAN*`, `_LOCAL_ROOT_SUBSTRS`, and `_extend_spaced_local_path` pipeline with zero ad-hoc branches.
  - Tightened `_LOCAL_PATH_BODY` stop boundaries (`_LOCAL_PATH_STOP`) to stop cleanly before unquoted/unescaped shell control operators (`;`, `|`, `||`, `&&`, trailing `&`, `&>`) while completely redacting shell-escaped literal characters (`\;`, `\|`, `\&`, `\ `, `\\` without over-consuming `\\;`), directly quoted path arguments containing literal `;`/`|`/`&` (including space-containing directory names without extensions such as `cd "~/Documents/Notes; Archive"` or `cd "<local-root>/A | B"`), single intra-segment `&` (such as `R&D`), while preserving explicit shell `-c`/`eval` command tails (such as `sh -c "~/script.sh; cat docs/guide.md"`) and web URL query/matrix delimiters (`https://...`).
  - Preserves non-path tilde syntax (`10~20`, `~50%`, `~30s`, `~1/2`, `com~apple~CloudDocs`), web URLs (`https://example.com/~alice/docs`, `https://example.com/~/docs`), genuine relative paths (`docs/guide.md`, `docs/~/guide.md`), and bare `~/` with adjacent whitespace or punctuation (`cd ~/ && ls`, `cd ~/, then`, `home is ~/.`) in strict $O(n)$ linear time.
  - Bumped server advertised version to `0.6.4` in `peters_mcp/server.py`.
- **Gemini Web & Gemini for Mac verification evidence & platform boundary documentation (`GEMINI_CLIENT.md`, `MAINTAINING.md`)**:
  - Recorded representative Gemini for Mac (`1.150.3.1601`) live production core read/write evidence collected on formal `v0.6.3` (multi-page Codex discovery with `coverage_unverified` warning and full 27-entry read, full 25-entry AntiGravity read alongside historical `1 user + 18 assistant = 19` native projection reconciliation, zero-positive-sample audit of Codeg/DeepSeek in the tested window, and native confirmation-gated `prepare_candidate` + `save_candidate` verification).
  - Documented wire-traced isolated Dev file-delivery probe observations across tested Gemini Web and Gemini for Mac modes/payloads (0 `resources/*` RPCs across 102 HTTP records, no `openai/fileParams` injection, 594B synthetic PDF text-parameter control, no reliable binary materialization or save-back loop established), keeping `file_export_tools.py` unchanged with its verified `2026-07-28` fail-closed gate intact.
  - Documented the per-host tool surface configuration model (least-privilege 14-tool vs 18/27-tool deployment) and isolated startup / SDK tool enumeration / scope-overlap verification SOP in `MAINTAINING.md`.
- **Regression coverage**: Added `tests/test_v064_home_shorthand_redaction.py` covering Issue #22 reproducers, shell-operator boundaries (`;`, `&&`, `|`, `||`, `&>`), delimiters/spacing/`PATH` lists, non-path tilde controls, end-to-end `AgentHistoryCore` projection, and linear-time stress bounds; aligned `tests/test_v063_inline_code_redaction.py` control line where `HOME=~/workspace` is now redacted.

---

# Peters ChatGPT MCP Server — v0.6.3 Release Notes

## v0.6.3 Maintenance & Multi-Client Release (Derived from Frozen v0.6.2)

- **Issue #22 follow-up — general inline-code, colon-delimited & spaced assignment local path redaction (`peters_mcp/agent_history.py`)**:
  - Narrowed `_SAFE_LOCAL_PATH_SCAN`'s `relcode` branch to genuine single unspaced relative-path tokens inside backticks, removing the ad-hoc `file://` negative-lookahead special case while redacting inline-code environment/flag assignments (`HOME=<local-home>`, `WORKDIR=<local-home>/project`, `--root=<local-home>/data`, `URL=file://<local-home>`) and preserving genuine relative paths (`docs/path/guide.md`, CJK relative paths, `my-dir/sub/guide.md`, `../sub/...`) and `https://` web URLs.
  - Added forward POSIX `PATH`-list scanning (`_redact_path_list_assignment`) alongside refined `ABS_PATH` colon boundaries (`_LOCAL_PATH_BODY`) so recognizable `PATH`-like assignments (including long or space-containing public prefixes, multi-member spaced private directories, shell compound members such as `${PATH:-...}` / `$(...)` and `${PATH}` / `"${PATH}":...` prefixes, relative components such as `bin` / `node_modules/.bin`, and empty `::` components) redact every private path completely while preserving public entries, shell syntax, separators, out-of-list timestamps/line numbers, and non-`file://` URI schemes (`my_file://...`, `s3://...`).
  - Extended `_extend_spaced_local_path()` in strict $O(n)$ linear time to recognize all enclosing ASCII and CJK paired delimiters around `KEY=<local-path>`, `--flag=<local-path>`, or colon-prefixed assignments, and stop cleanly before subsequent assignments, `PATH` colon separators, or CLI flags.
- **Multi-client product support — Gemini Web verified, Gemini for Mac remote RPC pending desktop verification (`peters_mcp/server.py`, `peters_mcp/candidates.py`, `deployment/register_gemini_oauth_client.py`, `GEMINI_CLIENT.md`)**:
  - Added optional validated `PETERS_MCP_SERVER_NAME` environment variable (`create_server(..., server_name=...)`, default `"Peters ChatGPT MCP Server"`) so multi-host deployments advertise distinct `serverInfo.name` labels in Gemini without modifying `ProgramArguments`, `access.local.json`, `ops/inspect_host.py`, or breaking rollback to `v0.6.2` / `v0.6.1`.
  - Generalized candidate Markdown attribution and write-confirmation prompt wording (`candidates.py`) while keeping `readOnlyHint=false` metadata and exact path/content preview binding unchanged (noting explicitly that preview tickets do not constitute user consent and operators should retain per-action "Always ask" / "Allow once" confirmation in Gemini rather than "Always allow").
  - Added zero-dependency Cloudflare Managed OAuth discovery & RFC 7591 Gemini client registration helper (`deployment/register_gemini_oauth_client.py`, with sanitized HTTP error reporting) and multi-host onboarding + G3 capability matrix guide (`GEMINI_CLIENT.md`).
- **Regression coverage**: Added `tests/test_v063_inline_code_redaction.py` and `tests/test_v063_gemini_multi_client.py`.

---

# Peters ChatGPT MCP Server — v0.6.2 Release Notes

## v0.6.2 Maintenance Release (Derived from Frozen v0.6.1)

- **Durable large-project lazy browse without permanent truncation (`peters_mcp/agent_history.py`, `peters_mcp/agent_history_aggregate.py`)**:
  - Replaced eager whole-project body loading on empty-query browse (`query=""`) with incremental page-by-page verification (`_BrowseSession`) for explicit `source_id` discovery and k-way lazy chunked refill for cross-source `AggregateFind` browse.
  - Eliminates permanent `resource_exhausted` truncation on large Codex projects (e.g. 250+ compressed `.jsonl.zst` histories) under macOS `ProcessType=Background` and removes the historical 256-row cross-source browse truncation cap, while keeping every returned page bound to live authorization, revocation, `exclude`, and bounded IPC limits.
  - **Capacity boundary**: Upstream single-project Codex SQLite metadata snapshots retain their bounded safety cap (`MAX_CANDIDATES = 2048` / `MAX_METADATA_BYTES = 8 MiB`), reporting `narrow_query_required` honestly above 2,048 threads in one project.
- **CJK, non-ASCII adjacent & space-containing local path redaction (`peters_mcp/agent_history.py`)**:
  - Narrowed `ABS_PATH` negative lookbehinds from Unicode `\w` to ASCII `[A-Za-z0-9_]` and excluded trailing CJK closing/separating punctuation from the matched path body, while atomically preserving `http://`/`https://` web URLs (including IDN/Unicode domains and CJK URL path segments) and inline-code relative paths so local paths and `file://` URIs adjacent to CJK/Unicode text redact cleanly to `[REDACTED LOCAL PATH]`.
  - Extended `_safe_text()` to follow space-containing local directory segments, space-containing filenames with extensions, and immediately-quoted local root paths without consuming trailing prose, shell flags/operators, ratio tokens, or subsequent web URLs.
- **Cooperative & cached Git continuity warming (`peters_mcp/git_continuity.py`, `peters_mcp/history.py`)**:
  - Added cooperative, cancellation-resumable generator yielding across repository Git probes (`ensure_git_metadata_loaded_iter`), deduplicated `git remote -v` per shared Git common directory, batched multi-commit checks, and shared the scope-bound `ProjectGitIndex` cache across transient single-thread reads so moved-worktree reads avoid step timeouts under macOS Background QoS.
- **Regression coverage**: Added `tests/test_v062_durable_browse_and_cjk_redaction.py`.

---

# Peters ChatGPT MCP Server — v0.6.1 Release Notes

## v0.6.1 Targeted Patch (Derived from Frozen v0.6.0)

- **Shared public-text local path redaction (`peters_mcp/agent_history.py`)**: Extended `ABS_PATH` in `_safe_text()` so `file://` and `file://localhost` local URIs (including Markdown `file://` links and redundant leading slashes) targeting local home/volume roots are redacted to `[REDACTED LOCAL PATH]` identically to bare local absolute paths.
- **Preserves normal public text, UI-visible notifications, and web links**: Keeps all `http://`/`https://` URLs, lowercase relative API routes, relative paths, normal assistant prose, UI-visible notifications, pagination, and turn structure intact without blocking any thread or reintroducing brittle lifecycle gates.
- **Regression coverage**: Added `tests/test_v061_local_path_redaction.py` covering `file://` URI variants, non-redaction controls, and end-to-end `AgentHistoryCore` projection fidelity.

---

# Peters ChatGPT MCP Server — v0.6.0 Release Notes

## 1. Product Philosophy & Architecture Simplification

`v0.6.0` replaces the brittle, high-maintenance internal verification chains of `v0.5.x` with a **minimalist, continuous-availability history reading core** built on the existing mature MCP server, Cloudflare Access authentication, repository/worktree file access, candidate delivery, original file save/export, unified v1/v2 policy, and R6 operations dashboard infrastructure.

Guiding principles:
- **Default available within authorized scope**: once a Repo and Agent source are authorized, normal historical and newly growing conversations in that scope are discoverable and readable without per-thread grants or frozen revision pins.
- **Minimal dependency on third-party internal formats**: stop whitelisting undocumented internal protobuf fields, internal execution lifecycle enums, internal system message producers, or filesystem directory birthtime windows.
- **Localized fault tolerance**: malformed individual records or active incomplete trailing writes are isolated and reported via localized warnings rather than blocking an entire conversation.
- **Preserved security & privacy boundaries**: authorized/revoked projects, `denied_threads`, project `exclude` rules, cross-project fork isolation, live symlink escape blocking, credential redaction, and strict exclusion of private reasoning (`thinking`), raw tool payloads, and raw source files remain fully enforced.

## 2. Key Architectural Changes vs. v0.5.9

### AntiGravity Minimalist History Core (~3,730 lines → ~630 lines)
- **Removed 4 obsolete proving modules**: `agent_history_antigravity_commit.py`, `agent_history_antigravity_events.py`, `agent_history_antigravity_relations.py`, `agent_history_antigravity_shadow.py`.
- **Dynamic index schema discovery**: probes `conversation_summaries.db` columns dynamically via `PRAGMA table_info` instead of hardcoding `PRAGMA user_version == 3` or a narrow client version regex; retries transient SQLite WAL locks on active sessions; strictly tracks workspace list completeness (`context_complete` / `project_partition_complete`) and enforces `excluded_related` on inheritance reads.
- **Direct public message extraction**: prefers `brain/<id>/.system_generated/logs/transcript_full.jsonl` (with fallback to `transcript.jsonl` and schema-tolerant protobuf fallback to `conversations/<id>.db`), extracting ONLY `USER_INPUT` (`USER_EXPLICIT`, unwrapping client `<USER_REQUEST>` / `<ADDITIONAL_METADATA>` envelopes while preserving verbatim user prose, explicit `[User approved artifact]` approvals, `/compact` cleared steps, and attachment-only placeholders without local URIs) and public `PLANNER_RESPONSE` (`MODEL`, never `thinking`). SQLite fallback decodes real native protobuf fields (`USER_INPUT` fields 2/3/7/9 including structured slash-command/link/path scope items, `PLANNER_RESPONSE` fields 1/8), requires explicit sender source (`4`/`2`) and finalized status (`3`/`5`, falling back to protobuf field 4 if the `status` column is absent), and reports `partial` assessment whenever warnings or pruned/unknown public items occur.
- **Eliminated whole-thread false-positive blockers**: active thread index lag (`steps.count > index.step_count`), unknown protobuf fields (e.g. `executor[0].10.1.41`), unknown `SYSTEM_MESSAGE` steps, execution branch order changes, transcript/DB internal step deltas, and non-public step replays no longer fail-close entire conversations.

### Codex Continuous-Availability & Legal Worktree Continuity (`git_continuity.py` + `history.py` + `history_scan.py`)
- **Objective Git Worktree Migration Continuity**: added `peters_mcp/git_continuity.py` (`ProjectGitIndex`). When a thread's recorded `cwd` points to a moved/pruned git worktree or deleted non-excluded project subdirectory, ownership is verified objectively per-context via cryptographic Git commit containment (`git cat-file -e <git_sha>^{commit}`) or unique normalized `git_origin_url` match against authorized repositories — while strictly honoring `exclude` rules, project revocation, `denied_threads`, rejecting live unrelated git repos / live non-git directories / live symlink escapes, and never pooling Git evidence across unrelated recorded `cwd` contexts.
- **Removed physical directory birthtime blocking (`check_origins`)**: prevents legitimate threads from losing access after normal directory re-clones, moves, or engineering maintenance.
- **Forward-compatible JSONL scanning & active-write tolerance**: unknown future Codex record types, oversized non-public records, and live append growth during `find`/`read` no longer fail-close the thread (in-place same-size rewrites, truncations, and file replacements remain rejected across scan and final delivery checks); added automatic `archived_sessions/` fallback when rollouts move before `state_5.sqlite` updates.

### Unified Policy & Interface Ergonomics (`agent_history.py`, `agent_history_service.py`, `agent_history_aggregate.py`, `server.py`)
- **Continuous `path_aliases` alongside preserved legacy static exceptions**: normal project inheritance (`assigned is None`) and continuous `path_aliases` grow freely without per-thread revision pins, while explicitly approved v2 legacy static exceptions (`assigned is not None`) retain exact cut verification (`source_identity`, `source_revision`, `project_fingerprint`, and optional `migration_metadata_sha256`) for both single-log and legacy paired (`paired:...`) transcript cuts.
- **Strict monotonic append revalidation on `find_agent_threads`**: active `codex` and `antigravity` conversations that append new messages during `find` revalidation continue seamlessly when canonical/context/identity/title binding and the full committed message prefix remain byte-for-byte intact, while edits, truncations, or metadata changes still fail-closed (`restart_required`).
- **Higher long-thread budgets**: raised `MAX_THREAD_BYTES` to 32 MiB, `MAX_MESSAGES` to 50,000, and aggregate per-source scan cap to 256 threads / 512 KiB.
- **Clearer tool ergonomics**: distinct source-ID vs canonical agent-name alias normalization (`source_id="deepseek"` / `agent="deepseek_harness"` / `agent="deepseek"`, `AntiGravity` / `anti-gravity` / `ag`, `Codex`), actionable `thread_ref` misuse hints, and `available_sources` returned on `find_agent_threads`.

## 3. Regression Test Alignment (Section 10)

All 68 test modules in `versions/0.6.0/tests/` discover and pass cleanly under `python -m unittest discover -s tests` (0 import errors), preserving full coverage of Cloudflare Access, HTTP/stdio delivery, background QoS timeout/revocation recovery, repository/worktree file access, outermost project exclusions, candidate delivery, original file save/export, chunked export, Codeg, DeepSeek, policy/generations/admin, and MCP protocol.

- **Added permanent `v0.6.0` regression suite**: `tests/test_v060_minimal_history_core.py` covering AntiGravity future schema/version tolerance, `<USER_REQUEST>`/`<ADDITIONAL_METADATA>` envelope unwrapping vs literal tags, index lag, `/compact`, attachments, unknown `SYSTEM_MESSAGE`, malformed lines, mixed/corrupt `workspace_uris` & `excluded_related`, DB-only fallback with real protobuf fields 2/3/9 + explicit source/status checks + zero `thinking` leakage, real `git worktree move` & `remove` continuity, live non-git dir & unattributed multi-cwd rejection, `archived_sessions/` fallback, v2 static exception cut preservation vs continuous inheritance, strict monotonic append vs in-place edit during `find` revalidation, DeepSeek canonical `agent`/`source_id` filtering, and `exclude`/revocation boundaries.
- **Aligned 5 mixed test files** (`test_agent_history_mcp.py`, `test_history_inheritance.py`, `test_history_stream.py`, `test_agent_history_v2_core.py`, `test_v055_background_qos_and_timeout_recovery.py`): preserved all authorization, revocation, cross-project, symlink-escape, in-place rewrite, background QoS, timeout recovery, and redaction assertions while decoupling from removed v0.5.x internal-proving helpers.
- **Removed 19 obsolete `v0.5.x`-only internal-proving test files from `versions/0.6.0/tests/`** (`versions/0.5.9/tests/` remains frozen and unchanged): tests that exclusively asserted the removed `_commit`/`_events`/`_relations`/`_shadow` modules, strict protobuf field whitelists, `native_index_lagging` blocking, `check_origins()` physical birthtime blocking, `unknown_record_type_cannot_prove_association`, or frozen `source_revision` migration pins.
