# Peters ChatGPT MCP Server — v0.6.0 Release Notes

## 1. Product Philosophy & Architecture Simplification

`v0.6.0` replaces the brittle, high-maintenance internal verification chains of `v0.5.x` with a **minimalist, continuous-availability history reading core** built on the existing mature MCP server, Cloudflare Access authentication, repository/worktree file access, candidate delivery, original file save/export, unified v1/v2 policy, and R6 operations dashboard infrastructure.

Guiding principles:
- **Default available within authorized scope**: once a Repo and Agent source are authorized, normal historical and newly growing conversations in that scope are discoverable and readable without per-thread grants or frozen revision pins.
- **Minimal dependency on third-party internal formats**: stop whitelisting undocumented internal protobuf fields, internal execution lifecycle enums, internal system message producers, or filesystem directory birthtime windows.
- **Localized fault tolerance**: malformed individual records or active incomplete trailing writes are isolated and reported via localized warnings rather than blocking an entire conversation.
- **Preserved security & privacy boundaries**: authorized/revoked projects, `denied_threads`, project `exclude` rules, cross-project fork isolation, live symlink escape blocking, credential redaction, and strict exclusion of private reasoning (`thinking`), raw tool payloads, and raw source files remain fully enforced.

## 2. Key Architectural Changes vs. v0.5.9

### AntiGravity Minimalist History Core (~3,730 lines → ~560 lines)
- **Removed 4 obsolete proving modules**: `agent_history_antigravity_commit.py`, `agent_history_antigravity_events.py`, `agent_history_antigravity_relations.py`, `agent_history_antigravity_shadow.py`.
- **Dynamic index schema discovery**: probes `conversation_summaries.db` columns dynamically via `PRAGMA table_info` instead of hardcoding `PRAGMA user_version == 3` or a narrow client version regex; retries transient SQLite WAL locks on active sessions.
- **Direct public message extraction**: prefers `brain/<id>/.system_generated/logs/transcript_full.jsonl` (with fallback to `transcript.jsonl` and schema-tolerant protobuf fallback to `conversations/<id>.db`), extracting ONLY `USER_INPUT` (`USER_EXPLICIT`, including `/compact` cleared steps and attachment-only placeholders) and public `PLANNER_RESPONSE` (`MODEL`, never `thinking`).
- **Eliminated whole-thread false-positive blockers**: active thread index lag (`steps.count > index.step_count`), unknown protobuf fields (e.g. `executor[0].10.1.41`), unknown `SYSTEM_MESSAGE` steps, execution branch order changes, transcript/DB internal step deltas, and non-public step replays no longer fail-close entire conversations.

### Codex Continuous-Availability & Legal Worktree Continuity (`git_continuity.py` + `history.py` + `history_scan.py`)
- **Objective Git Worktree Migration Continuity**: added `peters_mcp/git_continuity.py` (`ProjectGitIndex`). When a thread's recorded `cwd` points to a moved/pruned git worktree or deleted non-excluded project subdirectory, ownership is verified objectively via cryptographic Git commit containment (`git cat-file -e <git_sha>^{commit}`) or unique normalized `git_origin_url` match against authorized repositories — while strictly honoring `exclude` rules, project revocation, `denied_threads`, and never stealing live unrelated repositories.
- **Removed physical directory birthtime blocking (`check_origins`)**: prevents legitimate threads from losing access after normal directory re-clones, moves, or engineering maintenance.
- **Forward-compatible JSONL scanning & active-write tolerance**: unknown future Codex record types, oversized non-public records, and live append growth during `find`/`read` no longer fail-close the thread (in-place same-size rewrites, truncations, and file replacements remain rejected); added automatic `archived_sessions/` fallback when rollouts move before `state_5.sqlite` updates.

### Unified Policy & Interface Ergonomics (`agent_history.py`, `agent_history_service.py`, `server.py`)
- **`path_aliases` without frozen per-thread revision pins**: configured project move aliases cover the former root and its non-excluded subdirectories continuously as threads grow.
- **Active-conversation revalidation**: monotonic append growth during `find_agent_threads` revalidation no longer throws spurious `restart_required`.
- **Higher long-thread budgets**: raised `MAX_THREAD_BYTES` to 32 MiB, `MAX_MESSAGES` to 50,000, and aggregate per-source scan cap to 256 threads / 512 KiB.
- **Clearer tool ergonomics**: case-insensitive & alias normalization for `source_id` / `agent` (`AntiGravity` / `anti-gravity` / `ag`, `Codex`, `DeepSeek`), actionable `thread_ref` misuse hints, and `available_sources` returned on `find_agent_threads`.

## 3. Regression Test Alignment (Section 10)

All 63 mature-infrastructure test suites (Cloudflare Access, repository/worktree file access, candidate delivery, original file save/export, chunked export, Codeg, DeepSeek, policy/generations/admin, MCP protocol) remain intact and passing.

- **Added permanent `v0.6.0` regression suite**: `tests/test_v060_minimal_history_core.py` covering AntiGravity future schema/version tolerance, index lag, `/compact`, attachments, unknown `SYSTEM_MESSAGE`, malformed lines, DB-only fallback with unknown protobuf field 41 & zero `thinking` leakage, real `git worktree move` & `remove` continuity, `archived_sessions/` fallback, `exclude`/revocation/live-unrelated-repo boundaries, and parameter alias normalization.
- **Aligned 4 mixed test files** (`test_agent_history_mcp.py`, `test_history_inheritance.py`, `test_history_stream.py`, `test_agent_history_v2_core.py`): preserved all authorization, revocation, cross-project, symlink-escape, in-place rewrite, and redaction assertions while updating expectations for AntiGravity inheritance, unknown future Codex record tolerance, and unpinned `path_aliases`.
- **Removed 19 obsolete `v0.5.x`-only internal-proving test files from `versions/0.6.0/tests/`** (`versions/0.5.9/tests/` remains frozen and unchanged): tests that exclusively asserted the removed `_commit`/`_events`/`_relations`/`_shadow` modules, strict protobuf field whitelists, `native_index_lagging` blocking, `check_origins()` physical birthtime blocking, `unknown_record_type_cannot_prove_association`, or frozen `source_revision` migration pins.
