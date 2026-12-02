# 0.5.9 candidate (history reading robustness, honest failure/coverage reporting & local structural diagnostics over 0.5.8)

Strengthens the history reading subsystem's compatibility, failure-classification
honesty, local diagnosability, and long-term automated regression coverage
without weakening any workspace-attribution, prompt-override, public-content, or
revocation security boundary:

- **Extensible, byte-exact structured public user-input registry
  (`agent_history_antigravity_native.py`)**:
  - Replaces brittle plain-text-only `CortexStepUserInput.3` (`TextOrScopeItem`)
    checking with a closed, audited `_SCOPE_ITEM_RENDERERS` registry verified
    byte-for-byte against `CortexStepUserInput.2` (`body`) and paired
    `<USER_REQUEST>` transcript text in both committed (`status=3`) and
    compacted (`status=5`, both body-retained and body-omitted) steps, while
    preserving legacy `v0.5.8` plain-text-only slash-prefix compatibility:
    - `ContextScopeItem.27` (`SlashCommandScopeItem`, `allowed={1}` rejecting
      `argument_values`): supports built-in `SYSTEM` slash commands (`type=1`,
      e.g. `/compact`, `/plan`, `SlashCommandInfo` `allowed={1, 3, 4}` rejecting
      `model_facing_text`) and built-in `SKILL` slash commands (`type=2`,
      e.g. `/generative_ui`, `allowed={1, 2, 3, 4, 5}`, requiring
      `definition_path` strictly under `<antigravity_root>/builtin/skills/<folder>/SKILL.md`
      with folder matching `name` without disk reads, plus mandatory exact
      built-in `<SKILL>` pointer template in `model_facing_text`).
    - `ContextScopeItem.29` (`LinkScopeItem`, closed `{1..5}` ->
      `@[<display_label>:<title>]`).
    - `ContextScopeItem.1` (`file`) and `ContextScopeItem.2` (`directory`) via
      `PathScopeItem` (closed path metadata `{1..6}`, zero file content, strict
      URI/path validation with traversal/control-char rejection, and mandatory
      canonical-target correspondence across URI, absolute path, and
      workspace-relative maps -> `@[<path>]`).
  - Uses a zero-recursion, bounded iterative frontier matcher
    (`_MAX_USER_ITEMS=256`, `_MAX_SCOPE_TOKENS_PER_ITEM=16`,
    `_MAX_ITEM_MATCH_STATES=4096`) that returns explicit `resource_exhausted`
    instead of hitting Python recursion limits.
  - Recognizes Antigravity's built-in 2-step `/compact` checkpoint execution
    (`USER_INPUT` `/compact` + `CHECKPOINT` step `23`, `invocations=0`,
    `termination_reason=9` `TERMINAL_CUSTOM_HOOK`, zero error/model/tool steps)
    while keeping all non-compact or non-zero-invocation `termination_reason=9`
    executions strictly fail-closed.
  - Unknown `ContextScopeItem` variants, unaudited subfields, contradictory
    path representations, and any 1-byte disagreement remain strictly
    fail-closed (`native_unsupported_scope_item` /
    `native_visible_message_mismatch`).
- **End-to-end verified pure-attachment user turns (`status=3`)
  (`agent_history_antigravity.py`, `agent_history_antigravity_native.py`)**:
  - Strictly scoped to `v2` automatic inheritance (`snapshot_for_inheritance`),
    cross-checking SQLite `CortexStepUserInput.9` (`Media.{1: mime_type, 5: uri}`)
    1-to-1 against paired `transcript.jsonl` / `transcript_full.jsonl` `media`
    metadata (with companion media agreement and TOCTOU re-verification) when
    the user request body is strictly empty (`""` or
    `<USER_REQUEST>\n\n</USER_REQUEST>...`).
  - Emits a clearly labeled, deterministic, path-free placeholder
    (`[Attachment-only user message (native-verified): N attachment(s); ...]`)
    that never masquerades as user prose, distinguishes native-verified turns
    from transcript-only paths, and never leaks raw `<USER_REQUEST>` wrappers
    or local `file:///` URIs.
  - Preserves exact `v0.5.8` public projections for ordinary transcript-only
    paths (`v2` approved static exceptions and `v1` explicit threads), never
    silently expanding a pinned static exception cut. Compacted `status=5` steps
    with empty body, items, and native media remain strictly fail-closed.
- **Honest failure classification & coverage reporting (`agent_history.py`,
  `agent_history_antigravity.py`, `agent_history_deepseek.py`)**:
  - `v1`: emits `inheritance_unsupported` (registered in `ERROR_CODES` and
    `coverage_status`) with `coverage_complete=false` when `inherit_projects=true`
    is configured on an adapter whose `supports_inheritance` is `False`, while
    preserving explicit thread grants and denial of ungranted threads.
  - AntiGravity `v2`: preserves `unsupported_format` in
    `snapshot_for_inheritance` / `snapshot_for_inheritance_iter` for transcript
    ordering/replay failures (`_ReplayError`, including non-monotonic step-index
    regression) and `native_unsupported_scope_item` instead of collapsing them
    into `association_unverified`; ownership/workspace and `_planner` field `41`
    (`template_overrides`) redlines remain fail-closed `association_unverified`
    with zero internal field detail leaked remotely.
  - DeepSeek Harness `v2`: preserves real `resource_exhausted`,
    `unsupported_format`, and `waiting_source_stable` warnings alongside
    `association_unverified` in `discover_project` without raising budgets or
    changing the `v4` Zstandard decoder, while keeping authorized `v4.zstd`
    sessions discoverable and readable.
- **Local-only read-only bounded structural diagnostics (`agent_history_admin.py`,
  `agent_history_generation.py`, `agent_history_policy.py`)**:
  - Adds strictly read-only (`read_only=True`, zero writes to `generations/`
    or `observed.json`, zero default scratch touches), bounded Pass-2
    (`_DIAGNOSE_MAX_CANDIDATES=256`, `_DIAGNOSE_MAX_SECONDS=15.0`, with honest
    `diagnostic_truncated` reporting and skipping already-verified threads),
    path-safe CLI `diagnose` operation (`--descriptor`, optional `--project`,
    `--source`), never exposed as a remote MCP tool, returning only content-free
    structural counts and items (`stable_thread_id_prefix`, `stage`, `state`,
    `reason`, `detail`) with zero titles, bodies, raw native UUIDs, or private
    paths (including on error stderr).
- **Permanent 6-group synthetic regression suite
  (`tests/test_v059_history_robustness.py`)**:
  - Covers G1–G6 positive and adversarial negative security controls in CI.
- **Verification status**: Synthetic unit, security, G1–G6 robustness, ops, and
  isolated multi-host witness/real-sample checks pass; candidate bundle remains
  unpromoted pending independent Codex engineering acceptance and Owner approval.

# 0.5.8 candidate (outermost project directory single-authorization scope & Antigravity 2.36 input invariants over 0.5.7)

Delivers single-authorization outermost-directory project scope so operators
authorize one outermost project directory once under one `project_id` while
automatically covering the project root, ordinary subdirectories, contained
primary Git repositories (at the root or nested subdirectories), dynamically
created linked Git worktrees on other branches, and verifiable same-project
child/subagent threads, while keeping every cross-project and private-content
boundary strictly fail-closed:

- **Outermost directory scope with contained Git repository, submodule, bare-repo & dynamic
  worktree discovery (`workspaces.py`, `catalog.py`, `file_targets.py`,
  `file_discovery.py`, `file_jobs.py`, `agent_history_admin.py`,
  `agent_history_generation.py`, `history.py`, `agent_history.py`,
  `agent_history_antigravity.py`, `agent_history_codeg.py`,
  `agent_history_deepseek.py`)**:
  - Combines two complementary discovery mechanisms for `mode="directory"`
    projects:
    1. **Upfront bounded no-symlink BFS** (`MAX_CONTAINED_REPO_DEPTH = 32`,
       `MAX_CONTAINED_SCAN_DIRS = 4096`, `MAX_CONTAINED_REPOS = 128`, skipping
       only heavy dependency/cache/OS directories rather than `build`/`dist` or
       ordinary hidden folders like `.repos`/`.worktrees`/`.local`) populates
       `list_worktrees` and file tools with owned primary `.git` **directories**
       (`stat.S_ISDIR`) and their registered linked Git worktrees without
       recursing past an outer primary `.git` boundary.
    2. **Candidate-driven bottom-up reverse verification** in
       `RepositoryRegistry.associate()` and
       `RepositoryRegistry.linked_worktree_roots_for_paths_detailed()` (integrated
       into all four history sources: Codex, Antigravity, Codeg, and DeepSeek
       Harness including large-store slug-partition mode) removes arbitrary
       depth, sibling-directory-count, and repository-count caps for history
       attribution and also verifies nested independent primary repositories
       inside an outer `.git` repository, owned Git submodules (both inside
       contained repos and inside their external linked worktrees), and
       bare-repository linked worktrees owned strictly inside `project.root` —
       using a zero-subprocess `.git` pointer prefilter (`MAX_LINKED_PARENT_HOPS = 512`,
       `MAX_REVERSE_CANDIDATE_PATHS = 4096`) followed by full strict `associate()`
       proof. Memoization commits visited parent nodes ONLY on definite terminal
       outcomes so truncated walks can never poison or suppress shallower sibling
       paths, and any budget truncation (hop cap, `4,096` distinct candidate
       paths, or DeepSeek's `256`-entry full-partition / `256`-slug fallback cap)
       honestly reports `coverage_complete=false` with `resource_exhausted`.
       Foreign `.git` pointer files, forged external submodule pointers,
       symlinks, excluded paths, and overlapping cross-project worktrees remain
       strictly fail-closed (`foreign_repository_boundary` / `outside` / `conflict`).
  - **Cooperative multi-project discovery & live-stamp-verified reuse under
    background QoS (`workspaces.py`, `history.py`, `agent_history.py`)**:
    `RepositoryRegistry.discover_all_iter()` yields cooperative
    `authorization_check` checkpoints between projects, eliminates redundant
    per-repository primary `_probe` calls and duplicate `discover_all()` passes
    across `AgentHistoryCore._codex_config` and `revalidate_result_iter`, and
    reuses verified per-project Git discovery only when every live filesystem
    stamp (`locations`, `controls`, `registrations`, `head_refs`, and
    `_contained_primary_repos`) matches on disk (zero TTL; instant invalidation
    on commits, worktree add/move/remove, nested repo creation, config edits, or
    policy generation changes), eliminating `taskpolicy -b` step timeouts and
    validation-poll livelocks across 10+ project workspaces.
  - Preserves `main` (`repository_id=None`) identity and directory birth-time
    continuity on `mode="directory"` projects (including directories that run
    `git init` after initial sessions exist), while enforcing strict worktree,
    common-dir, and pointer birth-time checks on nested and external worktrees,
    per-context timestamp spans (`context_spans`) for cross-worktree forked and
    subagent child threads, and snapshot-grant compatibility refresh in
    `history.py` when an operator migrates a project root without restarting.
  - Adds validated exact non-wildcard `!relative/path` allowlist carve-outs to
    `project.exclude` (`validate_exclude_pattern`, `path_excluded`) so
    operators can default-deny a private parent folder (`["private",
    "!private/repo-main"]` or `["private/*", "!private/repo-main"]`) while
    exposing only an exact source repository subtree. Excluded paths (both
    existing and deleted) are enforced uniformly across file tools, file
    targets, file discovery, and history attribution (`outside` /
    `path_excluded_by_project_policy`, without creating false
    `unverified_project_candidates`), and never bypass fixed sensitive-source
    or private-root blocks.
  - Allows a self-hosted `v2` authorization store (`store.path` and
    `store.anchor_path`) strictly nested beneath an outermost project root at
    `activate_preview` **only** when both paths are explicitly excluded by that
    project's `exclude` policy (still rejecting any store-inside-store or
    unexcluded overlap and keeping runtime `AgentPolicy.excludes()` hard-blocked).
  - Extends `_approved_physical_scope`, `_registered_git_probes`,
    `GenerationStore.checkpoint_locations`, `FileRootsProof`, `FileTargets`,
    `FileSources`, and `file_jobs` ledger revocation to verify contained
    primary repositories and their linked worktrees end to end.
- **Antigravity Desktop 2.36 queued next-execution & artifact-comment
  `USER_INPUT` invariants (`agent_history_antigravity_native.py`)**:
  - Accepts queued next-execution `USER_INPUT` steps (`first_in_run=True`,
    `created_at < last_created`) when backed by explicit monotonic
    `started_at` (`32`) and `completed_at` (`8`) timestamps satisfying
    `birth <= created_at <= started_at <= completed_at` and
    `step_completed >= max(last_created, last_commit)` alongside full
    `CustomAgentSpec` and workspace-override checks; forged or backdated
    variants fail closed.
  - Strictly validates repeated `.exa.codeium_common_pb.ArtifactComment`
    entries (`CortexStepUserInput.7`, fields `{1, 4, 5, 6, 7, 8}`) for
    artifact-approval ("Proceed") and artifact-comment `USER_INPUT` steps
    (supporting empty and non-empty `user_response` in committed `status=3`
    and compacted `status=5` steps), cross-checking `file:///` URIs, comments,
    `Comments on artifact URI:` prompt envelopes, and `invocations` prompt
    hashes while emitting clean public text (`[User approved artifact]` or user
    comment text) with zero local `file:///` URI leakage.
  - Raises the streaming on-disk SQLite snapshot budget in
    `agent_history_source.py` (`_MAX_SQLITE`) from 96 MiB to 256 MiB (with the
    related-child aggregate budget capped at 512 MiB in
    `agent_history_antigravity_relations.py`) so long-running active Antigravity
    conversations whose `.db` + `-wal` pair exceeds 96 MiB remain readable under
    strict streaming byte and 256 MiB worker RSS limits.
- **Verification status**: Synthetic unit, adversarial security, dynamic
  worktree, forked/subagent child, Antigravity 2.36 queued/artifact-input, and
  full bare-metal regression suites pass; candidate bundle remains unpromoted
  pending independent L4 acceptance and Owner approval.

# 0.5.7 candidate (systematic Antigravity 2.33-2.36 native schema/lifecycle audit & two-phase large-project search over 0.5.6)

Fixes two systematic reliability classes surfaced during joint multi-host
verification while keeping every workspace, prompt-override, customization,
revocation, and coverage security boundary strictly fail-closed:

- **Antigravity Desktop 2.33–2.36 native protobuf schema audit & unified
  lifecycle invariants (`agent_history_antigravity_native.py`,
  `agent_history_antigravity.py`)**:
  - Audited every published 2.33.0–2.36.0 field across `CascadeConfig`,
    `CascadePlannerConfig`, `DeclarativeComponentConfig`,
    `CustomizationDiscoveryConfig`, `CascadeToolConfig`, and `ExecutorMetadata`.
    Provably harmless scalar, boolean, budget, telemetry, and closed-enum
    fields — including `DeclarativeComponentConfig.9`
    (`ComponentResolutionPolicy`, closed `{1, 2}` with enum values strictly in
    `{0: UNSPECIFIED, 1: IGNORE, 2: ERROR}`), `CascadePlannerConfig.61`
    (`response_language`, validated UTF-8 label `<= 64` bytes with no Unicode
    control/format/separator or path/tag characters),
    `CustomizationDiscoveryConfig.14` (`CustomizationInheritanceMode` strictly
    restricted to `{0: UNSPECIFIED, 2: NONE}`, keeping `1: ALL` and
    `3: REPO_AND_ORG` fail-closed), `CascadeConfig.{6, 8, 10, 14}`,
    `CascadePlannerConfig.{14, 15, 25, 48, 55, 60}` (enforcing `ModelOrAlias`
    oneof exclusivity), `CascadeToolConfig.{29, 49, 51}`, and
    `ExecutorMetadata.{4, 5, 13, 19}` (`.exa.cortex_pb.SensitivityLevel`
    strictly restricted to `{0: UNSPECIFIED, 1: STANDARD}`, keeping
    `2: REDACTED`, `3: RESTRICTED`, and all unknown values fail-closed) — are
    accepted only with strict wire-type, value-range, and closed sub-schema
    checks. Every redline field capable of altering workspaces, prompts, custom
    agents, tool descriptions, or injected customizations (`CascadeConfig.12`,
    `CascadePlannerConfig.{2, 26, 27, 36, 39, 40, 41, 42, 44, 54, 56}`,
    `DeclarativeComponentConfig.{1, 12}`,
    `CustomizationDiscoveryConfig.{3..11}`, `CascadeToolConfig.{22, 37, 47}`,
    `ExecutorMetadata.{8, 14, 15}`, and any unknown future field) remains
    strictly fail-closed.
  - Replaced ad-hoc executor status checks with a unified
    `ExecutorTerminationReason` invariant: normal completion (`4=NO_TOOL_CALL`)
    retains terminal-reply verification; legitimate non-normal terminations
    (`1=ERROR`, `2=USER_CANCELED`, `3=MAX_INVOCATIONS`,
    `6=MAX_FORCED_INVOCATIONS`, `7=EARLY_CONTINUE`, `8=TERMINAL_STEP_TYPE`,
    `11=MAX_TOKEN_BUDGET_EXCEEDED`) retain full workspace/override/agent-spec/
    MCP/step-contiguity checks and enforce strict `gen_metadata` invocation
    accounting (`counts <= exp <= counts + err_counts` when `execution_error`
    field `12` is absent, with `err_counts >= 1` required for `ERROR` and
    `exp >= 1` required for `{3, 6, 7, 8, 11}`; zero unaccounted invocations).
    Hook/injected/chained/unspecified reasons (`0`, `9`, `10`, `12`, and
    unknown values) remain strictly fail-closed.
  - Supports mid-execution queued/interrupting `USER_INPUT` steps within an
    active execution only when explicit `started_at` (`32`) and `completed_at`
    (`8`) timestamps prove `birth <= created_at <= started_at <= completed_at`
    and `step_completed >= max(last_created, last_commit)`, while preserving
    full workspace, prompt-hash, transcript-pairing, and identical
    `CustomAgentSpec` containment checks.
  - Classifies transient active-write index flush lag
    (`conversation_summaries.step_count < steps` DB row count) as retryable
    `waiting_source_stable` (`native_index_lagging`) without delivering
    uncommitted rows, while truncated DBs (`index_step_count > db_steps_count`)
    remain permanent fail-closed `association_unverified`.
  - Extends local read-only operator diagnostics (`inspect_native`) with exact
    structural `Assessment.detail` rejection sites (protobuf field path, enum
    value, or count mismatch) while guaranteeing `snapshot_for_inheritance` and
    MCP responses emit only fixed opaque error codes with zero internal detail.
  - Allows `_CAPTURE_CACHE` to cache idle (`not is_running`) verified threads
    under the existing four-group live physical-stamp binding (`INDEX`, main DB,
    transcripts, and all related child subagent DBs), avoiding redundant
    multi-child SQLite copies across read pages.
- **Two-phase unified `find_agent_threads`, exact-title priority across all four sources, `v1`/`v2`
  alignment, and `busy` elimination (`agent_history.py`,
  `agent_history_aggregate.py`, `agent_history_deepseek.py`, `history.py`,
  `agent_history_service.py`, `history_process.py`)**:
  - Redesigned `AgentHistoryCore._search` into a two-phase pipeline shared
    consistently across `v1` and `v2`: exact normalized title matches
    (tier 0) are ranked and verified ahead of substring title matches
    (tier 1) and multi-token title matches (tier 2) under their own decoupled
    budget (`MAX_TITLE_SEARCH = 256`), ahead of newest-first (`updated_at DESC`)
    bounded body deep-scanning (`MAX_SEARCH = 256`, `64 MiB`, `4.0 s` with
    title hits / `12.0 s` without title hits), with cooperative discovery
    yielding during candidate enumeration. Both direct `_search` and
    aggregate `_scan_agent_source` / `_merge` rank exact normalized title
    matches ahead of suffix/substring title matches and body hits so an older
    unique exact title is never crowded out by 256+ newer similar-prefix
    threads. Removed the `v1`-only 25-second wall-clock cutoff and raw-index
    `MAX_SEARCH` truncation while preserving honest `coverage_complete=false` /
    `resource_exhausted` reporting whenever caps are reached.
  - Updated `agent_history_deepseek.Adapter._describe_at` to extract the latest
    committed native `session/title` event during discovery for both plain
    `session.v4.jsonl` and compressed `session.v4.jsonl.zstd` logs (ignoring
    uncommitted trailing lines/frames, skipping foreign/excluded projects
    before body title scanning, and caching only physical-stamp-bound title
    hints with zero authorization state) so DeepSeek Harness participates in
    tier-0 exact-title discovery and ranking identically to Codex, Codeg, and
    Antigravity while preserving full `snapshot()` authorization, provenance,
    revocation, and format fail-closed checks.
  - Eliminated double rollout scanning in `_legacy_record` by sharing the
    verified stamp from `transient_projection_iter` (`history.py`) and
    constructing full summaries only on verified matches.
  - Raised per-source worker concurrency in `AgentHistoryService` from
    `_max_tasks=1` to `_MAX_WORKER_TASKS=3` and added scoped
    `IsolatedHistory.forget_cursor` cleanup on `_abandon`, eliminating false
    single-slot `busy` lockouts across concurrent or follow-up requests while
    preserving per-worker RSS/step bounds and fail-closed revocation checks.
- **Verification status**: Synthetic adversarial security, `320`-thread
  `v1`/`v2` HTTP, concurrency, mid-read revocation, and full bare-metal
  regression suites pass; candidate bundle remains unpromoted pending
  independent L4 technical acceptance and Owner cutover approval.

# 0.5.6 candidate (targeted Antigravity verbatim step-replay remediation over 0.5.5)

Prevents authorized Antigravity Desktop conversations from disappearing from
`find_agent_threads` when Antigravity rewrites a previously committed non-public
status record verbatim at a later transcript line, while preserving fail-closed
integrity checks across both `v1` and `v2` paths:

- **Verbatim non-public step replay deduplication (`agent_history_antigravity.py`)**:
  `_Transcript.__iter__` records exact raw-line SHA-256 digests only for
  recognized non-public internal/status records (`source in {"SYSTEM",
  "SYSTEM_SDK", "USER_IMPLICIT"}` for `USER_INPUT`/`PLANNER_RESPONSE`, and
  `source in {"MODEL", "SYSTEM", "SYSTEM_SDK", "USER_IMPLICIT"}` for other
  non-public record types; all `VISIBLE_ROLES`, `USER_EXPLICIT`, and unknown
  sources are never eligible). When an already-seen eligible non-public
  `step_index <= prior_index` reappears with an exact byte-for-byte identical
  line, the duplicate line is skipped without aborting thread parsing or
  altering `prior_index`, preserving genuine forward `missing_steps`,
  `unfinished_messages_omitted`, raw byte `revision` fingerprints, single-file
  append-only `prefix` checks, and `MAX_RECORDS` / byte budgets. Any mutated
  field (`status`, `content`, `source`, `type`, `created_at`, extra keys, or
  non-identical byte encoding), any replayed public or unknown-source step, or
  any unseen older `step_index` fails closed with `unsupported_format`.
- **Symmetric two-log replay corroboration across `v1` and `v2`**: Whenever
  `transcript_full.jsonl` exists alongside `transcript.jsonl`, `_snapshot_iter`
  corroborates both logs via `_recover_iter` and requires identical replay
  counts and position/metadata digests (`[line_index, step_index, type, source,
  status, created_at]`) across both files (allowing non-public content
  compaction differences between `compact` and `full`). One-sided replays in
  either `compact` or `full` (whether `compact` is truncated or intact),
  shifted replay positions, or incomplete trailing lines on either side of a
  paired replay fail closed symmetrically (`unsupported_format` in `v1`;
  `association_unverified` in `v2`), while single-file append semantics remain
  intact when no companion exists.
- **Verification status**: Synthetic unit, security boundary, `v1`/`v2` MCP
  title-search, paginated `next_cursor`, `latest_turn`, and revocation tests
  pass; candidate bundle remains unpromoted pending independent L4 acceptance
  and live host verification.

# 0.5.5 candidate (targeted L4 remediation over 0.5.4)

Closes macOS background-QoS (`ProcessType=Background` / `taskpolicy -b`) cold-start
step timeouts on large Antigravity Desktop conversations and restores truthful
unified `v2` timeout reporting and mid-read revocation checks:

- **Cooperative bounded Antigravity capture and projection yields**: Decomposes
  `Adapter._snapshot`, `_recover`, `capture`, `_steps`, `_generations`, child
  subagent `verify_senders`, and message sanitization `_record` into cooperative
  generator checkpoints (`capture_iter`, `snapshot_iter`,
  `snapshot_for_inheritance_iter`, `_record_iter`) while preserving all TOCTOU
  re-snapshots, SQLite WAL/SHM consistency checks, and `_CAPTURE_CACHE`
  four-group physical-stamp bindings. Cold large paired-transcript Antigravity
  Desktop sessions complete discovery, continuation, `view="all"` pagination,
  and `view="latest_turn"` reads under formal macOS background QoS without
  crossing the per-step supervisor watchdog.
- **Honest `v2` timeout status and revocation enforcement**: Marks non-data
  worker control replies (`processing_timeout`, `resource_exhausted`,
  `restart_required`, `snapshot_expired`) as `control_only` in
  `IsolatedHistory._call` so genuine worker timeouts return structured
  `processing_timeout` / `restart_required` (and degrade only the affected
  source in aggregate `find_agent_threads` with `warnings=["processing_timeout"]`)
  instead of falsely raising a topology validation error, while enforcing live
  `v2` project, source, and `denied_threads` revocations fail-closed before and
  after worker control replies.

# 0.5.4 candidate (targeted L4 remediation over 0.5.3)

Restores verbatim preservation of literal `<subagent_notification>` text in
public human and assistant messages across all four history sources while
retaining provenance-based filtering of genuine tool-generated multi-agent
completion notifications:

- **Native provenance vs. literal text separation**: Removed
  `"subagent_notification"` from shared `INTERNAL_TAGS` in `sanitize()`, so
  human-authored or assistant-authored discussions quoting closed or unclosed
  `<subagent_notification>` tags (in Codex titles/messages, Antigravity,
  DeepSeek Harness, and Codeg) remain 100% intact and searchable without
  `[OMITTED: internal context]` substitution or tail truncation. Genuine
  `wait_agent` completion notifications in Codex continue to be excluded via
  native `internal_chat_message_metadata_passthrough` provenance
  (`provenance.type != "user"` / `multi_agent.*` item kinds), preserving full
  bidirectional parent/child isolation.

# 0.5.3 candidate (targeted L4 remediation over 0.5.2)

Closes bidirectional public-view and search-attribution parity on native Codex
`subagent` / `spawn_agent` + `wait_agent` workflows while preserving all verified
`0.5.2` behaviors:

- **Codex `subagent/thread_spawn` own-turn public view and search isolation**:
  Spawned subagent sessions (`session_meta.source` / index `source` declaring
  `subagent`) continue to enforce full ancestor-chain authorization, same-project
  containment, and mid-pagination parent revocation checks (`subagent_thread=true`,
  `parent_context_inlined=false`), while excluding inline-copied ancestor replay
  prefixes from public message projection and search indexing across both
  `read_agent_thread` / `find_agent_threads` and `read_codex_thread` /
  `find_codex_threads`. Normal 1..N-hop `paginated` and inline forks retain
  verified pre-fork parent prefixes.
- **Parent multi-agent tool-notification exclusion**: Client-generated
  `role="user"` blocks carrying non-`"user"` provenance (such as `wait_agent`
  `<subagent_notification>` items with `provenance.type == "tool"` /
  `multi_agent.*` content kinds) are excluded from public user messages and
  search indexing so child-only reply text never falsely appears as a user
  utterance or search hit on the parent thread.
- **Deterministic fd-reuse check in chunked export expiry tests**:
  `tests/test_chunked_export_expiry.py` verifies snapshot inode closure across
  concurrent `'new-key'` descriptor integer reuse without relaxing `EBADF`
  assertions on non-concurrent cases.

# 0.5.2 candidate (targeted L4 remediation over 0.5.1)

Closes both L4 re-verification blockers and the Antigravity cache stamp-binding
audit finding while preserving every verified v0.5.1 capability:

- **Codex attached side-threads, `auto-compact-*` bridge filtering, and
  multimodal `<image>` wrapper deduplication**: Attached Codex Desktop sessions
  (`session_meta.attached_thread=true` or `attached_thread_parent_id`) still
  enforce full ancestor-chain authorization and same-project containment
  (including mid-pagination parent revocation checks), while projecting only
  the attached session's own verified public messages (`attached_thread=true`,
  `parent_context_inlined=false`) in 1:1 alignment with the official Codex
  client; normal non-attached `paginated` forks retain cutoff-verified pre-fork
  parent reconstruction across 1..N hops. System-generated `auto-compact-*`
  handoff envelopes are filtered unconditionally so internal compaction bridges
  are never attributed to the user. Synthetic `<image ...>...</image>` text
  wrappers surrounding attached image blocks are stripped prior to mirror
  deduplication, eliminating duplicate multimodal user entries while preserving
  genuine consecutive identical user messages and literal user `<image>` text.
- **Corrupted/truncated `manifest.json` rollback recovery**:
  `tools/release_cutover.py` writes payload files and commits `manifest.json`
  last via atomic sibling temp-file + `fsync` + `os.replace`, normalizes all
  manifest/payload decode and I/O errors in `_verify_payload`, and recovers
  cleanly via standard `rollback --confirm-rollback` from 0-byte, truncated
  mid-JSON, invalid-UTF8, missing-manifest, and partial-payload states while
  preserving `runtime/work/` and enforcing prior live revocations, expired
  `thread_ref`s, and expired `cursor`s.
- **Antigravity `_CAPTURE_CACHE` full-dependency stamp binding**: Samples
  `INDEX` (+WAL/SHM), native trajectory DB (+WAL/SHM), compact/full transcripts,
  and all related child subagent DBs (+WAL/SHM) prior to reading and requires
  strict four-group stamp equality after TOCTOU re-verification before storing
  a cache entry, closing any concurrent post-verification drift window.

# 0.5.1 candidate (L4 remediation over 0.5.0)

Addresses all L4 independent acceptance findings while preserving every
verified v0.5.0 capability and keeping all 48 pre-Git legacy threads isolated:

- **Codex paginated fork prefix reconstruction & unified `latest_turn` parity
  (H1 + H2)**: Reconstructs verified same-project pre-fork public prefixes for
  sparse `paginated` Codex forks (1-hop and N-hop chains) strictly bounded by
  native `history_base` (`thread_id`, `end_ordinal_exclusive`,
  `end_byte_offset`), preventing any post-fork parent appends from bleeding
  into forked child threads while revalidating ancestor prefix digests across
  pages. Forks missing verifiable cutoff evidence or failing cutoff alignment
  never expand unaligned parents and explicitly warn
  `inherited_prefix_unverified` (`complete_public_projection=false`); denied or
  cross-project ancestors fail closed. Unified `read_agent_thread(view="latest_turn")`
  and `supports_turns` now align with `read_codex_thread` via declared
  `latest_turn_id` and `ambiguous_turn_ids` so pre-turn bridge records without
  `turn_id` no longer cause `turn_unavailable`.
- **Restored Antigravity commit-boundary protections & explicit contract
  documentation (H3)**: Re-wired generalized invariant-driven commit-boundary
  verification in `agent_history_antigravity_commit.py`, restoring all five
  `.12` commit-boundary protections (errorless generation rejection, mismatched
  requested `call_id` rejection, error-after-final-reply temporal rejection,
  zero-result and sole-`PENDING` state transition checks on discarded proposals,
  and completed-executor terminal reply checks) while remaining generalized for
  all built-in tools, Checkpoint-compacted `status=5` steps, and errored
  non-4 executors. Closed idle threads with verified discarded proposals emit
  `missing_steps` without a spurious `thread_in_progress` warning. Documented
  all intentional `.12 -> v0.5.x` contract evolutions in `AGENT_HISTORY.md`.
- **Release cutover recovery & strict health gate (H4)**: `tools/release_cutover.py`
  rollback now recovers cleanly even when an interrupted deploy left
  `manifest.json` alongside missing or corrupted payload files (recording
  `previous_state: "incomplete_or_corrupt"` while preserving `work/` and live
  policy/revocations). Service restart probing strictly requires both a live
  PID and expected auth-gate HTTP status (`401`); HTTP `503`/`5xx`/`200` or
  timeouts fail non-zero and write no success receipt.
- **Warm query latency optimization (P1)**: Added strictly stamp-bound,
  authorization-free LRU proof, projection, and ancestor-prefix caches inside
  `HistoryAccess` (shared across transient projections while keeping legacy
  snapshot budgets isolated and always re-checking live `fstat` stamps,
  SQLite metadata, and live ACL/policy scopes), a strictly stamp-bound,
  authorization-free worker-local Antigravity `_CAPTURE_CACHE` (re-validating
  live `fstat` stamps of `INDEX`, trajectory DB + WAL/SHM, transcripts, and
  child subagent DBs on every hit while never caching in-flight threads), and
  batched Codex scope revalidation in `validate_agent_hits`. Eliminates
  repeated full-rollout disk re-scans, duplicate long-thread captures, and
  redundant `git worktree list` subprocesses, bringing real 7-project warm
  single-request P95 well below the 3.0s target.

# 0.5.0 candidate

Productized four-source agent history reliability, attribution safety, and external
ChatGPT usability derived from `0.4.4-progressive.12`:

- **Physical occupancy & durable path tombstones (D1)**: Removed false rejections
  caused by unrelated sibling or project-file edits updating parent `st_ctime_ns`
  equal to `st_mtime_ns` on macOS APFS, while preserving strict rejection of
  directory replacements, renames, copies, ancestor swaps, and symlink reuse.
  Added durable owner-only `.path-tombstones.json` (`0600`) clamping replaced or
  revoked paths while keeping `active.json` 100% compatible with `.12` rollback.
  Added bounded Codex `forked_from_id` ancestor chain resolution (`MAX_FORK_DEPTH=8`)
  and per-context subdirectory timestamp spans (`context_spans`) for mid-session
  subdirectories while keeping pre-Git threads conservatively isolated.
- **Invariant-driven Antigravity dual-track reader (D2)**: Replaced brittle
  per-field allowlists with security-invariant verification across DB and
  `transcript_full.jsonl`. Supports semver `2.32.1` and `2.33+` with live SQLite
  schema probing, Checkpoint-compacted `status=5` steps with full-transcript
  cross-verification (`compacted_steps_from_transcript`), slash-command prefixes
  strictly inside `<USER_REQUEST>`, attachments, active `RUNNING` threads
  (`thread_in_progress`), deterministic `turn_id` (`turn:<idx>`) enabling
  `view=latest_turn` and `view=turn`, invariant-driven child subagent containment
  (including killed children while strictly blocking workspace overrides, forks,
  and external user inputs), and child-aware path migration review. Eliminates
  dependency on frozen non-migration static exceptions.
- **Four-source honest coverage & policy tooling (D3)**: Codeg reports project-scoped
  `unsupported_agent_types` (such as `antigravity` ACP threads stored outside
  registered roots) and unlinked native providers honestly without leaking titles
  or bodies. DeepSeek performs bounded full-partition header verification on
  small stores so clean projects report complete coverage while corrupt or large
  stores degrade honestly. Added zero-leak `unverified_project_candidates` counts
  plus `agent_history_admin lint` and `preview-coverage`.
- **External ChatGPT UX, performance & append-safe pagination (S5)**: Empirically
  sized worker pool to 4 slots (1 per registered source), eliminating worker
  eviction churn while keeping the 256 MiB per-worker RSS limit. Bounded
  multi-source aggregate completes fast four-source queries in a single round-trip.
  Added NFKC + casefold multi-tier search (`substring` ranked ahead of `token_all`),
  zero-hit `total_project_threads` / `browse_hint`, rich thread summaries
  (`message_count`, `supports_turns`, `is_in_progress`), strict monotonic
  append-safe initial reads and mid-pagination (`appended_since_snapshot`), and
  explicit anti-hallucination tool instructions.
- **Release & rollback hygiene (D4)**: Added parameterized manifest-driven
  `tools/release_cutover.py` (`status`, `preflight`, `deploy`, `rollback`)
  ensuring code rollback never reverts policy generations or reactivates revoked
  permissions. Candidate release remains isolated pending independent acceptance.

# 0.4.4-progressive.12 development candidate

Antigravity Desktop 2.33.0 history can remain searchable after a native file
write, an interrupted tool proposal, or a supported reply from a directly
spawned subagent. Both transcripts, the native workspace, executions and
typed user and assistant records are checked. Shared log gaps remain
visible in the result. A later model context can corroborate an older user
turn at its original position. Contradictory retained evidence prevents
delivery.

# 0.4.4-progressive.11 development candidate

The same authenticated ChatGPT caller uses one allowlist for project files,
candidate saves, configured native file operations and verified history
from every enabled source. Project removal invalidates the old project
generation even if the same root is later added. A confirmed candidate
can create the default candidate directory using create-only rules.

Antigravity Desktop 2.33.0 can automatically associate supported top-level
local sessions using the saved trajectory, individual step origins and
execution records. The adapter checks these against the public transcript.
Unverified sessions retain incomplete coverage. Reviewed historical
exceptions retain their existing gap warnings.

For directory and worktree grants, v2 checks that the same physical project
occupied the recorded location throughout the conversation. It uses native
creation and completion times from the configured history source. When a
directory moves, the local migration preview can recover reviewed historical
snapshots. Reusing the former path cannot add later conversations to them.
Git attribution covers both the working directory and its repository
metadata. A newly registered repository in an existing working directory
can expose verified sessions begun under that repository. Background
observations rotate through bounded sets of registered worktrees.

Cross-source searches resume active source checks before starting another
worker. Larger pages can return a shorter sorted prefix with a continuation.
Each merged result retains its matched sources and their verification.
Codex projection and linked Codeg records use an operation-local native
snapshot. Successive project queries keep the existing legacy snapshot
capacity available for its public page and tool cursors.
The native snapshot supplies its own verified project grant if a new message
arrives during discovery. Confirmed candidate saves also pass their commit
deadline through the configured private-file registry.

Background saves, candidate creation, history workers and streamed exports
carry evidence of the verified Git worktrees through to their commit or
delivery boundary. This candidate remains in isolated verification.

Unified stdio validates authorization at each bounded kernel write. It
supports protocol output to a pipe, socket or terminal. The v1 transport
retains its existing behavior.

# 0.4.4-progressive.9 development candidate

The unified history policy uses one verified caller roster and one project
allowlist across enabled sources, including legacy Codex tools. Migration is
previewed locally. Immutable policy generations and the history response
commit check prevent stale delivery after a policy change.

Antigravity 2.33.0 attribution remains incomplete. The signed Hook observations
establish the metadata recorded at the observed callbacks. Production requires
verified workspace history through the committed native log for new sessions.

# 0.4.4-progressive.8

Standalone Antigravity policies may omit the app format label. The reader
checks the local v3 index and native transcript, while preserving the existing
caller, project and thread grants. Explicit labels `2.32.1` and `2.33.0` remain
accepted.

# 0.4.4-progressive.7

When Antigravity's compact and full logs agree step for step, matching gaps
no longer prevent recovery of verified visible text. The response still
reports `missing_steps` and incomplete coverage. Asymmetric records and
partial tails continue to disqualify companion recovery.

# 0.4.4-progressive.6

Antigravity restores truncated visible messages from the matching native full
transcript. The compact transcript anchors the visible steps and the expected
UTF-8 byte count of the omitted text. Both files bind the snapshot; changes
require a fresh read. An unavailable or incompatible companion preserves the
compact projection and its truncation warning. The tool schema, visibility
filters, and explicit Antigravity thread grants are unchanged.

# 0.4.4-progressive.5

Optional project-scoped agent history adds common search and paged reading for
Codeg, DeepSeek Harness and Antigravity, with the existing Codex reader available
through the same tools. Additional source grants default to disabled. See
[Agent history](AGENT_HISTORY.md) for the supported versions and acceptance
conditions.

# Project-wide public history 0.4.4-progressive.4

This snapshot derives from frozen 0.4.4-progressive.3. With inherit_projects
enabled, both configured directory subtrees and identity-pinned repositories
grant public-history access to existing and future Codex threads. Every saved
context and the current index cwd must resolve to one authorized project.
Directory grants never follow symlinks or authorize external worktrees.
Nested projects use the closest configured root; duplicate roots are ambiguous.
All project identities bind cursors and are revalidated before returning data.
Explicit denies, fork ancestry checks and separately authorized tool evidence
remain enforced. Defaults do not enable history or change local policy.

The public-jsonl-stream-v4 reader supports bounded in-memory Zstandard decoding
and the exact compressed sibling of a legacy .jsonl index path. Truncated or
corrupt frames fail closed. Snapshot hashes and offsets refer to decoded JSONL;
storage_encoding and stored_bytes distinguish its on-disk representation.
Missing sources have a distinct source_unavailable error.

Large excluded records up to 64 MiB receive full JSON validation with bounded
metadata projection, preserving context and fork proofs without materializing
attachments or compaction snapshots. Full record projection remains 12 MiB;
the existing worker budgets and incomplete-history warnings remain enforced.
Known public asynchronous messages retain phase, channel and thread checks;
injected harness/AGENTS blocks are excluded from public user content. Search
limit validation now exposes the existing 1-20 bound in the MCP schema.

Python below 3.14 adds pinned backports.zstd==1.8.0; newer Python uses the
standard library. No machine configuration, credentials, real conversation
data or deployment automation is included. Per-host deployment and policy
migration require that host's own validation and authorized project scope.
After migration, redundant per-thread grants should be removed so project
revocation is not bypassed by an independent explicit exception.

File/export implementations, receiver/loader bytes and durable job formats
remain the frozen .3 implementation. Earlier deployment and native-receipt
results below are historical evidence, not new acceptance for this snapshot.

# Chunked parent expiry after suspend 0.4.4-progressive.3

This candidate derives from the frozen 0.4.4-progressive.2 snapshot. A chunked
parent expires when either its original monotonic deadline or its declared
fixed Unix deadline is reached. The same rule governs admission, preparation,
status, plans, materialization, resource owners, final sends and reaping.
Expiry is terminal; polling, refreshed authentication and wall-clock rollback
do not revive an expired parent or change its immutable plan and hash.

Retirement retains the existing descriptor, pin and owner cleanup protocol.
Reservation is released only after actual preparation/response owners and
SDK/ASGI completion are confirmed. Unknown closure remains pending. The
legacy whole-resource clock and grace behavior, receiver/loader bytes,
raw-parts-v1 fields, capacity settings, permissions and persistent job schema
are unchanged. Delivery-slot timing retains its existing semantics subject
to the parent's fixed deadline; this is not a global clock replacement.

Independent-clock tests with real temporary IO validate the sleep-time
mismatch. They are not an actual-machine suspend test. This source does not
assert deployment or native receipt, nor resolve the separate platform route
selection behind ordinary attachment receipt failures. Results belong to
the execution and root version index, not a rewritten frozen package.

# Native received-input compatibility 0.4.4-progressive.2

This candidate separates host-delivered read-only helper/part files from
receiver-owned mutable files. The qualified POSIX input policy permits the
current user or UID zero, with ordinary single-link non-writable-by-others
files, exact byte pins and descriptor/path/root identity checks. UID zero is
not source authorization or proof of code authenticity. Private sessions,
control files and published output retain current-user ownership protections.

One explicitly packaged standard-library loader reads and verifies the actual
helper source buffer, then executes exactly that buffer after successful
descriptor closure. It does not use path imports or cached bytecode. Input
leases traverse the bound input-root descriptor and close successfully before
accepted progress is committed. Cross-directory session-to-output publication
primitives are preflighted before large-part receipt.

The raw-parts-v1 API, part geometry, capacity tier, legacy channel, source
authorization and persistent job schema remain as described below. This source
does not assert deployment, native receipt or 30 MB capacity qualification;
new code, true cross-UID, release, native and production gates require actual
evidence for this fingerprint.

# Progressive original export 0.4.4-progressive.1

This candidate derives from the fixed 0.4.3-context.4 source snapshot. It adds a
default-off raw-parts-v1 channel with an initial configured limit of 30,000,000
bytes and fixed 8,000,000-byte resources. The original whole-resource tools,
ResourceLink behavior and 12,659,780-byte bound remain in the legacy namespace.

New preparation/status/plan calls are metadata only. Explicit part/helper
materialization uses the standard authenticated SDK resource response and the
current source/private identity guards. Parent records and idempotency keys are
mode-bound; snapshot, metadata, space and actual response budgets are shared.
Token issuance and actual reads have separate bounded counters. No client
receipt is inferred from source readiness or send completion.

The pinned standalone receiver verifies actual helper and native part bytes,
revalidates same-plan pending/duplicate work, and publishes a fully verified
original using same-filesystem no-clobber hardlink only. Cross-new-plan prefix
recovery, missing-ledger reconstruction and copy publication fallback are not
part of this release. Native host hardlink/fsync/tool capabilities remain
explicit preflight gates.

Read-only v2 code-switch preparation and narrowly scoped owned pre-target abort
support staged origin-only activation. Durable complete restoration bindings
precede abort completion; partial transactions and committed runtime fallback
remain separate. No path restores an old database, ledger, grants or published
facts. An inspection-only compatible rollback retains protection and reads.

Protocol/helper/part geometry remain stable for later separately approved
50/70 MB configuration tiers. A higher parser ceiling is not capacity evidence.
This source archive contains no credentials, machine scope, production data or
native original. Build, implementation tests, native receipt, format use and
production activation require their own actual receipts.

The inherited context.4 baseline repairs remain part of this source; their
historical release description follows without asserting new native acceptance.

# Completed native receipt compatibility 0.4.3-context.4

This source snapshot derives from 0.4.3-context.1. It separates persistent macOS filesystem identity (volume UUID, file ID, integer birth time) from runtime device/inode checks. Protected roots and newly registered repositories survive device-number renumbering; replacement and cross-repository checks remain closed.

This update adds a narrowly scoped historical-receipt lookup for completed native-file jobs whose actor/key, target and bound hash/length constraints match. It requires a current matching epoch, a fully published/durable/verified/exited original job and read-only target validation. The nested original_job_status describes the old job only; the new reference is not received, content-verified or source-approved. No new job, transfer, source refresh, authorization change or stored-row migration occurs. Strict intent replay and ordinary status behavior remain unchanged. Safe diagnostic auditing uses fixed booleans only.

Repository pins use versioned git-v2 values. Legacy v1 pins remain exact-match only, and existing worktree selectors are unchanged. A local, plan-bound maintenance transaction adopts verified v1 anchors and migrates only the protected manifest, project pins and origin startup definition. It never automatically rebinds a failed authorization.

File jobs retain SQL schema version one and historical rows. New jobs bind a boot/device epoch. Cross-epoch unfinished work is isolated, publication uncertainty remains unknown, and aggregate new-job admission is separate from continuation of current legitimate work. Inspector checks reject unsafe SQLite sidecars without creating SHM state.

The protected Cloudflare entrypoint reports safe startup stage/error codes. Check mode starts neither file writers nor export workers and diagnoses invalid repository pins.

Candidate and compatible rollback packages share identity protection; rollback is fixed to inspection-only operation. Maintenance tooling is frozen separately, serializes operators, persists origin disable during transactions, verifies both existing locks and complete backups, and separates migration recovery from post-activation switching. Current databases and newly accepted jobs are never rolled back to an earlier backup.

Testing and deployment receipts belong to each execution. This archive does not assert that any machine has deployed it, that a client received an attachment, or that a real reboot has been accepted. No authorization, credentials or production artifacts are packaged.

The public-history scanner now strictly parses individual JSONL records up to twelve MiB, covering legitimate response items larger than the former eight-MiB record limit. Oversized, malformed, unknown and foreign-context records remain denied. The worker's existing 256-MiB resource guard and 128-MiB snapshot-cache limit are unchanged. No project or history authorization policy is added or relaxed. This code-only compatibility update retains the version-two identity infrastructure and existing job schema/facts.
