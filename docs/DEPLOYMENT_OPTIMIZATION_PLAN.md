# Peters ChatGPT MCP Server — Consumer Lifecycle & >=100x Deployment Optimization Plan

> **Status**: Phase 1 + Phase 2 implemented and benchmarked on `feat/v0.6.6-fast-consumer-lifecycle` (Phase 3 single-source-tree archive explicitly deferred per Owner Decision 3; frozen `versions/0.5.5`–`0.6.5` have 0 changed bytes).  
> **Related Specs**: [`AGENTS.md`](../AGENTS.md) · [`MAINTAINING.md`](../MAINTAINING.md) · [`ACCEPTANCE_SPEC.md`](../ACCEPTANCE_SPEC.md) · [`RELEASES.json`](../RELEASES.json)

---

## 1. Executive Summary & Approved Decisions

Historically, upgrading a consumer host (such as a MacBook Pro running the 27-tool configuration) between formal maintenance releases took **45–150+ minutes end-to-end** (plus 33–107 minutes of upstream dual-PR / 4×CI wait), even though:
- The complete verified production payload is only **66 files + `manifest.json` = 1.456 MiB raw (383.4 KiB `tar.gz`)**;
- Across `v0.6.0`–`v0.6.5`, only **1–6 `.py` files** changed per release;
- `requirements.lock` remained **byte-identical across all 11 releases (`v0.5.5`–`v0.6.5`)**;
- Typical consumer security boundaries remained unchanged across 6 consecutive releases.

**Over 97% of upgrade wall-clock time was accidental complexity**: monolithic 66-file bundle-hash invalidation wiping every acceptance target across hosts, 24-hour snapshot TTL expiring verified green cells on idle sleep, 8–10 unscripted CLI steps requiring AI Agent choreography, repeated cold Git worktree scans across short-lived subprocesses, and serial browser Web-UI screenshot marathons.

### Owner-Approved Architecture Decisions

1. **Decision 1 — Tiered Consumer Acceptance & Honest `consumer_verified` (`ACCEPTANCE_SPEC v2`)**:
   - Preserve anti-fake-green strictly: `passed_real` (`🟢`) remains exclusively reserved for `verifier_role="independent"` real end-to-end client verification on that host, and `developer_self_check` never clears acceptance targets.
   - Replace monolithic 66-file invalidation with AST-verified per-domain code-subgraph digests (`domain_code_digests`), decouple 24-hour host telemetry freshness from acceptance validity, and introduce a distinct honest consumer state **`consumer_verified` (`💠 消费端已自动核验`)** backed by Mini independent release sign-off + zero-contention local Layer B contract/security probes + risk-tiered representative delta canary.
2. **Decision 2 — Phase 1 + ROI-Gated Phase 2 & Universal Zero-Agent Product CLI**:
   - Deliver a single, self-contained, human-friendly universal lifecycle CLI (**`tools/mcp_lifecycle.py`**) so **any user on any macOS machine** can perform **first-time installation (`install`)**, **routine maintenance upgrades (`upgrade`)**, **major dependency/schema upgrades**, **diagnostics (`doctor`)**, and **safe rollbacks (`rollback`)** directly from GitHub with **zero AI Agent dependency** and **zero added hardware, servers, paid services, or background daemons**.
   - Preserve the strict read-only boundary of `ops/mcp_ops.py` (`AGENTS.md` §3): `ops/` never mutates runtime payloads, LaunchAgents, or host policies.
3. **Decision 3 — Phase 3 Deferred**:
   - Keep **100% of frozen `versions/0.5.5`–`0.6.5` directories untouched and byte-identical** on `main` (`AGENTS.md` §3). Archiving historical `versions/` directories from `HEAD` into a single active source tree (`v0.7.0+`) is explicitly deferred as an optional future governance amendment; **Phase 1 + Phase 2 alone achieve the `>=100×` consumer upgrade speedup**.

---

## 2. Root-Cause Diagnosis & Physical Performance Floor

Measured on Apple M4 (4P+6E, macOS, Python 3.12, APFS, `PYTHONDONTWRITEBYTECODE=1 -B`) under both Normal QoS and `taskpolicy -b` Background QoS (matching LaunchAgent `ProcessType=Background`, ~3.0–5.2× E-core slowdown):

| Component / Primitive | Measured Current Cost (Normal / BG QoS) | Physical Lower Bound (Normal / BG QoS) | Primary Root Cause of Gap |
|---|---|---|---|
| Payload transfer & stage | Full 64 MiB git tree + local rebuild (`353 ms N / 1,622 ms BG`) + 2× `--verify` | **383 KiB** deterministic `tar.gz` extract (**14 ms**) + SHA-256 verify (**2–7 ms**) | Consumer host repeats CI's AST parse (`239 ms`), regex privacy scan (`94 ms`), and unused rollback bundle build |
| Preflight & `--check` | `preflight` (`244 ms / 1,130 ms`) + `run_release --check` (`1,351 ms / 5,711 ms`) | Single process + lazy imports + 1 `discover_all()` (**~150–350 ms N / ~0.5–1.0 s BG**) | `cloudflare.py` eagerly imports `mcp`/`uvicorn`/`starlette` (`342 ms N / 1,787 ms BG`) before `--check`; separate CLIs discard `WeakKeyDictionary` witness cache |
| Cutover swap | `_sync_payload`: `rmtree` + 67× `os.fsync()` (**20.3 ms N / 91.5 ms BG**, non-atomic window) | Immutable dir + atomic symlink swap (**0.10 ms**) | In-place deletion leaves a torn window if killed and cannot prove via `lsof` CWD that live PID loaded new code |
| Origin restart → HTTP `401` | `kickstart -k` + fixed 250 ms poll + `launchctl print` per tick (**~0.6–2.0 s**) | Cold Python+`mcp` boot → `401` (**391 ms N / 1,345 ms BG**) + 10–50 ms backoff poll | Coarse polling interval + subprocess spawn per tick |
| Ops inspect / refresh / render / record | 3–5 separate CLIs each paying cold 65-git `discover_all()` (**1.02 s N / 2.83 s BG** each; 33 `record`s = **42–120 s**) | In-process warm `discover_all()` (**16.8 ms**, 60× faster) + iCloud load (**7.6 ms**) + HTML render (**3.3 ms**) + `record-batch` (**~1.3 s**) | `verify_profile_write_boundaries` runs full `inspect_host()` per CLI call (`render` wastes 99% of time) |
| Acceptance & choreography | Monolithic 66-file hash wipes all targets + 24h TTL + 2-agent serial handoff (**7–77 min**) + Web LLM prompts (**3.5–7.5 min** each) → **45–150+ min** | Domain-scoped inheritance + Split Layer B probe (**~2–5 s N / ~5.5–11.5 s BG**) + Tier 1 1-call canary (**~20–35 s**) | Conflating release code verification (Mini R&D) with consumer host binding & re-testing untouched capabilities |
| **Total Mechanical Cutover** *(excl. net/human)* | **~4.5–7.7 s N / ~19–26 s BG** *(+42–120 s for 33 `record`s)* | **~0.58–0.80 s N / ~1.9–2.5 s BG** | Process fragmentation & non-incremental ops checks |

---

## 3. First-Principles Audit of Existing Upgrade Steps

| Current Step | Classification | Redesign Action |
|---|---|---|
| Local `build_file_release.py` (candidate + unused rollback) + AST/privacy scan on consumer host | **SHIFT-LEFT** | Build & scan ONCE on GitHub Release tag (`release-asset.yml`); consumer downloads 383 KiB tarball and verifies SHA-256 manifest in ~5 ms (automatic `--offline` git-build fallback preserved). |
| Re-validating/rebuilding/scanning all 11–28 frozen `versions/` on every PR & consumer sync | **SHIFT-LEFT / ELIMINATE** | Replace PR multi-version rebuild with a **10 ms `git diff`** frozen-directory immutability guard; consumer validates only its target entry. |
| Dual-PR Promote ceremony (`code PR` → CI → merge → `RELEASES.json PR` → CI → merge) | **ELIMINATE** | Make `git_main_commit` optional in `RELEASES.json`; ship code + `RELEASES.json` in a single PR and publish release assets automatically on tag push. |
| Re-verifying untouched capabilities & security baselines on 1–6 file maintenance patches | **ELIMINATE** | Track AST transitive-closure `domain_code_digests` per capability & security check (`ACCEPTANCE_SPEC v2`). |
| Flipping verified acceptance cells to 🟡 `stale` after 24h idle (`ops/acceptance.py`) | **ELIMINATE** | Decouple host `telemetry_freshness` warning from per-cell acceptance verdicts. |
| 8–10 manual CLI invocations + inline Python heredoc + manual `rollback_dir` profile edits + `.DS_Store` cleanup | **AUTOMATE / REPLACE** | Unified, zero-Agent CLI: `tools/mcp_lifecycle.py` (8 commands: `install`, `upgrade`, `rollback`, `status`, `doctor`, `verify`, `migrate-layout`, `rollback-legacy`). |
| Serial 2-agent handoff + 33-target browser Web-UI screenshot loops | **AUTOMATE / REPLACE** | Split Layer B zero-contention deterministic host probe (B1 + B2 + external HTTPS `401`/OAuth) + Tier 0/1/2 delta canary. |
| In-place `_sync_payload` (`rmtree` + 67× `fsync`) & coarse 250 ms restart poll | **OPTIMIZE / REPLACE** | Immutable `releases/<ver>-<fp12>/` + `0.10 ms` atomic `runtime/current` symlink swap + old-PID drain + adaptive 10–50 ms HTTP `401` poll + auto-rollback guard. |
| Cryptographic SHA-256 verification, fail-closed auth, policy untouched, tunnel untouched, origin-only restart, `-B` / `ProcessType=Background` | **KEEP & STRENGTHEN** | Enforced mechanically on every upgrade; `lsof` CWD binding against immutable `releases/<ver>-<fp12>/` closes the stale-PID-in-RAM blind spot. |

---

## 4. Target Architecture (Zero Extra Resources, Zero Invariant Loss)

### Pillar 1 — Build-Once Immutable Artifact & `manifest.json` v2
- **Four surgical AST-verified decouplings in `versions/0.6.6/peters_mcp/`** (eliminating false cross-domain transitive edges):
  1. `peters_mcp/_canonical.py` (zero-dependency leaf): holds `AccessError` (re-exported in `catalog.py`, shrinking `core_auth` to **3 pure leaf modules** so `catalog`/`workspaces` bugfixes never falsely escalate to Tier 2), `_digest` (breaking `project_guard → agent_history`), `ID_PATTERN` (breaking `agent_history_policy → history`), and `DEFAULT_DIRECTORY` (breaking `agent_history_generation → candidates`).
  2. `peters_mcp/_version.py`: holds `VERSION = "0.6.6"` so version bumps never mutate `server.py`.
  3. `peters_mcp/history_redaction.py`: extracts pure local-path / URI / shell redaction rules from `agent_history.py`.
  4. `peters_mcp/cloudflare_auth.py`: extracts `AccessSettings`, `AccessVerifier`, `AccessMiddleware` from `cloudflare.py` and makes heavy `mcp`/`uvicorn`/`starlette`/`anyio`/`jwt` imports lazy so `--check` imports **0** of those 5 packages (saving ~249 ms N / ~1.18 s BG on `--check`, and 4.7×–5.6× on import).
- **Extended `manifest.json` v2** (retaining `"format_version": 1` for backward compatibility, adding `"manifest_schema_version": 2`):
  - `code_fingerprint` (`.py` files only)
  - `requirements_sha256` (`requirements.lock` SHA-256 — instant check for `.venv` parity)
  - `server_wiring_digest` (`peters_mcp/server.py` SHA-256)
  - `history_core_digest` (`agent_history` closure excluding `history_redaction.py` and `_version.py`)
  - `export_protocol_digest` (canonical SHA-256 of the 6 export wire-protocol files: `file_export.py`, `file_export_tools.py`, `chunked_export_config.py`, `native_chunk_receiver.py`, `transport_asset.py`, `tools/native_receiver_loader.py` — isolates true export wire changes for Tier 2 while keeping `catalog`/`workspaces` bugfixes honestly Tier 1)
  - `tool_schema_digests` (`{"14": sha, "18": sha, "27": sha}` — canonical hash of tool names, descriptions, JSON schemas, annotations, `server.instructions`, and export protocol version)
  - `domain_code_digests` (exact 11 AST transitive-closure SHA-256 digests: `core_auth` [3 pure leaf mods], `project_files_read` [9], `candidate_markdown` [11], `native_file_save` [19], `original_file_export` [22], `chunked_file_export` [24], `agent_history` [25], `unauthorized_project_isolation` [9], `private_exclude_isolation` [10], `revocation_and_denied_threads` [24, covering real history deny/revocation enforcement while excluding `history_redaction.py`/`_version.py` so redaction-only edits stay `tier0_patch`], and `non_public_content_redaction` [21, covering real public-content projection across all 4 agents]), plus `domain_code_modules` for transparent auditability.
  - **Manifest v2 authentication (fail-closed)**: `build_file_release.py --verify` (by default), `tools/mcp_lifecycle.py` staging, and `ops/inspect_host.py` all require complete v2 key sets (all 11 `domain_code_digests` keys, exact 3 `tool_schema_digests` keys `{"14", "18", "27"}`, `code_fingerprint`, `requirements_sha256`, `server_wiring_digest`, `history_core_digest`, `export_protocol_digest`), reject duplicate JSON keys and v2→v1 strip downgrades, and authenticate/recompute AST closures, payload digests, and sandbox tool schemas against actual verified files on disk (cross-checked with `RELEASES.json` / `BUILD_SPEC.json`), rejecting forged metadata or missing live bindings fail-closed.
  - Verified zero history/candidate leakage into `core_auth` (3 pure leaf modules) or any of the 5 non-history file capability domains (`project_files_read`, `candidate_markdown`, `native_file_save`, `original_file_export`, `chunked_file_export`), while core `catalog`/`workspaces` changes like `v0.6.5` honestly invalidate dependent domains and classify as `tier1_core`.
- **Deterministic GitHub Release Tarball (`.github/workflows/release-asset.yml`)**:
  - Triggered on `v*` tag push or explicit existing tag input; checks out and builds **strictly from that exact existing Git tag commit** (never auto-creating missing tags and refusing to overwrite differing release assets while keeping identical-hash reruns idempotent), packs `peters-mcp-vX.Y.Z-candidate.tar.gz` (**~371 KiB / 380,090 B**) via stdlib `tarfile` + `gzip.GzipFile(mtime=0)` (sorted paths, uid/gid=0, fixed perms), verifies `candidate_fingerprint == RELEASES.json` & `BUILD_SPEC.json`, and uploads tarball + `manifest.json` + `SHA256SUMS`. Consumer downloads enforce chunked compressed-byte limits and streaming tar member-count & 32 MiB extracted-byte caps before materialization. No `tarball_sha256` circularity in `RELEASES.json`.

### Pillar 2 — Universal Zero-Agent Lifecycle CLI (`tools/mcp_lifecycle.py`)
- **Strict governance separation (`AGENTS.md` §3)**: All mutating install/upgrade/rollback/migration operations live in `tools/mcp_lifecycle.py` (8 subcommands: `install`, `upgrade`, `rollback`, `status`, `doctor`, `verify`, `migrate-layout`, `rollback-legacy`). `ops/mcp_ops.py` stays **100% read-only** toward runtime, LaunchAgents, and policies.
- **First-Time Installation (`tools/mcp_lifecycle.py install`)**:
  - Works on any fresh macOS host directly from a public GitHub clone, interactively or non-interactively (`--yes`, `--base-dir`, `--project`, `--host-role consumer|producer`, `--wheel-dir`, `--no-launchd`, `--offline`, `--json`).
  - **Repeat-install guard**: Checks for an existing installation BEFORE writing any config (`access.local.json`, policy, profile), symlinks, or LaunchAgents — refusing repeat overwrites with 0 mutations.
  - **Clean offline bootstrap order**: Validates Python `>= 3.12` and bootstraps the locked `.venv` (from `--wheel-dir` when offline) BEFORE offline source staging/schema probing so a fresh consumer machine with zero preinstalled third-party packages succeeds cleanly.
  - Initializes `0700` private config & policy directories strictly outside authorized project roots, stages immutable release (`releases/<ver>-<fp12>/` + `runtime/current` + `runtime/work/`), writes `host-profile.local.json` (`0600`, preserving the `runtime/current` symlink via `os.path.abspath`), installs a `ProcessType=Background` `-B` LaunchAgent plist with `PETERS_MCP_WORK_DIR`, runs Split Layer B self-probe, and prints concise Cloudflare Tunnel/Access & ChatGPT/Gemini onboarding steps.
- **Immutable Release Store & Safe Migration Boundary**:
  ```text
  $BASE/releases/<ver>-<fp12>/        # staged in .staging-*, SHA-256 verified, chmod 0500/0400, zero work/ inside
  $BASE/runtime/current  -> ../releases/<ver>-<fp12>      # <1 ms atomic symlink swap
  $BASE/runtime/previous -> ../releases/<prev>-<fp12>     # auto-maintained instant rollback pointer
  $BASE/runtime/work/                                     # persistent remote-audit.jsonl via PETERS_MCP_WORK_DIR
  ```
  - `cloudflare.py` (`v0.6.6+`) validates `PETERS_MCP_WORK_DIR` as a canonical non-symlink `0700` directory outside all project/worktree/spool roots and wires it into **both** `audit_dir` AND `load_export_service(..., protected_paths=...)`.
  - **Existing host rollout (`v0.6.5 → v0.6.6 → v0.6.7+`)**: `v0.6.5 → v0.6.6` upgrades cleanly in the existing writable `runtime/` layout (preserving 100% frozen `v0.6.5` rollback compatibility without `PermissionError`). Once `v0.6.6` is live, running one-time `tools/mcp_lifecycle.py migrate-layout` validates canonical non-symlink owned ancestors via `O_NOFOLLOW`/`os.lstat` BEFORE `mkdir` or descriptor-bound `os.fchmod(fd, 0o700)` (never following symlinks) and transitions atomically with rollback-on-failure so both `current` and `previous` are `>= v0.6.6` for every subsequent upgrade (`rollback-legacy` remains available as an explicit break-glass to `<= v0.6.5`).
- **Atomic Upgrade, Drain, & Transactional Rollback (`tools/mcp_lifecycle.py upgrade` & `rollback`)**:
  1. **Sync & idempotent fast-path**: Fetches `origin/main --tags`, fast-forwards clean `main`, and verifies post-sync `HEAD == origin/main` in standard mode (rejecting unpushed local commits unless `--skip-git-sync`); if already on target `candidate_fingerprint` and healthy → read-only ops refresh & exit 0.
  2. **Stage & verify**: Downloads deterministic GitHub Release tarball via chunked bounded HTTP reads (automatic fallback to local `build_file_release.py` on network/proxy error or `--offline`, enforcing streaming member-count & 32 MiB extracted-byte caps) → verifies full `manifest.json` v2 payload & domain/schema digests against `RELEASES.json`.
  3. **Tier 2 `.venv` isolation**: If `requirements_sha256` changed, stages `.venv-<req_sha12>` against the same macOS Python 3.12 framework binary (preserving macOS TCC permissions) before cutover and persists the prior `(package, interpreter/venv, plist/launch args)` rollback unit atomically.
  4. **In-process preflight**: Verifies plist (`-B`, `ProcessType=Background`), records pre-cutover `tunnel_pid` & `host_security_boundary_digest`, verifies BOTH candidate & rollback decode live `v2`/`v1` policy with `0` lint findings (never swallowing linter runtime errors), runs lazy `--check`, cleans Finder `.DS_Store`, computes cryptographic Tier `0/1/2`.
  5. **Transactional cutover + clean drain + origin-only restart**: Establishes the rollback `try/except` transaction boundary **BEFORE the first destructive write** (swap, copy, symlink flip, plist/profile write) so even partial write I/O failures restore the complete last-known-good state; polls old-PID exit (25 ms ticks, 10 s cap so `exports.close()` & locks release cleanly), restarts origin ONLY (`kickstart -k` on routine upgrades; origin-only `bootout`+`bootstrap` on Tier 2 plist/venv changes), and polls loopback HTTP `401` + live `lsof` CWD matching `releases/<ver>-<fp12>/`.
  6. **Split Layer B Zero-Contention Probe + Auto-Rollback Guard**:
     - **Probe B1 (Live-Config Read-Only)**: Opens `AgentPolicy(..., read_only=True)` with ephemeral `0700` `/private/tmp` `policy.scratch` override + `monitor_locations=False` + `inspection_only=True` (zero `.reader-lock` or `FileSaveService` SQLite writer contention); selects a bounded, format-supported readable file per project (`bytes`/`readable_size`/`format_supported`, explicitly reporting when no eligible sample exists); samples actual public message bodies on both enabled `v2` and `v1` sources (recording `scanned_message_bodies` and keeping `inspected`/`absent`/`unavailable`/`timed_out` strictly distinct — never reporting `sampled_thread=true` with 0 scanned bodies), scans with public-projection-aligned `PROSE_LEAK_RULES` (preserving sanctioned HTTPS URLs & generic UUIDs while catching unredacted local paths, `~/...` home shorthand, keys/tokens/JWTs/signed URLs, and internal prompt blocks), and validates negative security (`unauthorized_project_isolation`, `private_exclude_isolation`, plus positive-before / negative-after isolated synthetic `revocation_and_denied_threads`).
     - **Probe B2 (Ephemeral Same-Volume Sandbox)**: Per `MAINTAINING.md` §4, requires a verified same-volume (`st_dev` match), non-overlapping private parent outside all protected roots (reporting unavailable rather than failing open if none exists), boots an isolated control/spool sandbox with the host's exact tool tier (14 / 18 / 27) + fail-closed `PETERS_MCP_SERVER_NAME` check, enumerates `initialize` + `tools/list`, verifies exact tool names + `tool_schema_digests` + `private_root_overlap` rejection, then removes the sandbox.
     - **External HTTPS `401` + OAuth Discovery check**: Reports MCP `401` and OAuth metadata discovery independently (honoring `HTTPS_PROXY` with exponential retry backoff) and requires **BOTH** for `external_https_401_ok=true`, plus asserts `tunnel_pid` and `host_security_boundary_digest` unchanged. Passing `--skip-external-https` sets `all_passed=false` and CLI output never announces auto-verified.
     - **Auto-rollback & Manual Rollback**: Any post-boundary write, restart, or Layer B failure restores the full prior unit (`previous` link, code, interpreter/venv, plist, profile), uses origin-only `bootout`+`bootstrap` when needed to bypass `ThrottleInterval: 10`, preflights & verifies HTTP `401` + effective interpreter, writes a `0600` rollback receipt, removes stale `.local-host-probe.json`, refreshes the degraded dashboard, and exits non-zero. Manual `tools/mcp_lifecycle.py rollback` restores the same atomic `(package + interpreter/venv + plist)` unit cleanly; standalone read-only `tools/mcp_lifecycle.py verify` provides an explicit exit-coded verification entry point.
  7. **In-process read-only ops publish**: Writes signed `output_dir/.local-host-probe.json` (`0600`) and invokes read-only `ops.mcp_ops.refresh_host_ops(...)` in-process (always validating actual write destinations against bound verified scope before writing) to publish `snapshot.json`, update `sync-probes`, and render `dashboard.html` + `acceptance-targets.json`.

### Pillar 3 — `ACCEPTANCE_SPEC v2` Tiered Verification & Ops/CI Acceleration
- **Exact Cryptographic Tiers & Multi-Hop Baseline Carryover (`ops/releases.py`, `ops/acceptance.py`)**:
  - Effective consumer upgrade tier & canary discharge obligation are always computed against the **last independently `passed_real` Web baseline** — intervening Tier 0/1 upgrades never silently clear an undischarged Tier 1/2 canary requirement until a real independent Web event discharges it.
  - **Tier 0 (`tier0_patch`)**: Relative to the last `passed_real` baseline, only isolated internal leaf modules (e.g., `history_redaction.py`) or docs/version changed; `requirements_sha256`, `tool_schema_digests`, `server_wiring_digest`, `core_auth` (3-module leaf), `export_protocol_digest`, `history_core_digest`, and all 5 file capabilities unchanged → **0 blocking Web-UI prompts** once Mini approved & full consumer Layer B (incl. external `401` + OAuth) passes (`pending_target_count = 0`).
  - **Tier 1 (`tier1_core`)**: Core catalog/workspaces/history/candidate/server-wiring/file-config changed while deps, `tool_schema_digests`, `core_auth`, and `export_protocol_digest` are unchanged (e.g., `v0.6.2`, `v0.6.3`, `v0.6.5`) → emits **1 single `release_canary` target** instead of 33 duplicated cells (1 fast-model Web prompt + Layer B).
  - **Tier 2 (`tier2_major`)**: `requirements_sha256`, `tool_schema_digests`, `core_auth`, `export_protocol_digest`, plist changed, or incomplete/missing v2 manifest metadata → isolated `.venv`/plist update + targeted live ChatGPT & Gemini Web verification on changed surface.
  - All v2 domain-scoped records require fail-closed `verified_core_auth_digest == live_core_auth_digest` and fail-closed invalidation on any missing required live binding.
- **Ops & CI Accelerators**:
  - `ops/mcp_ops.py record-batch`: validates and writes N acceptance records with **1** boundary check and **1** render (33 records: **40.02 s N / 176.38 s BG → 1.17 s N / 5.26 s BG CLI**, **30.0 ms N in-process**).
  - CI (`.github/workflows/ci.yml`): **13.7 ms N / 50.1 ms BG** `git diff` frozen-version immutability guard deriving frozen directories from the base Git tree (`git ls-tree`) + base `RELEASES.json` (catching modifications, whole-directory deletions, and renames of both registered and pre-registry `versions/0.4*` trees), parallel stdlib `ops/parallel_unittest.py` runner (**3.5×–4.9× faster**), and pip wheel caching.

---

## 5. Apples-to-Apples Benchmark Specification & Measured ROI

Every `tools/mcp_lifecycle.py` invocation outputs structured timing JSON explicitly separating **local mechanical execution (`mechanical_local_ms`)** from **external uncontrollable waits (`external_wait_ms`: GitHub download, PyPI `pip install`, public HTTPS RTT, human/LLM canary)**.

All post-fix benchmarks below were executed in isolated `/private/tmp` 6-project consumer sandboxes with real ephemeral loopback origin processes on **Apple M4 (4P+6E, macOS, Python 3.12.14, APFS)** under both Normal QoS and `taskpolicy -b` Background QoS (zero live production runtime, LaunchAgents, or shared iCloud state touched).

### 5.1 Scenario Comparison Matrix (Historical Baseline vs Live Measured Results)

| Scenario | QoS | Historical Baseline | Live Measured Mechanical + Layer B (`feat/v0.6.6-fast-consumer-lifecycle`) | External Wait (Separate) | End-to-End Speedup vs Baseline |
|---|---|---|---|---|---|
| **1. First-Time Installation (`install`)** *(6 projects, isolated sandbox)* | Normal<br>**BG (`-b`)** | Manual 1–2 h doc/Agent setup *(unscripted)* | **3.04 s** (+22 ms `venv`)<br>**14.68 s** (+100 ms `venv`)<br>*(stage 46ms, preflight 505ms, B1 564ms, B2 559ms, ops 434ms)* | GH ~371 KiB (~1–3 s) + PyPI `pip` (~3–45 s) | **>100×–1,000×** *(excl. PyPI; **~70×–600×** incl. PyPI)* |
| **2a. One-Time Legacy Transition (`v0.6.5 → v0.6.6`, in-place) + `migrate-layout`** | Normal<br>**BG (`-b`)** | 45–150+ min | Upgrade: **3.29 s N / 14.64 s BG** *(swap 23.0 / 105.1 ms)*<br>`migrate-layout`: **2.18 s N / 9.53 s BG** *(swap 2.52 / 7.14 ms)* | GH + HTTPS `401` (~1–4 s) | One-time transition *(270×–1,000× mech)* |
| **2b. Routine Maintenance — Tier 0 (`history_redaction.py`, symlink)** | Normal<br>**BG (`-b`)** | **p50 ~60 min / p95 ~150 min** *(observed partial–full)* | **3.48 s N / 16.11 s BG** → **`pending=0`**<br>*(swap **0.41 / 1.13 ms**, drain+boot 1.26 / 5.67 s, B1 0.57 / 2.64 s, B2 0.57 / 2.91 s, ops 0.42 / 1.90 s)* | GH + HTTPS `401` (~1–4 s), **0 Web prompts** → Total **~5–8 s N / ~17–20 s BG** | **~450×–1,100× N**<br>**~180×–450× BG** |
| **2c. Idempotent `noop` Fast-Path** | Normal<br>**BG (`-b`)** | ~5–10 min manual check | **0.45 s N / 2.03 s BG** *(sync 22/83 ms + ops 427/1,945 ms)* | 0 s | **>600× N / >140× BG** |
| **3. Routine Core Fix — Tier 1 (`workspaces.py`, symlink)** | Normal<br>**BG (`-b`)** | **p50 ~60 min / p95 ~150 min** | **3.51 s N / 16.11 s BG** → **`pending=1`** (`release_canary`)<br>*(swap **0.41 / 1.65 ms**, drain+boot 1.27 / 5.76 s, B1 0.58 / 2.61 s, B2 0.59 / 2.87 s, ops 0.42 / 1.90 s)* | GH + HTTPS (~1–4 s) + **1 fast-model Web canary (~20–35 s)** → Total **~25–43 s N / ~37–55 s BG** | **~85×–250× N**<br>**~65×–180× BG** |
| **4. Major Upgrade — Tier 2 (`requirements.lock` + `.venv-<sha12>` + `bootout_bootstrap`)** | Normal<br>**BG (`-b`)** | *Est.* **~120–180 min** *(unobserved in `v0.5.5`–`v0.6.5`)* | **3.65 s N / 15.85 s BG** mechanical<br>*(venv_sync 0.45 / 2.05 s, swap 0.93 / 4.11 ms, `bootout_bootstrap` 1.39 / 5.46 s, B1+B2 1.17 / 5.47 s)* | PyPI `pip` (~3–45 s) + targeted Web check (~1–3 min) → Total **~1.5–4 min** | *Est.* **~35×–95×** |
| **5. Pure Mechanical Cutover Only** *(Tier 0 excl. Layer B & net)* | Normal<br>**BG (`-b`)** | **4.5–7.7 s N / 19–26 s BG** *(+40–176 s for 33 `record`s)* | **2.34 s N / 10.56 s BG** *(pure swap = **0.41 ms N / 1.13 ms BG**)* | — | **~2–3×** cutover *(**~18×–25×** incl. batch ops; **56×–93×** swap)* |
| **6. Gate B2 Auto-Rollback Chaos** *(crash-on-boot → `bootout_bootstrap` → HTTP `401`)* | Normal<br>**BG (`-b`)** | Manual triage & rollback | **Recovery: 1.39 s N / 6.34 s BG** *(after boot-crash detection timeout; HTTP `401` & prior release 100% auto-restored, `serving-v2` & tunnel untouched)* | 0 s | **PASS** (100% auto-recovered) |

### 5.2 Phase 1 vs Phase 2 Measured Incremental ROI Breakdown

| Optimization Layer | Measured Before | Live Measured After (`feat/v0.6.6-fast-consumer-lifecycle`) | Measured Gain |
|---|---|---|---|
| **Phase 1 — `ops/mcp_ops.py record-batch` (33 targets + `--render`, 7-proj profile)** | **40.02 s N / 176.38 s BG** *(33× `record --render`)* | CLI: **1.17 s N / 5.26 s BG**<br>In-process cached: **30.0 ms N** | **34.2× N / 33.5× BG** *(CLI)*<br>**1,334× N** *(in-process)* |
| **Phase 1 — `ops/mcp_ops.py render` / in-process `render_host_ops()`** | **1,225–1,278 ms N / 3,725 ms BG** | In-process cached: **10.13 ms N** | **121× faster** |
| **Phase 1 — `ops/parallel_unittest.py` (`v0.6.6` CI 79 targets, `0` failures)** | **331.8 s** serial (`v0.6.5` 75 mods) | `workers=4`: **86.99 s** (vs 305.0 s sum)<br>`workers=6`: **74.16 s** (vs 364.8 s sum) | **3.51×–4.92× faster** *(~3.8×–4.5× vs serial)* |
| **Phase 1 — CI frozen-dir `git diff` guard & scoped privacy scan** | 11-ver build: **4,566 ms N / 19,892 ms BG**<br>3,966-file privacy scan: **1,403.3 ms** | `git diff` guard: **13.7 ms N / 50.1 ms BG** (`0` violations)<br>Scoped scan (189 files): **90.0 ms** *(+1× `v0.6.6` build+tarball = 1.83 s N)* | **333× / 397×** *(frozen guard)*<br>**15.6×** *(privacy scan)* |
| **Phase 2 — Lazy `--check` (`versions/0.6.6/peters_mcp/cloudflare.py`)** | `import`: **310.0 ms N / 1,691.0 ms BG**<br>`--check` (7-proj): **1,303.9 ms N / 6,002.3 ms BG** | `import`: **66.1 ms N / 300.4 ms BG** (`0` heavy imports)<br>`--check`: **1,054.8 ms N / 4,821.6 ms BG** | **4.7× N / 5.6× BG** *(import)*<br>**-249 ms N / -1.18 s BG** *(`--check`)* |
| **Phase 2 — Atomic symlink swap vs `_sync_payload` (in-place 67× `fsync`)** | **23.0 ms N / 105.1 ms BG** *(non-atomic)* | **0.41 ms N / 1.13 ms BG** *(atomic, 0 torn window)* | **56× N / 93× BG** |
| **Phase 2 — Split Layer B (B1 + B2, 6-proj sandbox) + Domain-Digest Inheritance** | **30–140 min** manual Web-UI loop (33 targets) | B1+B2: **1.14 s N / 5.54 s BG** (`pending`: **33→0** Tier 0, **33→1** Tier 1) | **>1,500×** *(Tier 0 probe vs Web loop)* |

---

## 6. Objective Verification Gates & Residual Risks

### Verification Gates (Engineering Sandbox Gates vs Production Host Acceptance)
> **Scope qualification**: Gates B1–B4 are automated isolated engineering gates executed against synthetic local projects, synthetic history fixtures, and local HTTP/service test doubles (no production restart, live OAuth request, GitHub publication, or real consumer-host cutover). Real consumer-host cutover and live client OAuth verification remain separate post-release operational steps.
>
> **Bare-metal 5-module QoS qualification**: The 5 bare-metal micro-timing/RSS modules excluded from hosted CI (`test_file_source`, `test_history_limits`, `test_history_process`, `test_owner_rehearsal_infrastructure`, `test_v055_background_qos_and_timeout_recovery`) must run under a **foreground test parent** on bare-metal macOS (because `test_v055_background_qos_and_timeout_recovery` spawns its own `/usr/sbin/taskpolicy -b` background children; wrapping the outer test runner itself in `taskpolicy -b` triggers pre-existing E-core timer misses reproduced identically on frozen `v0.6.5`; all 89/89 cases pass cleanly in foreground on `v0.6.6`).

- **B1 (Isolated Sandbox Speed Benchmark)**: Measure isolated sandbox `install`, Tier 0/1 `upgrade` (both legacy in-place and symlink layouts), and Tier 2 `upgrade` under Normal & `taskpolicy -b` QoS, confirming mechanical vs external wait separation and `>=100×` projected end-to-end gain on routine maintenance upgrades (real consumer-host Layer B timing calibrated during first production rollout).
- **B2 (Transactional Recovery & Auto-Rollback Chaos)**: Inject (a) crash-on-boot bundle, (b) security-probe-failing bundle, (c) partial write I/O error before/during cutover in both layouts, and (d) manual `rollback` after a Tier 2 `.venv` change → confirm full last-known-good state recovery (payload, `previous` link, interpreter/venv, plist, profile, origin HTTP `401`, `0600` receipt, untouched `serving-v2` & tunnel, stale probe cleared).
- **B3 (Anti-Fake-Green, Manifest v2 Auth & Multi-Hop Soundness)**: Mutating `history_redaction.py` preserves all 5 file capabilities; mutating `catalog.py`/`workspaces.py`/`file_tools.py` invalidates dependent domains fail-closed; mutating history deny logic (`agent_history.py`) or AntiGravity public-role projection (`agent_history_antigravity.py`) invalidates `revocation_and_denied_threads` / `non_public_content_redaction` without polluting `core_auth` (3 leaf modules) or file capability domains; forged manifest v2 metadata or missing live bindings fail closed; multi-hop `Tier 2 → Tier 0` carryover retains pending canary until discharged by an independent Web event; B1 scans actual public message bodies (`scanned_message_bodies > 0`) and proves positive-before / negative-after revocation; `host_automated_contract_probe` & `developer_self_check` never mint `passed_real`; 25h-old snapshot warns on `telemetry_freshness` without flipping cells `stale`; stale PID after symlink swap triggers `live_cwd_runtime_mismatch`.
- **B4 (Fresh Offline Bootstrap, Dual-Host & Hygiene)**: Clean consumer with zero preinstalled third-party packages succeeds in `--offline` `install` (bootstrapping `.venv` from wheelhouse before staging); `--offline` local build matches GitHub Release tarball `candidate_fingerprint`; repeat `install` aborts with 0 mutations; `v1` and `v2` hosts preserve policy modes; `versions/0.4*`–`0.6.5` have 0 changed bytes (including CI base-tree deletion/rename detection); `ops/mcp_ops.py` has 0 mutating commands and validates actual destinations on cached refresh; 0 `__pycache__`/`.pyc`/`.DS_Store`; privacy scan reports 0 violations.

### Documented Residual Risks
1. **R1 (Host-Specific Layer B Calibration)**: Layer B timing depends on authorized project/worktree count and native history store size; mitigated via 1-thread/source cap and 1.5 s/source hard timeout.
2. **R2 (Proxy / TUN / Fake-IP Volatility)**: Transient GitHub download errors automatically fall back to local git build; external HTTPS `401` checks honor `HTTPS_PROXY` with short backoff retry to avoid false rollbacks.
3. **R3 (iCloud Drive Sync Lag)**: Local `refresh` is non-blocking; cross-host dashboard convergence remains bounded by macOS iCloud Drive sync (while decoupled 24h TTL eliminates false stale floods).
4. **R4 (One-Time `v0.6.5 → v0.6.6` Transition)**: Atomic symlink swap activates cleanly on `v0.6.7+` after `migrate-layout`; emergency rollback to `<= v0.6.5` uses explicit `rollback-legacy`.
5. **R5 (Client Connector Schema Caching)**: On Tier 2 `tool_schema_digests` changes, ChatGPT/Gemini clients may cache `tools/list` until connector refresh; `tools/mcp_lifecycle.py` detects schema drift and explicitly alerts the operator.
6. **R6 (macOS TCC on Python Binary Upgrades)**: Versioned `.venv-<req_sha12>` against the same Python 3.12 framework binary preserves macOS TCC grants; future Python minor/major interpreter upgrades (e.g., 3.12 → 3.13) may still require one-time OS permission confirmation.
