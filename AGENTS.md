# Peters ChatGPT MCP Server — Long-Term Product & Maintenance Instructions

This file defines the permanent product philosophy, engineering principles, and maintenance model for all development Agents, independent verification Agents, and maintainers working in this repository.

> Authoritative machine-readable release pointer: [`RELEASES.json`](RELEASES.json)
> Operational runbook & multi-host sync SOP: [`MAINTAINING.md`](MAINTAINING.md)
> Acceptance specification: [`ACCEPTANCE_SPEC.md`](ACCEPTANCE_SPEC.md)

---

## 1. Product North Star

Peters ChatGPT MCP Server is a personal cross-Agent infrastructure.

Once the Owner configures authorized repositories/directories and enabled Agent sources, all normal historical sessions within that authorized scope—and all future sessions and turns—should remain continuously discoverable and readable without per-thread permission maintenance or hidden operational preconditions.

**Core product goal**: simple, rugged, continuously available, and low maintenance cost.

---

## 2. Core Product Design Principles

1. **Default available, minimal necessary constraints**: Do not invent extra per-thread gates or fragile preconditions on top of Owner-configured Repo + Agent authorization.
2. **Increase robustness by reducing coupling**: Prefer removing unnecessary dependencies over adding compatibility layers or defensive checks.
3. **Resilience to normal lifecycle evolution**: Ordinary Agent client upgrades, thread growth, context compaction (`/compact`), attachments, internal system messages, and legal engineering changes (such as `git worktree move` or pruned subdirectories) must not easily break history readability.
4. **Localize anomalies**: Degrade or skip localized malformed/unrecognized records cleanly instead of blocking an entire conversation.
5. **Automatic recovery from transient faults**: When temporary storage/index lag, incomplete writes, or service restarts resolve, normal discovery and reading must recover automatically without manual reconfiguration.
6. **Resource budgets must not become permanent history caps**: Per-call CPU, memory, I/O, or IPC budgets exist to keep individual steps responsive—they must never turn into a permanent cap on how many legitimate threads a project can discover or paginate through. Prefer lazy/incremental pagination and resumable continuation over repeatedly bumping fixed static caps.
7. **Real-problem-driven maintenance**: Fix verified real-world defects; do not build speculative complexity or premature defenses for hypothetical threats.
8. **Hard boundaries stay non-negotiable**: Strictly preserve Owner-configured project/source authorization, revocation, `exclude` rules, and redaction of local private paths, credentials, and non-public internal reasoning/instructions.
9. **Never regress to brittle internal execution-lifecycle verification**: Do not reintroduce fragile native execution-lifecycle invariants or whole-thread rejection gates on public conversation projection.

---

## 3. Organization & Maintenance Model (Centralized R&D, Distributed Deployment)

- **Mac mini is the sole core R&D and release center**: owns architecture decisions, GitHub Issue triage, code fixes, independent engineering acceptance, PR review/merge, and formal releases.
- **Other hosts (e.g., MacBook Pro and future machines) are product consumers**: own formal release deployment, host-local configuration/ops, real business usage, bug reporting via GitHub Issues (optional PR contributions welcome; final judgment, merge, and release stay on Mini), and targeted verification after formal release upgrades.
- **Decouple deployment from core R&D**: Consumer hosts must not be pulled into upstream development loops or asked to install intermediate development candidates just because they reported a bug.
- **Dev/Prod isolation**: Keep Mini's development/verification environment strictly isolated from Mini production.
- **Ops independence**: `ops/`, dashboards, and helper tooling remain strictly decoupled and read-only toward runtime behavior; they must never become a runtime prerequisite for core MCP functionality.
- **Immutable history**: Never modify already-released `versions/<x.y.z>/` trees or move published Git tags. Always derive a new version directory cleanly from the latest frozen release and verify reproducible build fingerprints.
- **Public repository privacy hygiene**: Never commit personal home paths, real business project IDs/titles/transcripts, private host configs, credentials/tokens, private URLs, or `__pycache__`/`.pyc` artifacts. Public tests must use synthetic data only.

---

## 4. Maintainer Autonomy & Independent Acceptance

- **Maintainer technical autonomy**: The lead maintainer selects the simplest reliable design based on real evidence. Historical technical assumptions may be challenged, and implementation suggestions inside Issues or external discussions are inputs—not mandatory prescriptions.
- **Independent verification bar**: The independent verifier (Codex on Mini) evaluates both functional correctness and alignment with these principles:
  - Does the change achieve the real product goal?
  - Does it avoid adding unnecessary validation gates, reading preconditions, or new environment dependencies?
  - Does it preserve existing authorization, exclusion, redaction, and business capabilities without regression?
  - Does it leave the product simpler and easier to maintain long term?
- **Proportional verification**: Reuse valid prior engineering and continuous-availability evidence; focus new tests and verification on real behavior impacted by the change rather than expanding formal test volume unnecessarily.
