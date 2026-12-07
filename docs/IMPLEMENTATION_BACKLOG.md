# Implementation Backlog — Issue-Sized Tasks

IDs are stable; Antigravity should create GitHub issues and update status. Initial status: READY except where environment prerequisites block execution.

## M0 — Sample target proof
- **UP-001 Repository bootstrap (`DONE`, `#1`):** public repo, `main`, README, license proposal, `.gitignore`, CONTRIBUTING / SECURITY. Acceptance: public standalone repo, no secrets.
- **UP-002 Sample target v1 shell (`DONE`, `#2`):** minimal Tauri app, stable ID, visible 1.0.0 version.
- **UP-003 v1 persisted state (`DONE`, `#3`):** synthetic records / preferences under app data; stable IDs.
- **UP-004 Fixture generator (`DONE`, `#4`):** fixed-seed records with relationships / optional fields.
- **UP-005 Sample target v2 shell (`DONE`, `#5`):** 2.0.0 with new format.
- **UP-006 v2 migration (`DONE`, `#6`):** preserve identity and fields; tests normal / edge fixtures.
- **UP-007 Broken migration fixture (`DONE`, `#7`):** test-only dropped / corrupted record; verifier detects.
- **UP-008 NSIS packaging proof (`DONE`, `#8`):** build v1 / v2; record artifact hashes and installer commands.
- **UP-009 Manual upgrade proof (`BLOCKED`, `#9`):** execute on disposable test machine / Sandbox; document before / after and broken case (blocked on current host: Windows Sandbox unavailable).

## M1 — Contract and engine
- **UP-010 Contract JSON Schema v1 (`DONE`, `#12`):** valid and invalid fixtures.
- **UP-011 Contract loader (`DONE`, `#13`):** actionable malformed JSON errors.
- **UP-012 Path validator (`DONE`, `#14`):** reject absolute, traversal, UNC, device and reparse escapes.
- **UP-013 Python domain models (`DONE`, `#20`):** project / release / run / assertion / status types.
- **UP-014 Test planner (`DONE`, `#22`):** deterministic plan; no target execution while planning.
- **UP-015 Run state machine (`DONE`, `#24`):** legal transitions and terminal states.
- **UP-015A Plan assertion completeness (`DONE`, `#26`):** enforce planned assertion coverage, reject duplicate/unknown results atomically, materialize missing required/optional assertions, and keep `RunSummary` complete.
- **UP-015B History and event reconstruction (`DONE`, `#28`):** validate full persisted transition histories and 1-to-1 events, reconstruct all omitted events from history, and mark snapshot-only reconstructions explicitly as `SNAPSHOT_CHECKPOINT`.
- **UP-015C Strict event payload integrity (`DONE`, `#30`):** enforce exact canonical event payload matching (including nested metadata and rejecting missing or unexpected fields), deterministic event IDs (`evt_{run_id}_{sequence:04d}`), initial `CREATED` timestamp alignment with `started_at`, and exact `run`/`history` `error_code` parity atomically before reconstruction.
- **UP-016 File assertion adapter (`DONE`, `#32`):** exists / not exists / streamed SHA-256 / size bounds under confined quiescent staging.
- **UP-017 JSON assertion adapter (`DONE`, `#34`):** path exists / equals / array count with strict UTF-8/JSON parsing, restricted v1 JSONPath, and bounded reads under confined quiescent staging.
- **UP-018 JSON record preservation (`DONE`, `#36`):** compare pre-upgrade baseline and post-upgrade JSON record collections by type-preserving stable IDs (`str` / `int`) and preserved fields under the v1 single-collection rule and confined quiescent staging.
- **UP-019 Report JSON schema (`DONE`, `#38`):** versioned v1 Draft 2020-12 envelope (`packages/reports/upgradeproof.report.v1.schema.json`), valid/invalid golden fixtures, conformance tests, and formal specification in `docs/REPORT_SCHEMA.md`.
- **UP-020 JSON exporter (`DONE`, `#40`):** canonical v1 JSON report exporter (`upgradeproof.reporting`), explicit schema config/caching, cross-model/evidence consistency checks, allowlisted privacy boundaries, Draft 2020-12 + RFC 3339 `FormatChecker` validation, and deterministic serialization.
- **UP-021 Fake Sandbox adapter (`DONE`, `#42`):** deterministic non-executing `FakeSandboxAdapter` (`upgradeproof.testing.fake_adapters`), atomic precondition checks (including empty-plan rejection), legal simulated lifecycle with injectable UTC clock, `SKIPPED` planned assertions with `SIMULATED` terminal status/verdict and `sandbox_adapter="simulated"`, and `ReportExporter` integration.

## M2 — Host / Sandbox
- **UP-022 Preflight model (`DONE`, `#44`):** pure immutable preflight readiness model (`upgradeproof.preflight`) with `READY` / `DEGRADED` / `BLOCKED` aggregation, `AVAILABLE` / `UNAVAILABLE` / `UNKNOWN` capability states, required vs. optional semantics, strict validation/bounds, and round-trip serialization (non-detecting; host probes remain `UP-023`).
- **UP-023 Sandbox preflight (`DONE`, `#46`; follow-up `IN PROGRESS`, `#50`):** read-only Windows host detection (`upgradeproof.preflight.windows`: `WindowsPreflightDetector` / `inspect_windows_preflight()`) checking Windows 11 support policy, normalized editions (including Windows 11 SE `203`/`202` vs. S-mode `178`/`179` SKU fallback), native architecture (`AMD64` / `22H2+` `ARM64`), `Containers-DisposableClientVM`, CPU/firmware/hypervisor virtualization distinctions with conservative indeterminate VM classification, and memory/CPU/disk thresholds without directory creation, feature mutation, or Sandbox startup.
- **UP-024 Staging manager (`DONE`, `#48`):** standalone Rust host crate `upgradeproof-host` (`packages/host/`) provisioning canonical per-run `<app-data-root>/UpgradeProof/runs/<run-id>/` (`input/artifacts/`, `input/scripts/`, empty `output/`), strict run ID/root/reparse validation, root-identity checks, confined path resolution, and quiescent-only non-following cleanup.
- **UP-025 WSB generator (`DONE`, `#51`):** deterministic, fail-closed `.wsb` XML configuration generator (`upgradeproof-host` `WsbGenerator::render` / `write`) disabling `<vGPU>`, `<Networking>`, `<AudioInput>`, `<VideoInput>`, `<ClipboardRedirection>`, `<PrinterRedirection>`, and initial-MVP `<ProtectedClient>`, omitting `<MemoryInMB>`, mapping only verified read-only `input` and empty writable `output`, emitting one fixed guest `<LogonCommand>`, and publishing `<run-root>/sandbox.wsb` with no-overwrite semantics and zero Sandbox execution. (`#50` tracks the UP-023 preflight VM/SE follow-up prerequisite for `UP-027`.)
- **UP-026 Guest bootstrap (`DONE`, `#53`):** crate-bundled PowerShell 5.1 bootstrap (`packages/host/guest/Start-UpgradeProofGuest.ps1`), `GuestBootstrapAsset::stage`, narrow deterministic `GuestInputManifest` + pure-Rust streaming FIPS 180-4 SHA-256 (`packages/host/src/guest.rs`), Draft 2020-12 manifest/result v1 schemas & fixtures (`packages/host/schemas/`, `packages/host/fixtures/guest-bootstrap/`), strict duplicate-key-rejecting RFC 8259 parser, non-following reparse/case-collision checks, fixed non-overridable limits, non-overwriting UTF-8 (no BOM) `guest-result.json` output (`READY` = input verified only), and zero target execution.
- **UP-027 Sandbox lifecycle adapter:** start / wait / cancel / cleanup; actual supported-host tests.
- **UP-028 Artifact collector:** manifest, path, file count / size validation; malicious output tests.
- **UP-029 Timeout / cancellation:** correct terminal result and cleanup report.

## M3 — End-to-end upgrade
- **UP-030 Guest install previous:** run v1 installer inside guest; prove no host execution.
- **UP-031 Fixture seeding:** create state and expected manifest.
- **UP-032 Baseline capture:** before-state output and hash.
- **UP-033 Guest target upgrade:** run v2 with explicit exit-code handling.
- **UP-034 Post-upgrade verification:** broken migration yields FAIL.
- **UP-035 Full run orchestration:** connect phases; real E2E pass and fail.
- **UP-036 Persist history:** restart reconstructs completed run.
- **UP-037 Evidence manifest:** validate / hash guest artifacts.

## M4 — SQLite / reports
- **UP-038 SQLite integrity check:** healthy / damaged fixtures.
- **UP-039 Foreign-key check:** broken relationship fixture.
- **UP-040 Read-only scalar / count:** reject mutations; bounds on result / time.
- **UP-041 Stable-key row comparison:** missing / changed records detected.
- **UP-042 Safe HTML report:** guest HTML payload rendered as text.
- **UP-043 Run comparison:** immutable runs compare correctly.

## M5 — UI
- **UP-044 Rust↔Python handshake:** protocol v1; mismatch fails safely.
- **UP-045 Rust process supervisor:** protocol stdout, stderr logs, message bounds.
- **UP-046 Project dashboard:** real persisted values and empty state.
- **UP-047 Project / release screen:** update metadata and recompute changed hashes.
- **UP-048 Contract validation UI:** displays engine validation errors.
- **UP-049 New run screen:** preflight cannot be bypassed.
- **UP-050 Live timeline:** reload reconstructs event history.
- **UP-051 Result / evidence screen:** report matches canonical persisted result.

## M6–M8 (evidence-gated)
- **UP-052 MSI adapter**
- **UP-053 Multi-hop version paths**
- **UP-054 Controlled failure injection**
- **UP-055 UI Automation / optional WinApp CLI capability probe**
- **UP-056 CLI runner**
- **UP-057 GitHub Actions on supported self-hosted Windows runner**
- **UP-058 User research with at least three external developers**

## Issue execution rule
Split a task further only if it has multiple independently testable outcomes. Never split atomically related code solely for commit count. Do not start all tasks in parallel; one active implementation task per agent unless genuinely independent.
