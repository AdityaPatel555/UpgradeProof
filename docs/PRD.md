# Product Requirements Document (PRD)

**Status:** Proposed v0.1. Update through documented decisions.

## 1. Goals
- Verify continuity across a real previous-release → target-release upgrade.
- Execute installers and target commands only inside Windows Sandbox.
- Let developers define continuity rules through a versioned project contract.
- Provide deterministic, typed results and evidence.
- Make runs reproducible and comparable.
- Deliver a local desktop application without cloud dependencies.

## 2. Non-goals
- Replace Windows Installer, NSIS, WiX, Tauri updater or package managers.
- Build an installer builder or updater server.
- Guarantee arbitrary malware is harmless inside a VM.
- Infer application semantics without developer-provided contracts.
- Build a general-purpose desktop automation platform.
- Automatically repair migrations.
- Provide hosted team collaboration in MVP.

## 3. Personas and jobs-to-be-done

### Independent desktop developer
Before publishing a new version, prove that existing users' records and settings survive the actual upgrade. Pain: manual testing is repetitive; clean install misses migration defects; evidence is scattered.

### Small-team QA / release owner
Run the same upgrade suite for each release and share actionable failures. Pain: release qualification depends on individual knowledge and manual checklists.

### Open-source maintainer
Reproduce an upgrade regression from a known previous release and publish evidence with a bug report. Pain: users arrive from multiple old releases and report inconsistent migration issues.

## 4. Primary journey
Create project → configure release artifacts → validate contract → preflight host → run isolated upgrade → inspect assertions → inspect evidence → export report → rerun after fix.

## 5. Functional requirements

### Project and releases
- **FR-001:** Create, rename and archive a local project.
- **FR-002:** Project has stable application ID and project-level contract.
- **FR-003:** Register previous / target artifacts with version, path, SHA-256 and installer adapter.
- **FR-004:** Stage artifacts into a per-run input directory before guest execution.
- **FR-005:** Detect missing artifact or hash mismatch before Sandbox starts.

### Contracts
- **FR-010:** Contract has schema version and application identity.
- **FR-011:** Contract declares upgrade path, guest steps, fixtures and assertions.
- **FR-012:** Validation reports path, type and semantic errors before execution.
- **FR-013:** Unknown critical schema versions are rejected.
- **FR-014:** Contract can be exported / imported as JSON.

### Environment and execution
- **FR-020:** Host preflight reports Windows edition/build, Sandbox capability, virtualization, disk space and tools.
- **FR-021:** One disposable guest per run by default.
- **FR-022:** Guest network is disabled by default.
- **FR-023:** Guest input mapping is read-only.
- **FR-024:** Guest writable output is restricted to per-run output directory.
- **FR-025:** Install previous release inside guest.
- **FR-026:** Generate synthetic test state via declared fixture.
- **FR-027:** Capture baseline before upgrade.
- **FR-028:** Run target release's actual upgrade mechanism inside guest.
- **FR-029:** Execute post-upgrade assertions.
- **FR-030:** Support cancellation and hard timeout.
- **FR-031:** Missing Sandbox blocks the run; no host execution fallback.

### Assertions and evidence
- **FR-040:** Assertion has stable ID, type, input, expected value and required/optional status.
- **FR-041:** Assertion result is PASS, FAIL, SKIPPED, BLOCKED or ERROR.
- **FR-042:** Each failure includes reason and evidence reference.
- **FR-043:** Support file / JSON checks, command exit status, application launch, SQLite integrity and selected read-only SQLite checks.
- **FR-044:** Distinguish exact equality, baseline preservation and explicitly declared transformation.
- **FR-045:** Report includes artifact hashes, environment metadata, contract hash, timing and results.

### History / reports
- **FR-050:** Store runs in local SQLite.
- **FR-051:** Reopen run after UI restart.
- **FR-052:** Export versioned JSON and HTML.
- **FR-053:** Include redacted logs and bounded evidence.
- **FR-054:** Compare runs for same project / upgrade path.

## 6. Non-functional requirements
- **NFR-001 Safety:** No target installer or target command executes on host.
- **NFR-002 Isolation:** Guest network disabled by default; host mappings minimal.
- **NFR-003 Reproducibility:** Persist input hashes, contract hash, test profile, tool versions and run manifest.
- **NFR-004 Determinism:** Identical fixtures / deterministic assertions produce identical expected values.
- **NFR-005 Observability:** Timestamped lifecycle events and structured logs.
- **NFR-006 Robustness:** Invalid contracts / malformed guest output fail safely.
- **NFR-007 Limits:** Enforce run / step timeouts, output limits and guest memory limit where supported.
- **NFR-008 Privacy:** No telemetry or upload by default.
- **NFR-009 Maintainability:** Separate domain logic from OS adapters.
- **NFR-010 Accessibility:** Keyboard navigation, visible focus, semantic controls and status announcements.

## 7. MVP acceptance criteria
Accepted only when demonstrated on supported Windows host:
1. Public repository has setup, contracts and architecture docs.
2. Sample v1 creates synthetic records and v2 migrates them.
3. Contract validator rejects malformed / unsafe paths.
4. Real disposable Sandbox launches with network disabled.
5. Install v1, seed, baseline, upgrade v2 and assertions all happen inside guest.
6. Broken migration yields deterministic FAIL with evidence.
7. Corrected migration yields PASS for required assertions.
8. Missing Sandbox yields BLOCKED, never local execution.
9. JSON and HTML reports export and reopen.
10. Tests cover path validation, report schema, IPC and verdict classification.

## 8. Product metrics
No telemetry in MVP. Validate through interviews and voluntary report sharing. Later signals: repeated upgrade paths tested, repeat usage per release, defects caught pre-release and time saved versus manual testing.
