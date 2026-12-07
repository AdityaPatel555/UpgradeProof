# System Architecture

## 1. Style
A local modular desktop app: React UI, trusted Rust host controller, Python test engine and isolated Windows guest. No local HTTP server in MVP. UI uses Tauri commands / events. Rust supervises Python over versioned NDJSON. Target application code runs only inside Windows Sandbox.

## 2. Context diagram

```mermaid
flowchart TB
  User[Developer] --> UI[React + TypeScript]
  UI <-->|Tauri commands / events| Host[Rust host controller]
  Host <-->|Versioned NDJSON over stdio| Engine[Python test engine]
  Engine --> DB[(SQLite metadata)]
  Host --> Stage[Per-run staged input]
  Host --> Sandbox[Windows Sandbox guest]
  Stage -->|Read-only mapping| Sandbox
  Sandbox --> Runner[Guest bootstrap / runner]
  Runner --> Target[Old and target installers / app]
  Runner --> Output[Dedicated writable output mapping]
  Output -->|Untrusted artifacts validated on host| Host
  Host --> Reports[Reports and evidence]
```

## 3. Trust boundaries

- **Trusted host:** UpgradeProof Rust controller, local metadata and explicit user configuration. It must never execute target commands.
- **Untrusted input:** Installers, contracts, commands, scripts and imported archives. Validate before staging; continue treating as untrusted.
- **Isolated guest:** Target installer, application and declared fixture / verification scripts. Network disabled by default; only explicit per-run staging mapped.
- **Untrusted output:** Logs, JSON results, database copies, screenshots and archives. Validate paths, sizes, types and manifest; never execute output.

## 4. Responsibilities

### React / TypeScript
Project / release screens, contract feedback, preflight, run timeline, result / evidence inspection and report export. UI state is a projection, never authoritative.

### Rust host
- Supervise Python process and validate IPC.
- Generate `.wsb`, stage files and start / monitor Sandbox.
- Manage timeout, cancellation, cleanup and run locks.
- Validate guest output paths and sizes.
- Expose typed, permission-scoped Tauri commands / events.
- Never offer a generic arbitrary-shell command to webview.

### Python engine
- Contract schema / semantic validation.
- Domain models, host-independent preflight readiness model (`READY` / `DEGRADED` / `BLOCKED`), test-plan generation, assertions and reports.
- Run state and local persistence abstractions.
- Fake sandbox adapter for deterministic tests.
- No direct host execution of target commands.

### Host preflight boundary
- `upgradeproof.preflight` (`UP-022`) aggregates explicit `AVAILABLE` / `UNAVAILABLE` / `UNKNOWN` capability records deterministically: required `UNAVAILABLE` or `UNKNOWN` checks yield `BLOCKED` (`can_execute=False`), optional `UNAVAILABLE` or `UNKNOWN` checks yield `DEGRADED` (`can_execute=True`), and all-`AVAILABLE` non-empty sets yield `READY` (`can_execute=True`).
- `UNKNOWN` is never treated as `AVAILABLE`, and callers cannot override derived readiness status.
- Pure readiness modeling/aggregation is decoupled from `UP-023` host detection (`upgradeproof.preflight.windows`: `WindowsPreflightDetector` / `inspect_windows_preflight()`), which inspects Windows version/build (enforcing UpgradeProof's Windows 11 policy while distinguishing Windows 10 1903+ Sandbox platform documentation), normalized edition (including Windows 11 SE `CloudEdition`/`CloudEditionN` `GetProductInfo` SKU `203`/`202` fallback distinct from S-mode `178`/`179`), WOW64-independent native architecture (`AMD64` / Windows 11 `22H2+` `ARM64`), `Containers-DisposableClientVM`, virtualization extensions/firmware/hypervisor and conservative indeterminate VM classification (never treating unknown OEM/BIOS/BaseBoard strings as confirmed bare metal, requiring corroborated DMI or hypervisor evidence for BIOS/BaseBoard VM detection, and failing closed when `HypervisorPresent` is `True` or unknown), and memory/CPU/storage thresholds via strictly read-only, bounded, sanitized probes without executing on import, creating staging directories, enabling features, requesting elevation, or starting Windows Sandbox.

### Host staging and WSB configuration boundary (`UP-024`, `UP-025`)
- `upgradeproof-host` (`packages/host/`) is a standalone, zero-runtime-dependency Rust library (independent of `examples/upgrade-target/` and Tauri) owning host-side per-run staging under `<app-data-root>/UpgradeProof/runs/<run-id>/` (`input/artifacts/`, `input/scripts/`, and empty `output/`) and deterministic `.wsb` configuration emission (`WsbGenerator`).
- `StagingManager` rejects UNC, NT device/verbatim, remote-drive, and symlink/junction/reparse-point roots, tracks canonical directory identity (`RootChanged` fail-closed detection), validates `run_id` strictly without rewriting, creates each run atomically with rollback of only newly created directories on partial failure, and confines relative paths inside `input/` and `output/`.
- `WsbGenerator` (`render`, `write`) separates XML generation from file creation, revalidates ownership, manager roots, `NeverStarted` lifecycle state, ordinary non-reparse boundary directories, and empty `output/`, escapes all XML text nodes (`&`, `<`, `>`, `"`, `'`), rejects UNC/network/device/`\\?\` paths without stripping `\\?\`, disables `<vGPU>`, `<Networking>`, `<AudioInput>`, `<VideoInput>`, `<ClipboardRedirection>`, `<PrinterRedirection>`, and initial-MVP `<ProtectedClient>` (omitting `<MemoryInMB>`), maps only read-only `input` (`C:\UpgradeProof\Input`) and writable `output` (`C:\UpgradeProof\Output`), emits one fixed guest `<LogonCommand>`, and publishes `<run-root>/sandbox.wsb` without overwriting existing files, symlinks, or reparse points and without launching Windows Sandbox.
- `PreparedStaging` does not auto-clean on `Drop`; destructive cleanup rejects `GuestQuiescenceState::RunningOrWriting` and `Unknown`, requires `NeverStarted` or host-confirmed `StoppedQuiescent`, never follows symlinks/junctions/reparse points, and leaves guest bootstrap (`UP-026`), Sandbox lifecycle (`UP-027`), and untrusted output collection (`UP-028`) to their dedicated tasks.

### Guest runner (`UP-026` bootstrap verifier + M3 execution)
- **UP-026 Guest bootstrap (`Start-UpgradeProofGuest.ps1`):** Staged into `input/scripts/Start-UpgradeProofGuest.ps1` via `GuestBootstrapAsset::stage` (verified on host by `UP-027` via `bundled_script_sha256()` before launch). Runs in Windows PowerShell 5.1 with no external dependencies, parses `C:\UpgradeProof\Input\manifest.json` with a strict bounded RFC 8259 parser (rejecting duplicate keys and unsupported versions/types), enforces fixed count/size/path/reparse-point limits and non-following tree enumeration, verifies `contract.snapshot.json` and listed payload sizes and streaming SHA-256 digests, and emits one bounded UTF-8 (no BOM) result to `C:\UpgradeProof\Output\guest-result.json` without overwrite (`READY` means staged input verified only; never executes installers, contract `steps`, or target code).
- **M3 guest execution (`UP-030`–`UP-034`, future):** Will execute declared steps inside guest, capture bounded output, and write step evidence only under the designated output mapping.

## 5. Run state machine

```mermaid
stateDiagram-v2
  [*] --> CREATED
  CREATED --> VALIDATING
  VALIDATING --> BLOCKED: invalid inputs / prerequisites
  VALIDATING --> STAGING: valid
  STAGING --> STARTING_SANDBOX
  STARTING_SANDBOX --> BLOCKED: Sandbox unavailable
  STARTING_SANDBOX --> GUEST_BOOTSTRAP
  GUEST_BOOTSTRAP --> INSTALLING_BASELINE
  INSTALLING_BASELINE --> SEEDING_FIXTURES
  SEEDING_FIXTURES --> CAPTURING_BASELINE
  CAPTURING_BASELINE --> UPGRADING
  UPGRADING --> VERIFYING
  VERIFYING --> COLLECTING_EVIDENCE
  COLLECTING_EVIDENCE --> PASSED
  COLLECTING_EVIDENCE --> FAILED
  COLLECTING_EVIDENCE --> BLOCKED
  COLLECTING_EVIDENCE --> SIMULATED: simulated mode only
  STAGING --> INFRASTRUCTURE_ERROR
  STARTING_SANDBOX --> INFRASTRUCTURE_ERROR
  GUEST_BOOTSTRAP --> INFRASTRUCTURE_ERROR
  INSTALLING_BASELINE --> INFRASTRUCTURE_ERROR
  SEEDING_FIXTURES --> INFRASTRUCTURE_ERROR
  CAPTURING_BASELINE --> INFRASTRUCTURE_ERROR
  UPGRADING --> INFRASTRUCTURE_ERROR
  VERIFYING --> INFRASTRUCTURE_ERROR
  COLLECTING_EVIDENCE --> INFRASTRUCTURE_ERROR
  CREATED --> CANCELLED
  VALIDATING --> CANCELLED
  STAGING --> CANCELLED
  STARTING_SANDBOX --> CANCELLED
  GUEST_BOOTSTRAP --> CANCELLED
  INSTALLING_BASELINE --> CANCELLED
  SEEDING_FIXTURES --> CANCELLED
  CAPTURING_BASELINE --> CANCELLED
  UPGRADING --> CANCELLED
  VERIFYING --> CANCELLED
  COLLECTING_EVIDENCE --> CANCELLED
```

Terminal states: `PASSED`, `FAILED`, `BLOCKED`, `INFRASTRUCTURE_ERROR`, `CANCELLED`, `TIMED_OUT`, `SIMULATED`. PASS requires every mandatory phase to complete and every required planned assertion to pass. When an execution plan is attached, missing required assertions resolve to `INFRASTRUCTURE_ERROR` (with `ERROR` evidence entries), missing optional assertions are materialized explicitly as `SKIPPED`, and duplicate or unknown assertion results are rejected atomically. When optional contract steps (`seed_fixtures` / `capture_baseline`) are omitted, `INSTALLING_BASELINE` advances directly to `CAPTURING_BASELINE` or `UPGRADING`. Active states from `STAGING` onward may transition to `TIMED_OUT`, and any interrupted active state recovers to `INFRASTRUCTURE_ERROR`. Simulated execution mode cannot reach `PASSED`, and real Sandbox execution cannot reach `SIMULATED`. Terminal runs are immutable and cannot be resumed. Reconstructing from persisted `history` validates every transition—including exact initial `CREATED` timestamp alignment with `TestRun.started_at` and exact `error_code` parity with `TestRun.error_code`—and reconstructs or verifies all `RunEvent` records 1-to-1 with deterministic event IDs (`evt_{run_id}_{sequence:04d}`) and exact canonical payload matching (`VERIFIED_HISTORY`) atomically before constructing the state machine; reconstructing a non-`CREATED` `TestRun` snapshot without `history` enters an explicit `SNAPSHOT_CHECKPOINT` mode (`run.checkpoint_reconstructed`, `has_complete_history=False`) without fabricating full history or historical completion events.

## 6. Process topology
- Tauri / Rust desktop process.
- Supervised Python child process; stdout protocol only, stderr structured redacted logs.
- Disposable Sandbox guest.
- No target process is started as a host child.

## 7. Persistence
SQLite stores projects, contract snapshots / hashes, release metadata, run state, lifecycle events, assertion results and artifact metadata. Large evidence lives under the per-user app-data directory and is referenced by safe relative path. Never store secrets or private signing keys.

## 8. Extension points
- Sandbox adapter: Windows Sandbox first; fake adapter for tests.
- Installer adapter: NSIS first; MSI later.
- Assertion adapter: file / JSON first; SQLite next; process / UI later.
- Report formatter: JSON canonical; HTML / JUnit are derived.
