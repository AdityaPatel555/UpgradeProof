# UpgradeProof Host (`packages/host`)

Trusted Rust host boundary library (`upgradeproof-host`) for UpgradeProof.

Currently provides:

- **UP-024 — Per-run Staging Manager** (`StagingManager`, `PreparedStaging`, `StagingConfig`, `GuestQuiescenceState`):
  - Strict run ID and local app-data root validation (no UNC, NT device/verbatim, or reparse-point roots).
  - Atomic per-run directory layout creation under `<app-data-root>/UpgradeProof/runs/<run-id>/` (`input/artifacts/`, `input/scripts/`, and empty `output/`).
  - Narrow relative-path lexical validation and disk-confined resolution for `input/` and `output/`.
  - Explicit guest quiescence states (`NeverStarted`, `RunningOrWriting`, `Unknown`, `StoppedQuiescent`) gating non-following confined run cleanup.
- **UP-025 — Secure `.wsb` Configuration Generator** (`WsbGenerator`, `GeneratedWsb`, `WsbError`, `WsbErrorKind`, `StagingManager::validate_initial_staging`):
  - Revalidates staging ownership, canonical root identities, ordinary non-reparse boundary directories (`run_root`, `input/`, `input/artifacts/`, `input/scripts/`, `output/`), `NeverStarted` lifecycle state, and empty `output/`.
  - Renders deterministic UTF-8 `<Configuration>` XML using Microsoft's canonical tags: disables `<vGPU>`, `<Networking>`, `<AudioInput>`, `<VideoInput>`, `<ClipboardRedirection>`, `<PrinterRedirection>`, and initial-MVP `<ProtectedClient>` (until validated against the sample upgrade workflow), and omits `<MemoryInMB>`.
  - Maps only verified `input_root` -> `C:\UpgradeProof\Input` (`ReadOnly=true`) and `output_root` -> `C:\UpgradeProof\Output` (`ReadOnly=false`), with one fixed internally authored guest `<LogonCommand>`.
  - Enforces XML text-node escaping (`&`, `<`, `>`, `"`, `'`), rejects UNC/network/device/`\\?\` paths without stripping `\\?\`, and writes `<run-root>/sandbox.wsb` via temp file + atomic no-overwrite publish (never launching Windows Sandbox).

## Dependency policy

- Zero runtime dependencies; uses the Rust standard library (`std`) and narrow `kernel32` directory-handle identity queries on Windows (`#[cfg(windows)]`).
- Does not depend on `examples/upgrade-target/` or Tauri.
- Never executes target installers, scripts, commands, or application code, performs no network calls, and does not read or parse guest output.

## Verification

```powershell
cargo fmt --check --manifest-path packages/host/Cargo.toml
cargo clippy --manifest-path packages/host/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path packages/host/Cargo.toml
```
