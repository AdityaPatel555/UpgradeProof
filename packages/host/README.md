# UpgradeProof Host (`packages/host`)

Trusted Rust host boundary library (`upgradeproof-host`) for UpgradeProof.

Currently provides **UP-024 — Per-run Staging Manager**:
- Strict run ID and local app-data root validation (no UNC, NT device/verbatim, or reparse-point roots).
- Atomic per-run directory layout creation under `<app-data-root>/UpgradeProof/runs/<run-id>/` (`input/artifacts/`, `input/scripts/`, and empty `output/`).
- Narrow relative-path lexical validation and disk-confined resolution for `input/` and `output/`.
- Explicit guest quiescence states (`NeverStarted`, `RunningOrWriting`, `Unknown`, `StoppedQuiescent`) gating non-following confined run cleanup.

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
