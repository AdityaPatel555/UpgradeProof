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
- **UP-026 — Secure Windows Sandbox Guest Bootstrap** (`GuestBootstrapAsset`, `GuestInputManifest`, `StagedContractSnapshot`, `StagedPayloadFile`, `StagedFileKind`, `GuestBootstrapError`, `guest/Start-UpgradeProofGuest.ps1`):
  - Stages the crate-bundled PowerShell 5.1 bootstrap script (`guest/Start-UpgradeProofGuest.ps1`) into `<run-root>/input/scripts/Start-UpgradeProofGuest.ps1` with initial-staging validation, safe input path confinement, and non-overwriting atomic publish (never executing the script). Future `UP-027` must verify the staged script against `GuestBootstrapAsset::bundled_script_sha256()` before Sandbox launch.
  - Defines versioned v1 Draft 2020-12 schemas (`schemas/guest-input-manifest.v1.schema.json`, `schemas/guest-bootstrap-result.v1.schema.json`), fixtures (`fixtures/guest-bootstrap/`), and a narrowly scoped deterministic manifest writer (`GuestInputManifest::write_to_staging`) using pure-Rust streaming FIPS 180-4 SHA-256 (`compute_sha256_streaming`, `compute_sha256_bytes`).
  - Inside the guest (`C:\UpgradeProof\Input` -> `C:\UpgradeProof\Output\guest-result.json`), `Start-UpgradeProofGuest.ps1` enforces fixed non-overridable bounds (`1 MiB` manifest, `512` files, `4 GiB`/file, `8 GiB` aggregate, `260`-char paths, `64 KiB` result), parses JSON with a custom strict RFC 8259 parser (rejecting duplicate keys rather than relying on PowerShell 5.1's `ConvertFrom-Json`), validates relative paths and non-following tree enumeration without reparse escapes, streams 64 KiB SHA-256 reads, emits sanitized UTF-8 (no BOM) `guest-result.json` via same-dir temp file + no-overwrite publish (`READY` means input verified only), and exits `0` (`READY`), `2` (`FAILED` written), `3` (`OUTPUT_WRITE_FAILED`), or `4` (unhandled internal failure) without ever executing installers or contract `steps`.

## Dependency policy

- Zero runtime dependencies; uses the Rust standard library (`std`) and narrow `kernel32` directory-handle identity queries and atomic file operations on Windows (`#[cfg(windows)]`).
- Does not depend on `examples/upgrade-target/` or Tauri.
- Never launches Windows Sandbox, executes target installers, scripts, commands, or application code, performs no network calls, and does not read or parse guest output.

## Verification

```powershell
cargo fmt --check --manifest-path packages/host/Cargo.toml
cargo clippy --manifest-path packages/host/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path packages/host/Cargo.toml
cargo doc --manifest-path packages/host/Cargo.toml --no-deps
python -m pytest packages/host/tests/test_guest_bootstrap_schemas.py -q
powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File packages/host/tests/Start-UpgradeProofGuest.Tests.ps1
```
