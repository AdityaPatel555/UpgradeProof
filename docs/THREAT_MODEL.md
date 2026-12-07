# Threat Model

Scope: UpgradeProof host, Python engine, Sandbox guest, contracts, installers, guest outputs and report renderer.

## Assets
- Host machine and personal files.
- Source repositories and development credentials.
- SSH keys, GitHub tokens, updater / signing private keys and browser profiles.
- UpgradeProof metadata, run history and report integrity.
- Host CPU, memory and disk.

## Trust assumptions
- Selected installers may be compromised.
- Contracts and test scripts may be malformed or malicious.
- Guest output is untrusted.
- Windows Sandbox reduces risk but is not proof of perfect containment.
- Rust host is a privileged boundary and must stay small / auditable.

## Threats and mitigations

| Threat | Required mitigation |
|---|---|
| Installer runs on host | Architectural prohibition; host starts Sandbox only; tests prove no fallback |
| Host directory exposure | Minimal per-run mappings; read-only input; one isolated output mapping; `UP-024` `StagingManager` rejects UNC/device/reparse roots, tracks root identity, and confines cleanup strictly to a quiescent run directory; `UP-025` `WsbGenerator` maps only `input_root` (`ReadOnly=true`) and empty `output_root` (`ReadOnly=false`), rejects `\\?\`/UNC/device/reparse paths, and writes `<run-root>/sandbox.wsb` without overwrite |
| Network exfiltration | Guest networking disabled by default (`UP-025` explicitly emits `<Networking>Disable</Networking>` alongside disabled vGPU, audio/video input, clipboard, and printer redirection) |
| Path traversal | Canonical path resolution in Python (`UP-012`) and Rust (`UP-024`/`UP-025`); reject `..`, UNC, device, ADS, absolute paths, reserved device names, and reparse escapes |
| Command injection | Structured argv; no arbitrary shell string; commands execute in guest only; `UP-025` emits one fixed internally authored `<LogonCommand>` and XML-escapes all text nodes (`&`, `<`, `>`, `"`, `'`) with no caller-supplied commands or raw XML; `UP-026` guest bootstrap performs pure input verification with zero `Invoke-Expression`, `Start-Process`, `Add-Type`, `cmd.exe`, or contract `steps` execution |
| Malformed contract | Strict schema, bounds and unknown-type rejection |
| Resource exhaustion | Timeouts, log / file / artifact quotas and guest memory cap where enforceable; `UP-026` enforces fixed non-overridable guest limits (`1 MiB` manifest, `512` files, `4 GiB`/file, `8 GiB` aggregate, `260`-char paths, `64 KiB` result) and `64 KiB` streaming SHA-256 reads |
| Malicious guest output | Strict manifest, never execute, safe file type handling; `UP-026` writes `guest-result.json` via same-dir temp file and non-overwriting publish with sanitized constant messages (no host paths, usernames, stack traces, or arbitrary manifest values) |
| Secret exposure | Synthetic data only; redaction; never commit signing keys |
| HTML injection | Escape guest strings, restrictive CSP, no remote resources |
| IPC compromise | Versioned protocol, message caps, strict validation, no host-exec method |
| False PASS | Required checks cannot be skipped; SIMULATED / blocked statuses are explicit |

## Security invariants
1. No target-controlled executable runs on host.
2. No guest network by default.
3. No personal host directories mapped.
4. All guest output is untrusted.
5. Missing Sandbox is BLOCKED, never host fallback.
6. Host collector never follows guest-created reparse points.
7. Infrastructure failure cannot become application PASS.
8. MVP never requires private keys, credentials or real user data.

## Abuse tests
- `../../Users/...` contract path → reject before staging.
- UNC / NT device / ADS path → reject.
- Contract attempts to enable network → reject in MVP.
- Guest writes excessive output → quota / timeout.
- Guest output contains script HTML → rendered as escaped text.
- Guest output includes symlink to sibling / host path → reject.
- Engine floods stdout with malformed messages → parser rejects; no target host execution.
- Sandbox unavailable → BLOCKED; fake adapter only SIMULATED.

## Residual risks
Windows kernel / hypervisor, Sandbox integration and application-specific vulnerabilities remain in the trusted computing base. Never market Sandbox as perfect malware containment. In addition, current host path-confinement helpers (`resolve_confined_path()` in Python and `upgradeproof-host`) perform pre-open component checks rather than race-free handle-pinned traversal, `.wsb` generation (`UP-025`) validates staging state pre-publish rather than holding an OS lock until `UP-027` launches Windows Sandbox, guest-side self-hashing in `UP-026` cannot authenticate already-running bootstrap code (`UP-027` must verify `Start-UpgradeProofGuest.ps1` against `GuestBootstrapAsset::bundled_script_sha256()` before launch), guest `guest-result.json` output remains untrusted until `UP-028` validates it, and `GuestQuiescenceState` in `UP-024` relies on the host lifecycle controller (`UP-027`) to confirm Sandbox termination rather than acting as an OS-level lock; therefore staging inspection (`UP-028`) and cleanup (`UP-024`) must run only against a quiescent, host-controlled staging root after guest writes stop.
