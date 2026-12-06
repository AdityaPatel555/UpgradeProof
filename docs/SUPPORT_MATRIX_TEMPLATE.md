# Supported Environment Matrix

Update this file only with environments actually tested. Do not infer support from documentation alone.

| Host OS / edition | Build | Virtualization | Windows Sandbox | Installer adapter | Result | Notes |
|---|---|---|---|---|---|---|
| Microsoft Windows 11 Pro (x64) | 10.0.26300 | `VirtualizationFirmwareEnabled=False`, `HypervisorPresent=True` | `BLOCKED` (`Containers-DisposableClientVM` `InstallState=2`; `WindowsSandbox.exe` absent) | `tauri-nsis` (`Sample Notes` v1.0.0 & v2.0.0 built; **not executed on host**) | `BLOCKED` (real E2E); `PASS` (unit/CLI/packaging) | M0 unit tests, deterministic broken/fixed migration CLI tests, and NSIS builds passed (`rustc 1.100.1`, `node v26.7.0`, `pnpm 12.23.0`, `Python 3.13.14`, `@tauri-apps/cli 2.13.0`, `tauri 2.13.0`, `NSIS 3.13`). Real Windows Sandbox E2E (`UP-009`) blocked pending supported host. |

## Capability distinctions
- `SUPPORTED`: executed and verified on this environment.
- `PARTIAL`: feature available with documented limitation.
- `BLOCKED`: prerequisites absent.
- `NOT TESTED`: no evidence yet.
- `SIMULATED`: fake adapter only; never equivalent to real support.

## Required run metadata
Record Windows edition / build, CPU architecture, host virtualization state, Sandbox feature state, Tauri / Rust / Python / Node versions, adapter version and artifact hashes. Do not publish host usernames, personal paths, device serials or other unnecessary identifiers.

### Recorded M0 target artifacts (build-only, not executed on host)
- `Sample Notes_1.0.0_x64-setup.exe` (`2030374` bytes): `SHA256:5A9CDA563304131695CADD29AE14AC8E4579EC80DA9AC84CEFA07BD54A08D550`
- `Sample Notes_2.0.0_x64-setup.exe` (`2030306` bytes): `SHA256:8DE97D6682883EF3B6318878F83BE966DFA45D48BC0B22C1A8F89BA6FC6EAEFB`
