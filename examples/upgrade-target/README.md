# Sample Notes (`examples/upgrade-target`)

Minimal Tauri 2 sample target application built for UpgradeProof **M0** to prove deterministic state continuity, broken-migration detection, and Windows NSIS v1→v2 packaging before building the full UpgradeProof UI.

> **Security boundary:** The NSIS `.exe` installers produced here are untrusted target release artifacts for UpgradeProof runs. **Do not execute these installers on the development host to test upgrades.** Run them only inside a disposable Windows Sandbox guest (`UP-009`).

## Application identity & release modes

- **Product name:** `Sample Notes`
- **Stable Application ID:** `com.upgradeproof.samplenotes`
- **App data file:** `%APPDATA%\com.upgradeproof.samplenotes\state.json` (plus pre-migration backup `state.v1.backup.json` on v1→v2 migration)
- **Releases:**
  - **v1.0.0** (`schema_version = 1`): built with `--config src-tauri/tauri.v1.conf.json --features mode-v1`
  - **v2.0.0** (`schema_version = 2`): built with `--config src-tauri/tauri.v2.conf.json`

### Schema v1 → v2 continuity rules

When `v2.0.0` starts against an existing `schema_version: 1` `state.json`:

1. Writes an atomic backup to `state.v1.backup.json` if not already present.
2. Preserves `preferences.theme`, `preferences.autosave_seconds`, `preferences.show_archived`, and introduces `preferences.default_sort = "created_desc"`.
3. Preserves every folder's `id`, `name`, `color`, and introduces `pinned = false`.
4. Preserves every record's `id`, `folder_id`, `title`, `body`, `tags`, `archived`, `due_date`, and `created_at`.
5. Introduces explicit deterministic v2 record fields:
   - `word_count`: whitespace-delimited token count of `body`
   - `priority`: `"normal"`
6. Records deterministic provenance in `migration`: `{ "from_schema": 1, "to_schema": 2, "migrated_from_app_version": "1.0.0" }`.

## Workspace crates

- `crates/sample-notes-core`: pure domain models (`StateV1`, `StateV2`), atomic JSON persistence & backup restoration (`store.rs`), fixed-seed synthetic fixture generator (`fixtures.rs`), v1→v2 migration + test-only fault injection (`migration.rs`), and deterministic verifier (`verifier.rs`).
- `crates/sample-notes-cli`: CLI helper for seeding fixtures (`seed`), migrating (`migrate`), verifying (`verify`), and test-only broken migrations (`broken-migrate`, compiled only when `--features test-broken-migration` is explicitly enabled).
- `src-tauri`: minimal Tauri 2 shell supporting `--state-dir <dir>` and `--headless-init` for deterministic automated guest initialization/migration.

## Crash-safe persistence & backup restoration guarantees (`store.rs`)

- **Normal writes (`write_json_file_atomic`):** serialize pretty JSON and flush (`sync_all()`) to a unique same-directory staging file (`<file>.stage.<pid>.<seq>.tmp`), stage and flush any existing target into `<file>.bak`, replace the target via single-call OS rename (`fs::rename`) without deleting the target beforehand, and delete `<file>.bak` only after replacement succeeds.
- **Dedicated backup restoration (`recover_backup_if_needed`):** when the primary file is missing or syntactically corrupted (non-UTF-8 or invalid JSON) and `<file>.bak` parses and validates as schema v1 or v2 state, reads and validates `<file>.bak`, writes and flushes (`sync_all()`) the validated backup contents to a unique same-directory staging file (`<file>.restore.<pid>.<seq>.tmp`), replaces the missing or corrupted primary directly **without** rotating the corrupted primary over `<file>.bak`, re-reads and verifies the restored primary on disk, and deletes `<file>.bak` only after verification succeeds. Any failure during backup validation, staging write/flush, replacement, or verification leaves `<file>.bak` preserved intact.
- **Wrong schema versions & stale backups:** if the primary file contains syntactically valid JSON with an unsupported `schema_version`, recovery does not overwrite it from `<file>.bak` and leaves `<file>.bak` untouched so loads report `UnsupportedSchemaVersion`. Stale `<file>.bak` files are removed only when the primary validates cleanly (or after verified restoration).
- **Durability boundary:** user-space `sync_all()` + OS rename eliminates the delete-before-rename and recovery-backup-clobber windows; it does not prove full hardware power-loss durability across un-flushed disk write caches or directory metadata syncs unsupported on Windows.

## Deterministic tests and CLI checks

```powershell
cd examples\upgrade-target
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo test --features mode-v1
cargo test --features test-broken-migration
```

CLI pass/fail verification demo (writes only to a temporary folder):

```powershell
# Seed deterministic normal v1 state (24 synthetic records, seed=42)
cargo run -q -p sample-notes-cli -- seed --preset normal --seed 42 --state-dir $env:TEMP\up-m0-v1

# Valid v1 -> v2 migration (verify exits 0, PASSED)
cargo run -q -p sample-notes-cli -- migrate --in $env:TEMP\up-m0-v1\state.json --out $env:TEMP\up-m0-after-ok.json
cargo run -q -p sample-notes-cli -- verify --before $env:TEMP\up-m0-v1\state.json --after $env:TEMP\up-m0-after-ok.json

# Test-only broken migration dropping rec_0024 (verify exits 1, FAILED)
cargo run -q -p sample-notes-cli --features test-broken-migration -- broken-migrate --in $env:TEMP\up-m0-v1\state.json --out $env:TEMP\up-m0-after-bad.json --fault drop-last
cargo run -q -p sample-notes-cli -- verify --before $env:TEMP\up-m0-v1\state.json --after $env:TEMP\up-m0-after-bad.json
```

## NSIS packaging proof (`UP-008`)

Install local CLI dependency and build both NSIS installers (binaries remain gitignored under `examples/upgrade-target/target/release/bundle/nsis/`):

```powershell
cd examples\upgrade-target
pnpm install
pnpm run build:v1
pnpm run build:v2
```

Observed build outputs (built on Windows 11 Pro `10.0.26300`, x64; `tauri-cli 2.13.0`, `tauri 2.13.0`, `rustc 1.100.1`, `NSIS 3.13`, `nsis_tauri_utils v0.6.1`; **not executed on host**):

| Release | Relative output path (gitignored) | Size (bytes) | SHA-256 |
|---|---|---|---|
| `1.0.0` | `target/release/bundle/nsis/Sample Notes_1.0.0_x64-setup.exe` | `2030374` | `5A9CDA563304131695CADD29AE14AC8E4579EC80DA9AC84CEFA07BD54A08D550` |
| `2.0.0` | `target/release/bundle/nsis/Sample Notes_2.0.0_x64-setup.exe` | `2030306` | `8DE97D6682883EF3B6318878F83BE966DFA45D48BC0B22C1A8F89BA6FC6EAEFB` |

### Documented NSIS installer behavior (verified from generated `installer.nsi`)

- **Install mode:** `currentUser` (`%LOCALAPPDATA%\Sample Notes\sample-notes.exe`)
- **Silent install (v1 inside guest):** `"Sample Notes_1.0.0_x64-setup.exe" /S`
- **Silent upgrade (v2 inside guest):** `"Sample Notes_2.0.0_x64-setup.exe" /S /UPDATE` (preserves `%APPDATA%\com.upgradeproof.samplenotes\` unless `/DELETEAPPDATA` is passed on non-update uninstall)
- **Expected exit code:** `0`
- **Offline Sandbox note (`R-03`):** Tauri's default `webviewInstallMode` (`downloadBootstrapper`) checks `EdgeUpdate` registry keys (`{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`) and only attempts a network download if Evergreen WebView2 Runtime is absent. When guest networking is disabled in Windows Sandbox (`UP-009`), verify WebView2 Runtime presence in the Sandbox image or stage an offline WebView2 runtime if needed.

## Windows Sandbox E2E status (`UP-009`)

- **Status:** `BLOCKED` on the current development machine (`WindowsSandbox.exe` absent, `Containers-DisposableClientVM` `InstallState = 2`, `VirtualizationFirmwareEnabled = False` while `HypervisorPresent = True`).
- **Manual steps on a supported Windows 11 host with Windows Sandbox enabled:**
  1. Launch a disposable Windows Sandbox with `<Networking>Disable</Networking>` and a read-only mapping containing both NSIS installers plus `sample-notes-cli.exe`.
  2. Inside the guest, install v1 silently (`Sample Notes_1.0.0_x64-setup.exe /S`), seed deterministic v1 state (`sample-notes-cli.exe seed --preset normal --seed 42 --state-dir "$env:APPDATA\com.upgradeproof.samplenotes"`), and copy `state.json` to `before.json`.
  3. Install v2 silently inside the guest (`Sample Notes_2.0.0_x64-setup.exe /S /UPDATE`), launch `Sample Notes` (`--headless-init`) to trigger real startup migration, then copy updated `state.json` to `after.json`.
  4. Run `sample-notes-cli.exe verify --before before.json --after after.json` inside the guest / against collected untrusted output and confirm `PASSED` (`exit 0`).
  5. Record tested Windows build and results in `docs/SUPPORT_MATRIX_TEMPLATE.md`.
