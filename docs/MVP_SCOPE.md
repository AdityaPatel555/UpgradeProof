# MVP Scope and Explicit Boundaries

## MVP statement
The MVP proves one narrow promise: **a developer can test a Tauri sample application's NSIS v1→v2 upgrade inside Windows Sandbox and catch a deliberately introduced data migration defect.**

## In scope
- Windows host with Windows Sandbox and virtualization prerequisites.
- Tauri 2 sample target with v1 and v2 release builds.
- NSIS installer path first.
- JSON contract v1.
- Host preflight and `.wsb` generator with networking disabled.
- Per-run read-only input mapping and restricted writable output mapping.
- Guest bootstrap script.
- Install v1 → seed synthetic state → capture baseline → install/upgrade v2 → assertions.
- File / JSON assertions first; basic SQLite integrity / read-only adapter after JSON slice.
- Rust host controller + Python engine over NDJSON.
- Local SQLite metadata.
- Versioned JSON and basic HTML report.
- Minimal UI only after engine vertical slice passes.

## Out of scope
- MSI, MSIX, Inno Setup, Electron installers, portable ZIPs and custom updater formats.
- Network-enabled guest tests, dependency downloads or live API integration.
- Linux / macOS.
- Cloud CI, remote agents, hosted dashboard or multi-user accounts.
- AI diagnosis / LLM assertions.
- Automatic rollback / repair claims.
- Arbitrary screen recording.
- Reusing long-lived guest state between unrelated runs.
- Copying real personal user profiles / databases from host.

## Installer support policy
Use an explicit adapter per installer family. A silent install command for one NSIS installer does not mean all NSIS installers behave identically. The contract must declare actual tested install / upgrade command and exit-code interpretation. Do not infer switches or assume `/S` works universally.

## Host support policy
Windows Sandbox is not available on every Windows edition and requires virtualization prerequisites. Preflight must report the exact missing prerequisite. Fake adapter may be used for unit / CI tests but must be labelled `SIMULATED`, never a real sandbox pass.

## 0.x release principles
Reject unsupported input with actionable explanation. The UI must never imply a guarantee the engine did not check.
