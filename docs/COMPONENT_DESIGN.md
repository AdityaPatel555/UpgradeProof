# Component Design

## UI screens
- Overview: readiness, projects, latest runs, failures.
- Project detail: releases, contract, history.
- New run: artifact pair, profile, contract, preflight.
- Run detail: phase timeline, progress, bounded logs, cancellation.
- Result detail: assertion outcomes, evidence, diffs, report export.
- Settings: engine health, Sandbox prerequisites, storage / retention.

UI requirements:
- Semantic controls, keyboard navigation and visible focus.
- Distinguish PASSED, FAILED, BLOCKED, SIMULATED and INFRASTRUCTURE_ERROR.
- No optimistic pass state or fake dashboard metrics.
- Show when UI checks are unsupported or skipped.

## Rust host modules (proposed)

```text
src-tauri/src/
├── main.rs
├── app_state.rs
├── commands/{projects,preflight,runs,reports}.rs
├── engine/{process,protocol,supervisor}.rs
├── sandbox/{mod,preflight,config,lifecycle,artifacts}.rs
├── security/{paths,limits,redaction}.rs
└── events.rs
```

Tauri commands must be typed and narrowly permission-scoped. Never expose generic command execution to webview.

## Python engine modules (proposed)

```text
packages/python-engine/src/upgradeproof/
├── app.py
├── protocol/{messages,dispatcher}.py
├── contracts/{loader,validator,models}.py
├── planning/{planner,run_state}.py
├── assertions/{base,files,json_state,sqlite_readonly}.py
├── reports/{schema,json_report,html_report}.py
├── storage/{connection,migrations,repositories}.py
└── testing/fake_adapters.py
```

Keep domain logic separate from OS-specific adapters. Do not create abstractions without at least one concrete use case.

## Guest scripts

```text
sandbox/bootstrap/
├── Start-UpgradeProofGuest.ps1
├── Invoke-Step.ps1
└── Write-GuestResult.ps1
```

Scripts are staged read-only. Guest output goes only to the designated output root.

## Dependency policy
- No new framework without documented reason and user approval.
- Prefer standard libraries where practical.
- A JSON Schema library may be justified; assess maintenance and license first.
- No UI component framework solely for decoration.
- Pin / lock dependencies and review licenses.
