# Roadmap

Capability-based milestones; don't promise calendar dates. Complete exit criteria before moving forward.

## M0 — Sample application proof
**Outcome:** Two sample releases exist and state migration can be verified manually / by deterministic scripts.
- Minimal Tauri target.
- v1 persists synthetic JSON state.
- v2 migrates and introduces a field.
- Fixed-seed fixture generator / verifier.
- Deliberately broken migration fixture.
- Build v1 / v2 NSIS installers on Windows.
Exit: documented manual v1→v2 preservation and repeatable broken-case discrepancy. No UpgradeProof UI.

## M1 — Contract and deterministic engine
**Outcome:** Contract validation and assertions work without real Sandbox.
- Contract JSON Schema v1 and examples.
- Python models / validator.
- Safe relative-path validation.
- Plan and run state machine.
- File / JSON assertions.
- Versioned JSON report.
- Fake adapter labelled SIMULATED.
Exit: automated positive / negative contract and broken / fixed data tests.

## M2 — Windows Sandbox adapter
**Outcome:** Host launches / monitors disposable Sandbox with restrictive config.
- Host preflight.
- `.wsb` generator.
- Input / output staging.
- Guest bootstrap.
- Lifecycle, timeout and cancellation.
- Secure artifact collection.
Exit: benign guest command writes bounded result on supported host; no target installer yet; networking / mapping policy verified.

## M3 — Full vertical slice
**Outcome:** Execute sample v1→v2 in Sandbox.
- Stage installers.
- Install v1 / seed / baseline.
- Run v2 upgrade.
- Verify continuity.
- Broken migration FAIL and corrected migration PASS.
- Persist run / export report.
Exit: real E2E pass and fail on supported Windows host; no host fallback.

## M4 — SQLite and richer evidence
- SQLite integrity / foreign-key checks.
- Read-only scalar / row count assertions.
- Stable-key row preservation / transform.
- Evidence viewer and HTML report.
- Result history / comparisons.
Exit: dedicated SQLite fixture validates migration edge cases.

## M5 — Desktop workbench
- Project dashboard.
- Project / release management.
- Contract validation.
- New run workflow.
- Live execution timeline.
- Results / evidence viewer.
Exit: full sample E2E can be started and inspected through UI.

## M6 — Advanced reliability
Potential: MSI adapter, multi-hop paths, controlled interruption / crash, reboot-required upgrade, process / UI journey checks, Windows UI Automation / optional WinApp CLI adapter. Every adapter requires conformance tests and support matrix.

## M7 — Release and CI
Potential: CLI runner, GitHub Actions integration on supported self-hosted Windows runner, artifact / report upload. Do not assume hosted runners support Windows Sandbox / virtualization.

## M8 — Product validation
Interview / trial with external desktop developers. Broaden installer / platform support only when user evidence and equivalent isolation model justify it.
