# Windows Sandbox Adapter Design

## Support boundary
Windows Sandbox is the first real execution backend. It is a disposable Windows guest, not a universal feature. Initial target is a supported Windows 11 host with Sandbox feature and hardware virtualization enabled. Preflight reports exact capability / prerequisite status.

## Preflight readiness model (`UP-022`)
`upgradeproof.preflight` (`PreflightStatus`, `CapabilityState`, `CapabilityRecord`, `PreflightResult`, `evaluate_preflight_status`, `evaluate_preflight`) models host readiness from already-observed capabilities without inspecting the machine or altering host state:

- **Aggregate outcomes:**
  - `READY` (`can_execute=True`): every recorded capability is `AVAILABLE`.
  - `DEGRADED` (`can_execute=True`): all required capabilities are `AVAILABLE`, while one or more optional capabilities are `UNAVAILABLE` or `UNKNOWN` (without pretending optional capabilities succeeded).
  - `BLOCKED` (`can_execute=False`): at least one required capability is `UNAVAILABLE` or `UNKNOWN`. Empty capability collections are rejected (`PreflightValidationError`) rather than producing a misleading `READY` outcome, and callers cannot override derived aggregate status.
- **Required vs. optional & `UNKNOWN` handling:** Required checks (`required=True`) block execution whenever `UNAVAILABLE` or `UNKNOWN`; optional checks (`required=False`) degrade readiness to `DEGRADED` without blocking execution. `UNKNOWN` is explicit and never silently treated as `AVAILABLE`.
- **Separation from host detection:** `UP-022` defines pure, immutable, bounded domain models preserving deterministic capability order and strictly rejecting arbitrary environment dumps, secrets, personal profile paths, and unbounded payloads. Actual read-only host inspection (OS, Windows edition/build, Windows Sandbox feature, hardware virtualization, staging storage, host tooling) belongs to `UP-023`.
- **Non-mutating guarantee:** Preflight is strictly read-only and must never enable or toggle Windows features, alter firmware/virtualization settings, install tools, execute target installers, or start Windows Sandbox.

## `.wsb` security baseline
Generate a per-run config:
- `<Networking>Disable</Networking>`.
- Disable clipboard, audio input, video input and printer redirection.
- Enable Protected Client only where supported and validated.
- Disable virtual GPU initially unless a validated app requires it; document trade-off.
- Set guest memory limit based on host capability.
- Map only a unique per-run input directory read-only.
- Map only a unique empty per-run output directory read-write.
- Logon command starts a bootstrap script from read-only input mapping.

Validate exact WSB elements and compatibility against current official Microsoft docs. Do not copy config XML without testing it on target Windows build.

## Per-run staging layout

```text
%LOCALAPPDATA%/UpgradeProof/runs/<run-id>/
├── input/                 # guest read-only mapping
│   ├── manifest.json
│   ├── artifacts/
│   ├── contract.snapshot.json
│   └── scripts/
├── output/                # guest write mapping, unique and empty
│   ├── guest-result.json
│   ├── logs/
│   └── evidence/
├── sandbox.wsb
└── host-run.json
```

Never map the parent app-data directory, home directory, source repo or drive root.

## Guest bootstrap
1. Validate folders and manifest hash.
2. Resolve all relative paths within guest input root.
3. Create guest-local working directory.
4. Copy needed installers / scripts into guest-local staging.
5. Verify input hashes.
6. Execute declared guest operations using structured argv.
7. Capture bounded output and exit codes.
8. Write versioned result manifest.
9. Ensure result files are under output root.
10. Exit with overall guest status plus phase-specific results.

## Host collection
- Wait for exit or enforce timeout.
- Validate manifest against strict schema.
- Enumerate files without following reparse points / symlinks.
- Reject traversal, absolute paths, unexpected types and oversized files.
- Copy allowed output to controlled evidence store and hash each file.
- Treat all content as untrusted; never execute it or render unescaped HTML.
- **Quiescent collection boundary:** Current path confinement checks (`resolve_confined_path()`) validate path segments prior to opening/stat'ing a path and are not TOCTOU-proof against concurrent path replacement; staging manager (`UP-024`) and artifact collector (`UP-028`) must only inspect output after guest execution has stopped and the staging root is quiescent, and enforce handle-based safety where required.

## Lifecycle
Start only after preflight / contract validation. Keep per-run lock. Track Sandbox process lifecycle through a tested adapter. On cancellation, request guest stop, wait bounded grace, then terminate / close only through a documented tested mechanism. Record cleanup status. Cleanup only canonical paths under the run root.

## Network policy
Guest networking disabled in MVP. Any future network-enabled profile needs separate security review, domain allowlist, SSRF / private network protections and explicit user confirmation. Stage inputs ahead of execution; do not enable network to download packages.

## Adapter interface
`preflight()`, `prepare(plan)`, `start(prepared)`, `wait(handle, timeout)`, `cancel(handle)`, `collect(handle, output_root)`, `cleanup(handle, staging_root)`. Fake adapter uses same interface and always returns `SIMULATED`.

## Optional UI automation
WinApp CLI may be an optional adapter for guest UI inspect / invoke. It is in public preview; detect capabilities and never make core pass/fail depend on unavailable preview behavior. Initial MVP uses guest scripts / command-line checks.
