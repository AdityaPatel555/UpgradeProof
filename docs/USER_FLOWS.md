# User Flows

## 1. First launch / preflight
1. Launch UpgradeProof.
2. Check engine handshake and local storage.
3. Run read-only host preflight: Windows version / edition, virtualization, Sandbox, disk space, PowerShell and tools.
4. Display READY / DEGRADED / BLOCKED with remediation.
5. Do not run installers during preflight.
Acceptance: repeatable, read-only and no secret exposure.

## 2. Create project
1. Select New Project.
2. Enter name and stable application ID.
3. Select project root.
4. Create project record and starter contract.
5. Edit JSON externally or through later contract editor.
Acceptance: normalized paths; do not take over unrelated non-empty folders silently.

## 3. Configure release pair
1. Select previous artifact.
2. Select target artifact.
3. Record version, size, SHA-256 and adapter.
4. Configure explicit install / upgrade operations and allowed exit codes.
5. Verify artifact exists and hash matches.
Acceptance: changed artifact hash requires revalidation.

## 4. Run upgrade test
1. Validate contract, paths, commands, limits and artifact hashes.
2. Rust creates unique run staging and `.wsb`.
3. Start Windows Sandbox with networking disabled.
4. Guest bootstrap validates manifest and hashes.
5. Guest installs previous release, seeds fixtures and captures baseline.
6. Guest executes target upgrade and post-upgrade assertions.
7. Guest writes bounded results to dedicated output mapping.
8. Host validates / imports guest output as untrusted.
9. Engine creates report and persists results.
10. Sandbox closes; temporary folders cleaned per retention policy.
Acceptance: persist each phase; cancellation / timeout terminal; cleanup attempted.

## 5. Inspect failure
Show assertion ID, expected / observed value, severity, evidence, sanitized logs and state diff. Export JSON / HTML. UI must not invent verdicts.

## 6. Rerun
A rerun creates a new run ID and immutable manifest; old results remain immutable.

## 7. Blocked environment
If Sandbox unavailable, mark BLOCKED and explain prerequisite. Never run target commands locally. Fake adapter is explicitly SIMULATED.
