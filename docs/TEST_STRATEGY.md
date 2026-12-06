# Test Strategy

## Test pyramid

### Unit tests
- Contract schema / semantic validation.
- Path / argv validation.
- Run-state transitions.
- Fixture determinism.
- Assertion adapters and result classification.
- Report serialization / HTML escaping.
- SQLite repository / migrations.
- IPC envelope parsing and message-size limits.

### Component tests
- Python dispatcher with fake adapters.
- Rust supervisor with fake child process.
- `.wsb` generation and security policy assertions.
- Artifact collector with malicious manifests / paths.
- UI rendering from persisted run records.

### Integration tests
- Rust host ↔ Python handshake.
- Contract → plan → fake guest → assertions → report.
- Crash / cancellation / timeout.
- Persistence across engine restart.

### Real E2E (supported Windows host only)
1. Build sample v1 and v2 NSIS installers.
2. Install v1 inside guest.
3. Seed synthetic fixtures.
4. Capture baseline.
5. Upgrade to v2.
6. Run assertions.
7. Collect evidence.
8. Repeat with broken and corrected migrations.

## Test labels
`unit`, `contract`, `security`, `integration`, `e2e-windows-sandbox`, `simulated`. Simulated tests must never be mixed with real Sandbox E2E.

## Security test cases
- Reject traversal, absolute, UNC, device and ADS paths.
- Reject symlink / reparse escapes.
- Preserve shell metacharacters as separate argv values.
- Verify generated WSB networking is disabled.
- Prove target command isn't invoked on host.
- Enforce output quotas and timeouts.
- Reject malformed / oversized IPC messages.
- Escape guest-controlled HTML.
- Reject guest output traversal / archive traversal.
- Missing Sandbox produces BLOCKED.

## Sample fixture cases
Normal dataset, empty dataset, bounded large dataset, Unicode / emoji, duplicate-looking names with distinct IDs, nullable fields, linked records, dropped-record migration (must fail), unexpected field mutation (must fail) and explicit supported transform (must pass).

## Determinism
Fixed fixture seed, frozen timestamps where practical, stable sorting, no live network calls, hashes for artifacts / contract, record host OS / build.

## Quality rules
- Test real behavior, not only mock calls.
- Negative tests for all boundary parsers.
- Never mark unexecuted E2E as passed.
- Quarantine flaky UI tests with an issue; don't silently retry until green.
- Add regression test for each reproducible defect where practical.
