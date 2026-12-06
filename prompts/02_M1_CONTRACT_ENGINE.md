# Antigravity sub-prompt: M1 contract and engine core

Read `docs/CONTRACT_SPEC.md`, `docs/IPC_PROTOCOL.md`, `docs/EXECUTION_ENGINE.md`, `docs/REPORT_SCHEMA.md` and `docs/TEST_STRATEGY.md`.

Implement the engine without real Sandbox execution first:
1. Create contract JSON Schema v1 and valid / invalid fixtures.
2. Implement Python contract loader and semantic validator.
3. Implement canonical relative-path validation; reject absolute, traversal, UNC, NT device, ADS and reparse escapes.
4. Implement typed domain models, deterministic run plan and legal run state machine.
5. Add file and JSON assertions, including stable-key record preservation.
6. Add canonical versioned JSON report model / serializer.
7. Add fake Sandbox adapter for tests, with every output marked `SIMULATED`.

Do not start UI implementation. Do not invoke any target command on host. Add negative tests and run targeted suite. Use separate issue-sized commits; don't combine the whole milestone into one giant commit. Update public docs and backlog.
