# Execution Engine Specification

## Purpose
Convert a validated continuity contract into a deterministic run plan, supervise each phase through host adapter and evaluate resulting evidence.

## Phases
`PREFLIGHT` → `VALIDATE_INPUTS` → `STAGE_INPUTS` → `START_SANDBOX` → `GUEST_BOOTSTRAP` → `INSTALL_PREVIOUS` → `SEED_FIXTURES` → `CAPTURE_BASELINE` → `INSTALL_TARGET` → `VERIFY_POST_UPGRADE` → `COLLECT_EVIDENCE` → `GENERATE_REPORT` → `CLEANUP`.

Every phase has timestamps and a typed outcome. Dependencies are explicit.

## Plan model
Contains run ID, contract hash, artifact hashes, normalized guest actions with structured argv, fixture / assertion IDs, timeout / resource policy, output manifest schema, sandbox profile ID and cleanup policy. Plan generation must not execute target code.

## Result classification
- `FAILED`: enough execution completed to identify an app-level assertion / step failure.
- `BLOCKED`: policy or prerequisite prevents execution before app behavior can be evaluated.
- `INFRASTRUCTURE_ERROR`: Sandbox, controller, guest bootstrap or evidence transfer makes result unreliable.
- `TIMED_OUT`: global or step timeout.
- `CANCELLED`: user requested cancellation.
- `PASSED`: all required work completed and all required assertions passed.
- `SIMULATED`: fake adapter; never equivalent to real Sandbox PASS.

Do not infer installer success from one generic exit code. Contract / adapter declares accepted exit codes and handling for reboot-required results.

## Determinism
Persist contract / artifact hashes, fixture seed, adapter and engine versions, host metadata and run manifest. Use fixed fixture seed, stable assertion IDs and sorted canonical output where order is not meaningful. Record nondeterministic facts such as OS build, locale and timing.

## Limits
Global run timeout, per-step timeout, stdout / stderr bytes, artifact count / total bytes, guest memory cap where supported, host staging quota and cleanup deadline. If a limit cannot be enforced, report that; do not imply otherwise.

## Retry
Do not retry a failed installer / migration automatically. A user rerun gets a new isolated guest and immutable run record.
