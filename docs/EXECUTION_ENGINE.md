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

## Assertion completeness
When an `ExecutionPlan` is attached to a run, finalization (`COLLECTING_EVIDENCE`) reconciles supplied `AssertionResult` records against the complete authoritative set of `ExecutionPlan.assertions` matched by `assertion_id`:
- Results belonging to another `run_id`, duplicate result `id` or `assertion_id` entries, unknown `assertion_id` entries absent from the plan, and `required` flag mismatches against the plan are rejected with structured validation errors without mutating run state, transition history, or emitted events.
- Every required planned assertion must produce a result. Missing required assertions are materialized explicitly as `ERROR` and resolve the run to `INFRASTRUCTURE_ERROR` / `ERROR` (never `PASS`), with missing assertion IDs surfaced in `error_summary`, normalized assertion evidence, and `RunSummary`.
- Missing optional planned assertions are materialized explicitly as `SKIPPED` so optional checks remain visible in normalized assertion results and `RunSummary` counts.
- Empty assertion sets never produce `PASS`; `SIMULATED` runs never produce `PASS`; runs finalized without a plan preserve central R-07 safety rules.

## History and event reconstruction
When reconstructing a `RunStateMachine` from persisted state:
- Supplied `history` must be non-empty, rooted at `CREATED` (`sequence=1`, `from_status=None`, `occurred_at == TestRun.started_at`), have contiguous sequence numbers, form a continuous `from_status` → `to_status` chain where every step is legal under `LEGAL_TRANSITIONS`, `execution_mode`, and any attached `ExecutionPlan`, keep monotonically non-decreasing UTC timestamps, contain no transitions past a terminal state, and agree exactly with `TestRun.status`, `TestRun.verdict`, `TestRun.error_code`, and terminal `TestRun.finished_at`.
- When `history` is supplied and `events` is omitted, one deterministic `RunEvent` is reconstructed for every history record preserving sequence, UTC timestamp, deterministic ID (`evt_{run_id}_{sequence:04d}`), event type, and canonical payload.
- When `events` is supplied, `history` must also be supplied, and every event must match its corresponding history record one-to-one in `run_id`, contiguous `sequence`, deterministic event `id` (`evt_{run_id}_{sequence:04d}`), UTC timestamp, derived `event_type`, and complete canonical payload—verified recursively across nested JSON mappings and sequences for `status`, `execution_mode`, `from_status`, `verdict`, `reason`, `error_code`, `checkpoint`, and `metadata`, rejecting missing present fields as well as unexpected fields without mutating or rewriting supplied events.
- All history and event validation runs atomically before constructing the `RunStateMachine` instance.
- When reconstructing a non-`CREATED` `TestRun` snapshot with `history=None`, `RunStateMachine` records an explicit `SNAPSHOT_CHECKPOINT` (`has_complete_history=False`, `is_checkpoint=True`, event type `run.checkpoint_reconstructed`) rather than fabricating an audit trail or emitting a false `run.completed` event.
