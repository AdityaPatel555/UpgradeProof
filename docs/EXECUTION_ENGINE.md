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

## File assertion evaluation and staging boundary
`upgradeproof.assertions` (`FileAssertionAdapter` / `evaluate_file_assertion`) evaluates the four v1 file assertions (`file_exists`, `file_not_exists`, `file_sha256_equals`, `file_size_within`) against a confined staging root and returns `AssertionResult` domain objects preserving `PASS`, `FAIL`, `BLOCKED`, and `ERROR` distinctions:
- **Safety & hygiene:** Validates every relative path with `validate_relative_path()` and `resolve_confined_path()` without following symlinks, NTFS junctions, or reparse points; rejects traversal, absolute/UNC/device/ADS paths, and reparse escapes as `BLOCKED`; distinguishes missing/non-regular targets (`FAIL`) from unexpected I/O, parameter, or staging-root failures (`ERROR`); streams `file_sha256_equals` reads in bounded binary chunks normalized via `normalize_sha256()`; emits deterministic result IDs and bounded messages free of host paths, usernames, or environment details; never executes files or invents `evidence_ids`; and explicitly rejects unsupported assertion types (`UnsupportedAssertionTypeError`).
- **Architectural limitation (quiescent staging / TOCTOU boundary):** `resolve_confined_path()` inspects path components before returning a `Path` and does not provide a race-free, handle-based guarantee against concurrent path replacement. File assertion evaluation therefore assumes a host-controlled, quiescent staging root where the guest is no longer running or writing. Future staging-manager (`UP-024`) and artifact-collector (`UP-028`) implementations must enforce guest termination/quiescence and handle-safe boundaries rather than relying on pre-check path resolution against live guest writes.

## JSON assertion evaluation and JSONPath semantics
`upgradeproof.assertions.json` (`JsonAssertionAdapter` / `evaluate_json_assertion`) evaluates the four v1 JSON assertions (`json_path_exists`, `json_path_equals`, `json_array_count_equals`, `json_record_set_preserved`) against the same host-controlled, quiescent staging root boundary using shared primitives from `upgradeproof.assertions.base`:
- **Bounded input & strict parsing:** Enforces a configurable conservative default input size limit (`DEFAULT_MAX_JSON_BYTES = 4,194,304` bytes / 4 MiB) per file via `lstat`/`fstat` checks and bounded chunked binary reads before UTF-8 decoding or JSON parsing (`BLOCKED` with `JSON_SIZE_LIMIT_EXCEEDED` when exceeded). Decodes strict UTF-8 (rejecting BOM and invalid sequences) and parses JSON strictly with Python's standard `json` module—rejecting malformed JSON, `NaN`/`Infinity`/`-Infinity`, non-finite float overflow (`1e1000`), excessive nesting, and duplicate object keys as structured `ERROR` results without exposing host paths. Missing files, missing parent directories, regular-file parents, directories, and special filesystem objects resolve to `FAIL`; unsafe paths, symlinks, NTFS junctions, and reparse escapes resolve to `BLOCKED`; OS read/stat failures and invalid assertion parameters resolve to `ERROR`; unsupported assertion types raise `UnsupportedAssertionTypeError`.
- **Quiescent-staging & TOCTOU boundary:** Both single-input and two-file (`baseline` + `input`) JSON assertions resolve confined paths via `resolve_confined_assertion_path()`, which validates path segments prior to opening and does not guarantee race-free, handle-pinned immunity against concurrent path replacement. Evaluation must therefore run only against a host-controlled, quiescent staging root after guest writes have terminated (tracked for `UP-024` / `UP-028`).
- **v1 JSONPath grammar & evaluation (`parse_json_path` / `evaluate_json_path`):** Deterministic parser/evaluator (no `eval` or arbitrary expressions) supporting only `^\$(?:\.[A-Za-z0-9_-]+|\[[0-9]+\]|\[\*\])*$` up to 256 characters: `$` selects the root value (object, array, scalar, or `null`), `.property` selects an object property, `[integer]` selects a zero-based array element, and `[*]` selects array elements in index order. Missing properties, out-of-bounds indexes, empty arrays, and incompatible container traversals (such as `.property` on arrays/scalars or `[index]`/`[*]` on objects/scalars) produce no match; resolved JSON `null` still counts as an existing match.
- **Single-input assertion rules & deep JSON equality (`json_values_equal`):**
  - `json_path_exists`: `PASS` when one or more values resolve (including `null`); `FAIL` when zero values resolve.
  - `json_path_equals`: `PASS` when one or more values resolve and every resolved value satisfies deep JSON equality (objects compared key-order insensitively, arrays compared strictly in order, strings and `null` compared strictly, booleans never equal to numbers so `true != 1` and `false != 0`, and integers/finite floats compared by exact mathematical value so `1 == 1.0` and `0 == -0.0` while `9007199254740993 != 9007199254740992.0`); `FAIL` when no values resolve or any matched value differs.
  - `json_array_count_equals`: validates `expected_count` as a strict non-negative integer (rejecting booleans), and yields `PASS` when one or more values resolve, every resolved value is an array, and every resolved array has exact length `expected_count`; `FAIL` when no values resolve, any resolved value is non-array, or any array length differs.
- **Two-file record preservation (`json_record_set_preserved`):**
  - **Parameters & independent two-file safety:** Requires `input` (post-upgrade JSON), `baseline` (pre-upgrade JSON), `record_collection_path` (v1 JSONPath), `identity_key` (non-empty property name), and `preserve_fields` (non-empty unique list of direct object property names; empty arrays or duplicates fail validation as `ERROR`). Both `baseline` and `input` are validated independently against path confinement, symlink/reparse bans, `DEFAULT_MAX_JSON_BYTES` per file, and strict UTF-8/JSON parsing without modifying either file; identical normalized `baseline` and `input` paths are rejected as `ERROR` to prevent self-comparison.
  - **v1 single-collection resolution rule:** For both `baseline` and `input`, `record_collection_path` must resolve to **exactly one** value and that value must be an array (an empty array `[]` is valid). Zero matches or a non-array match resolves to `FAIL`; more than one resolved match (`len(matches) > 1`) is ambiguous and resolves to `ERROR` (`AmbiguousRecordCollection`)—multiple arrays are never silently flattened.
  - **Accepted identity types & uniqueness:** Every element in both collections must be a JSON object (`FAIL` otherwise). `identity_key` accepts only non-empty JSON strings and integers (non-boolean), preserving strict type distinctions (`"42" != 42`, `true != 1`); `null`, booleans, floats, arrays, objects, empty strings, and missing `identity_key` properties resolve to `FAIL`. Duplicate identifiers in either collection are recorded without silent dictionary overwriting and resolve to `FAIL`.
  - **Record-set & preserved-field equality:** `PASS` requires empty missing-ID, added-ID, duplicate-ID, non-object, and invalid-ID sets (unexpected added records are failures, and array order differences alone do not fail), AND for every identity present uniquely in both collections, every property in `preserve_fields` (evaluated as a direct object property rather than a nested JSONPath; `identity_key` itself may also be listed) must be present in both records (JSON `null` present differs from a missing property) and satisfy `json_values_equal()`.
- **Bounded diagnostics:** `AssertionResult.observed` records match/record counts, bounded count arrays, and sanitized bounded diagnostic previews rather than copying full JSON documents into results. For `json_record_set_preserved`, `observed` reports baseline/input record, unique-identity, missing, added, duplicate, non-object, invalid-identity, missing-field, and mismatch counts alongside up to `MAX_RECORD_DIAGNOSTIC_EXAMPLES` (`5`) sanitized examples per failure category with explicit `*_truncated` boolean indicators.
