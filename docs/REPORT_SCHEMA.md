# Test Report Schema v1

## 1. Schema location and version
- **Canonical schema:** [`packages/reports/upgradeproof.report.v1.schema.json`](../packages/reports/upgradeproof.report.v1.schema.json)
- **JSON Schema dialect:** Draft 2020-12 (`https://json-schema.org/draft/2020-12/schema`)
- **Supported `report_schema_version`:** `1` (integer constant; unsupported versions must be rejected).

## 2. Principles
- JSON is the canonical machine-readable report representation.
- Every report is explicitly versioned (`report_schema_version = 1`).
- Reports represent **completed (terminal)** runs; run results are immutable once terminal.
- HTML reports (UP-042) are a safe rendering of canonical JSON, never a second source of truth.
- Terminal `RunLifecycleStatus`, `TestVerdict`, `ExecutionMode`, `AssertionStatus`, and `ArtifactTrustStatus` distinctions are preserved explicitly.
- All structural objects set `additionalProperties: false` to reject unexpected fields, secrets, arbitrary environment dumps, personal host paths, and embedded binary artifact payloads.

## 3. Canonical v1 envelope example

```json
{
  "report_schema_version": 1,
  "run": {
    "id": "run_01JFAIL00002",
    "status": "FAILED",
    "verdict": "FAIL",
    "execution_mode": "windows-sandbox",
    "started_at": "2026-01-02T14:00:00Z",
    "finished_at": "2026-01-02T14:04:12.500Z",
    "duration_ms": 252500,
    "error_code": "CONTINUITY_ASSERTION_FAILED",
    "error_summary": "1 required assertion(s) failed."
  },
  "project": {
    "id": "sample-notes-m0",
    "name": "Sample Notes",
    "application_id": "com.upgradeproof.samplenotes"
  },
  "upgrade": {
    "from_version": "1.0.0",
    "to_version": "2.0.0",
    "from_artifact_sha256": "sha256:5a9cda563304131695cadd29ae14ac8e4579ec80da9ac84cefa07bd54a08d550",
    "to_artifact_sha256": "sha256:8de97d6682883ef3b6318878f83be966dfa45d48bc0b22c1a8f89ba6fc6eaefb",
    "from_installer_adapter": "tauri-nsis",
    "to_installer_adapter": "tauri-nsis"
  },
  "environment": {
    "host_os": "Windows 11 Pro",
    "host_build": "10.0.26300",
    "sandbox_adapter": "windows-sandbox",
    "sandbox_network": "disabled",
    "engine_version": "0.1.0"
  },
  "contract": {
    "schema_version": 1,
    "sha256": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
  },
  "summary": {
    "total_assertions": 2,
    "required_passed": 1,
    "required_failed": 1,
    "required_blocked": 0,
    "required_error": 0,
    "required_skipped": 0,
    "optional_passed": 0,
    "optional_failed": 0,
    "optional_blocked": 0,
    "optional_error": 0,
    "optional_skipped": 0
  },
  "assertions": [
    {
      "id": "asr_schema_version_updated_a1b2c3d4",
      "assertion_id": "schema-version-updated",
      "status": "PASS",
      "required": true,
      "expected": 2,
      "observed": 2,
      "message": "JSON path '$.schema_version' in 'state/after.json' matched expected value.",
      "evidence_ids": [
        "art_state_after"
      ],
      "duration_ms": 5
    },
    {
      "id": "asr_records_preserved_e5f6a7b8",
      "assertion_id": "records-preserved",
      "status": "FAIL",
      "required": true,
      "expected": {
        "record_count": 24
      },
      "observed": {
        "record_count": 23
      },
      "message": "Record set preservation failed: 1 missing.",
      "evidence_ids": [
        "art_state_before",
        "art_state_after"
      ],
      "duration_ms": 23
    }
  ],
  "artifacts": [
    {
      "id": "art_state_before",
      "run_id": "run_01JFAIL00002",
      "kind": "state_snapshot",
      "relative_path": "evidence/state/before.json",
      "sha256": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
      "size_bytes": 4096,
      "media_type": "application/json",
      "trusted_status": "validated",
      "created_at": "2026-01-02T14:01:40Z"
    },
    {
      "id": "art_state_after",
      "run_id": "run_01JFAIL00002",
      "kind": "state_snapshot",
      "relative_path": "evidence/state/after.json",
      "sha256": "sha256:5555555555555555555555555555555555555555555555555555555555555555",
      "size_bytes": 4352,
      "media_type": "application/json",
      "trusted_status": "validated",
      "created_at": "2026-01-02T14:03:50Z"
    }
  ],
  "limitations": [
    "Guest networking remained disabled during execution."
  ],
  "integrity": {
    "manifest_sha256": "sha256:7777777777777777777777777777777777777777777777777777777777777777"
  }
}
```

## 4. Envelope structure, required/optional fields, and nullability

All 11 top-level sections are **required**: `report_schema_version`, `run`, `project`, `upgrade`, `environment`, `contract`, `summary`, `assertions`, `artifacts`, `limitations`, and `integrity`.

All SHA-256 fields use canonical lowercase domain normalization: `sha256:<64-lowercase-hex>` (71 characters total). All timestamps use RFC 3339 `date-time` format with explicit timezone offset (canonical UTC `Z`). All identifiers align with `upgradeproof.domain.models.validate_identifier()` (2–64 `[A-Za-z0-9._-]` chars starting with alphanumeric, no `..`, no control characters).

### `run`
Aligned with `TestRun` and `RunLifecycleStatus` (`packages/python-engine/src/upgradeproof/domain/`):
- **Required, non-null:** `id`, `status` (terminal `RunLifecycleStatus`), `verdict` (`TestVerdict`), `execution_mode` (`ExecutionMode`), `started_at`, `finished_at`, `duration_ms` (`integer >= 0`).
- **Optional and nullable:** `error_code` (printable non-empty string up to 64 chars, or `null`), `error_summary` (printable non-empty string up to 2048 chars, or `null`). Both may be omitted or explicitly `null` when no error applies (for example on `PASSED` or `SIMULATED` runs).

### `project`
Aligned with `Project`:
- **Required, non-null:** `id`, `name` (1–256 printable chars), `application_id` (3–128 chars matching `validate_application_id()`).
- **Security exclusion:** `project_root` (host filesystem path) and local timestamps are intentionally omitted and rejected by `additionalProperties: false` to keep reports portable and free of personal paths.

### `upgrade`
Aligned with `Release` and `ReleasePair`:
- **Required, non-null:** `from_version`, `to_version`, `from_artifact_sha256`, `to_artifact_sha256`, `from_installer_adapter` (`tauri-nsis`), `to_installer_adapter` (`tauri-nsis`).

### `environment`
Tracks bounded execution environment metadata without secrets, credentials, arbitrary environment variable dumps, or personal profile paths:
- **Required, non-null:** `engine_version` (`version` string, e.g. `"0.1.0"`).
- **Optional and nullable (unavailable-environment behavior):** `host_os` (1–128 chars or `null`), `host_build` (1–128 chars or `null`), `sandbox_adapter` (identifier or `null`), `sandbox_network` (`"disabled"` or `null`).
- **Unavailable metadata rule:** Implementations must **never** fabricate machine metadata (such as synthetic Windows build numbers or guessed OS strings) when unavailable. Unavailable optional `environment` fields must be omitted or set explicitly to `null` (recommended for canonical machine output so absence is explicit). When `run.execution_mode` is `"simulated"`, `environment.sandbox_adapter` must not claim `"windows-sandbox"`.

### `contract`
Aligned with `ContractSnapshot` without embedding raw contract source:
- **Required, non-null:** `schema_version` (`integer >= 1`), `sha256` (canonical `sha256:<hex>`).

### `summary`
Aligned with `RunSummary` — all 11 fields are **required, non-null strict non-negative integers (`>= 0`)**:
`total_assertions`, `required_passed`, `required_failed`, `required_blocked`, `required_error`, `required_skipped`, `optional_passed`, `optional_failed`, `optional_blocked`, `optional_error`, `optional_skipped`.

### `assertions`
Array of up to 1024 items (may be empty `[]` for non-`PASSED` early-termination runs such as `BLOCKED`, `INFRASTRUCTURE_ERROR`, `TIMED_OUT`, or `CANCELLED`). Each item aligns with `AssertionResult`:
- **Required:**
  - `id`: unique `AssertionResult` identifier.
  - `assertion_id`: contract assertion identifier (both identities preserved).
  - `status`: `PASS`, `FAIL`, `SKIPPED`, `BLOCKED`, or `ERROR`.
  - `required`: strict `boolean`.
  - `expected`: **arbitrary valid JSON value** (object, array, string, finite number, boolean, or `null`).
  - `observed`: **arbitrary valid JSON value** (object, array, string, finite number, boolean, or `null`).
  - `message`: bounded human-readable text (1–2048 printable chars).
  - `evidence_ids`: array of up to 128 unique artifact identifiers (`[]` when none).
- **Optional and nullable:** `duration_ms` (`integer >= 0` or `null`; may be omitted or `null` when not measured, such as synthesized missing-assertion records).

### `artifacts`
Array of up to 1024 items (`[]` when none). Each item aligns with `ArtifactRecord`:
- **Required, non-null:** `id`, `run_id`, `kind`, `relative_path`, `sha256`, `size_bytes` (`integer >= 0`), `media_type`, `trusted_status`, `created_at`.
- Binary artifact contents are never embedded in the report JSON.

### `limitations`
Array of up to 64 bounded non-empty printable strings (`1..512` chars each), representing explicit platform, isolation, or verification caveats (for example simulated-adapter execution or disabled guest networking).

### `integrity`
Aligned with `TestRun.manifest_sha256`:
- **Required, nullable:** `manifest_sha256` (canonical `sha256:<hex>` when a run manifest was produced, or `null` when unavailable such as early `BLOCKED`, `TIMED_OUT`, or `CANCELLED` runs).
- No self-referential report hash property is included inside the report JSON itself.

## 5. Status, verdict, and execution-mode distinctions

Reports strictly separate lifecycle state (`run.status`), application continuity outcome (`run.verdict`), and execution backend (`run.execution_mode`):

| Terminal `run.status` | Required `run.verdict` | Allowed `run.execution_mode` | Meaning |
|---|---|---|---|
| `PASSED` | `PASS` | `windows-sandbox` only | All required phases and at least one required assertion completed and passed in real Windows Sandbox. |
| `FAILED` | `FAIL` | `windows-sandbox` or `simulated` | Execution produced sufficient evidence of an app-level continuity failure. |
| `BLOCKED` | `BLOCKED` | `windows-sandbox` or `simulated` | Prerequisite, policy, or security check prevented evaluation. |
| `INFRASTRUCTURE_ERROR` | `ERROR` | `windows-sandbox` or `simulated` | Host, sandbox, bootstrap, evidence transfer, or incomplete required assertion evaluation invalidated the result. |
| `TIMED_OUT` | `ERROR` | `windows-sandbox` or `simulated` | Global or step timeout terminated execution. |
| `CANCELLED` | `CANCELLED` | `windows-sandbox` or `simulated` | User cancellation halted the run. |
| `SIMULATED` | `SIMULATED` | `simulated` only | Fake-adapter simulation; **never** equivalent to a real Windows Sandbox `PASSED` / `PASS`. |

Active lifecycle phases (`CREATED`, `VALIDATING`, `STAGING`, `STARTING_SANDBOX`, `GUEST_BOOTSTRAP`, `INSTALLING_BASELINE`, `SEEDING_FIXTURES`, `CAPTURING_BASELINE`, `UPGRADING`, `VERIFYING`, `COLLECTING_EVIDENCE`) are excluded from reports.

When finalizing against an `ExecutionPlan`, missing required planned assertions are materialized explicitly as `AssertionStatus.ERROR` (resolving the run to `INFRASTRUCTURE_ERROR` / `ERROR`) and missing optional planned assertions are materialized explicitly as `SKIPPED`, ensuring `summary` and `assertions` reflect the full planned assertion set.

## 6. Artifact trust model
- **Kinds (`ArtifactKind`):** `installer`, `state_snapshot`, `log`, `manifest`, `report`, `screenshot`, `database`, `other`.
- **Trust classifications (`ArtifactTrustStatus`):**
  - `untrusted`: collected or staged artifact not yet validated on the host (default for raw guest output).
  - `validated`: passed host path-confinement, size, and integrity checks.
  - `rejected`: failed host validation or security confinement (for example symlink/reparse escape or manifest mismatch) and quarantined/excluded from trust.
- **Path safety (`safe_relative_path`):** Every `artifacts[*].relative_path` must pass lexical relative-path rules aligned with `upgradeproof.security.paths.validate_relative_path()` (1–260 chars; rejects absolute paths, `..` or `.` segments, UNC/NT device paths, drive prefixes, ADS `:`, empty segments, control characters, wildcards/invalid Windows filename characters, trailing dots/whitespace on segments, and reserved Windows device names `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).

## 7. Summary invariants
`summary.total_assertions` must equal the arithmetic sum of all 10 component counts:
```text
total_assertions ==
    required_passed + required_failed + required_blocked + required_error + required_skipped
  + optional_passed + optional_failed + optional_blocked + optional_error + optional_skipped
```
For `run.status = "PASSED"`:
- `assertions` must contain at least one item (`minItems: 1`) and `summary.total_assertions >= 1`.
- `summary.required_passed >= 1`, and `required_failed == required_blocked == required_error == required_skipped == 0`.
- Every assertion with `required = true` must have `status = "PASS"`. Optional assertions (`required = false`) may have any `AssertionStatus` without failing the run.

## 8. Schema limitations for cross-field invariants
JSON Schema Draft 2020-12 enforces structural, type, enum, format, pattern, length, and conditional `if/then` constraints, but **cannot** enforce cross-field arithmetic, ordering, or cross-element referential invariants on its own. Producers and consumers (such as `upgradeproof.domain` models) remain responsible for enforcing:
1. `summary.total_assertions` equals the sum of the 10 component counters.
2. Each `summary.*` counter equals the actual count of matching items in `assertions`.
3. `run.finished_at >= run.started_at`, and `run.duration_ms` matches the elapsed millisecond delta.
4. `upgrade.from_version != upgrade.to_version` (enforced by `ReleasePair`).
5. Uniqueness of `assertions[*].id`, `assertions[*].assertion_id`, and `artifacts[*].id` across array objects.
6. Referential consistency: every ID in `assertions[*].evidence_ids` exists in `artifacts[*].id`, and every `artifacts[*].run_id` matches `run.id`.
7. Format validation (`"format": "date-time"`) requires a validator configured with a `FormatChecker` for calendar validity (for example rejecting `2026-02-30T10:00:00Z`), in addition to the schema's structural timestamp pattern.

## 9. Backward compatibility rules
- Consumers must inspect `report_schema_version` first and fail closed on any unsupported major version.
- Within `report_schema_version = 1`, breaking changes (renaming or removing required properties, changing types, tightening existing required constraints, or altering status/verdict semantics) are forbidden without bumping `report_schema_version` to `2` and introducing a new versioned schema file (`upgradeproof.report.v2.schema.json`).
- New optional fields cannot be added to existing strict objects (`additionalProperties: false`) under `report_schema_version = 1` without updating the v1 schema and golden fixtures; additive schema evolutions that affect strict validators require explicit schema coordination and versioned fixtures.

## 10. HTML rendering safety
When rendering canonical report JSON into HTML (UP-042), renderers must escape every guest- or user-controlled string, apply a restrictive Content Security Policy (no remote scripts, styles, or resources), render logs as plain text, sanitize download filenames, avoid auto-open links, and never expose host environment dumps or credentials.
