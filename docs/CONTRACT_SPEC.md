# UpgradeProof Contract Specification (Proposal v1)

This contract defines application-specific continuity requirements and guest actions. It is a proposal; implement a JSON Schema and conformance tests before accepting it as stable.

## 1. Principles
- Explicit `schema_version`; reject unsupported major versions.
- Stable project / assertion IDs.
- Paths are relative to project staging root only.
- Commands are structured `executable` + `args[]`, never shell strings.
- Contract commands execute only in guest.
- Environment values are allowlisted; sensitive values redacted.
- Bounded timeout and explicit expected exit codes per step.
- Required / optional assertions explicit.
- Contract cannot enable network or add arbitrary host mappings.

## 2. Illustrative contract

```json
{
  "schema_version": 1,
  "project": {
    "id": "sample-notes",
    "name": "Sample Notes",
    "application_id": "com.example.samplenotes"
  },
  "platform": {"os": "windows", "architecture": "x64"},
  "upgrade": {
    "from": {"version": "1.0.0", "artifact": "artifacts/sample-1.0.0-setup.exe", "adapter": "tauri-nsis"},
    "to": {"version": "2.0.0", "artifact": "artifacts/sample-2.0.0-setup.exe", "adapter": "tauri-nsis"}
  },
  "guest": {"network": "disabled", "timeout_seconds": 1800, "memory_mb": 4096},
  "steps": {
    "install_previous": {
      "executable": "powershell.exe",
      "args": ["-NoProfile", "-NonInteractive", "-File", "scripts/install-previous.ps1"],
      "timeout_seconds": 300,
      "expected_exit_codes": [0]
    },
    "seed_fixtures": {
      "executable": "powershell.exe",
      "args": ["-NoProfile", "-NonInteractive", "-File", "scripts/seed-fixtures.ps1"],
      "timeout_seconds": 180,
      "expected_exit_codes": [0]
    },
    "capture_baseline": {
      "executable": "powershell.exe",
      "args": ["-NoProfile", "-NonInteractive", "-File", "scripts/capture-state.ps1", "-Phase", "before"],
      "timeout_seconds": 120,
      "expected_exit_codes": [0]
    },
    "upgrade": {
      "executable": "powershell.exe",
      "args": ["-NoProfile", "-NonInteractive", "-File", "scripts/install-target.ps1"],
      "timeout_seconds": 600,
      "expected_exit_codes": [0, 3010]
    },
    "verify": {
      "executable": "powershell.exe",
      "args": ["-NoProfile", "-NonInteractive", "-File", "scripts/verify-state.ps1"],
      "timeout_seconds": 180,
      "expected_exit_codes": [0]
    }
  },
  "assertions": [
    {
      "id": "records-preserved",
      "type": "json_record_set_preserved",
      "required": true,
      "input": "state/after.json",
      "baseline": "state/before.json",
      "record_collection_path": "$.records",
      "identity_key": "id",
      "preserve_fields": ["title", "body", "created_at"]
    },
    {
      "id": "schema-version-updated",
      "type": "json_path_equals",
      "required": true,
      "input": "state/after.json",
      "json_path": "$.schema_version",
      "expected": 2
    }
  ]
}
```

Illustrative only: final schema must define types, allowed values, bounds and exact execution semantics.

## 3. Path policy
- References resolve only inside project root or generated run staging.
- Reject absolute paths, `..`, UNC, drive prefixes, NT device paths, alternate data stream syntax and symlink / reparse escapes.
- Resolve canonical paths after symlink evaluation; don't rely on string-prefix checks.
- Store SHA-256, size and source relative path in run manifest.

## 4. Command model
Each step has executable, argv array, optional guest working directory, bounded timeout, expected exit codes, optional allowlisted environment, and output capture flags. No shell=true. No host execution. Contract cannot choose arbitrary host mappings or change guest security policy.

## 5. Initial assertion types

**File:** `file_exists`, `file_not_exists`, `file_sha256_equals`, `file_size_within`.

**JSON:** `json_path_equals`, `json_path_exists`, `json_array_count_equals`, `json_record_set_preserved`, `json_field_transformed` (explicitly declared; never inferred).

**Process / command:** `command_exit_code`, `process_launches`; more process-lifecycle checks later.

**SQLite after JSON slice:** `sqlite_integrity_check`, `sqlite_foreign_key_check`, `sqlite_scalar_equals`, `sqlite_row_count_equals`, `sqlite_rows_preserved`.

SQLite checks must use read-only access where possible, enable `query_only`, cap result rows / duration, reject mutation statements and restrict DB path to guest-declared scope.

## 6. Assertion statuses
- `PASS`: condition verified.
- `FAIL`: condition contradicts expectation.
- `SKIPPED`: explicitly optional / conditional check not run.
- `BLOCKED`: policy / prerequisite prevented execution.
- `ERROR`: checker or input failed unexpectedly; not necessarily an app defect.

Run statuses: `PASSED`, `FAILED`, `BLOCKED`, `INFRASTRUCTURE_ERROR`, `CANCELLED`, `TIMED_OUT`, `SIMULATED`.

PASS requires all required assertions to pass and all required phases to complete. SIMULATED is never equivalent to real Sandbox PASS.

## 7. Compatibility
- Major schema changes increment `schema_version`.
- Minor additions need defaults and must not reinterpret existing fields.
- Unknown assertion types fail before execution.
- Persist immutable contract snapshot and SHA-256 for each run.
