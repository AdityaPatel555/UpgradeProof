# Test Report Schema

## Principles
- JSON is canonical machine-readable result.
- Every report is versioned.
- Run result is immutable after terminal state.
- HTML is a safe rendering of canonical JSON, not a second source of truth.
- Preserve PASS / FAIL / BLOCKED / SKIPPED / ERROR / SIMULATED distinctions.

## Proposed envelope

```json
{
  "report_schema_version": 1,
  "run": {
    "id": "run_...",
    "status": "FAILED",
    "started_at": "2026-01-01T10:00:00Z",
    "finished_at": "2026-01-01T10:05:00Z",
    "duration_ms": 300000
  },
  "project": {"id": "sample", "name": "Sample App", "application_id": "com.example.sample"},
  "upgrade": {
    "from_version": "1.0.0",
    "to_version": "2.0.0",
    "from_artifact_sha256": "sha256:...",
    "to_artifact_sha256": "sha256:..."
  },
  "environment": {
    "host_os": "Windows 11",
    "host_build": "...",
    "sandbox_adapter": "windows-sandbox",
    "sandbox_network": "disabled",
    "engine_version": "0.1.0"
  },
  "contract": {"schema_version": 1, "sha256": "sha256:..."},
  "summary": {"required_passed": 4, "required_failed": 1, "optional_skipped": 0},
  "assertions": [{
    "id": "records-preserved",
    "status": "FAIL",
    "required": true,
    "expected": {"record_count": 120},
    "observed": {"record_count": 117},
    "message": "Three records were not preserved.",
    "evidence": ["artifact_..."]
  }],
  "artifacts": [],
  "limitations": [],
  "integrity": {"manifest_sha256": "sha256:..."}
}
```

## Run status rules
- `PASSED`: all required phases / assertions completed and passed.
- `FAILED`: app-level assertion / step failed with enough evidence.
- `BLOCKED`: prerequisite / policy prevented evaluation.
- `INFRASTRUCTURE_ERROR`: host, Sandbox or evidence transfer invalidated result.
- `TIMED_OUT`: run or required step timed out.
- `CANCELLED`: user cancellation.
- `SIMULATED`: fake adapter execution; never real Sandbox pass.

When finalizing against an execution plan, missing required planned assertions are recorded explicitly with assertion status `ERROR` (resolving the run to `INFRASTRUCTURE_ERROR`) and missing optional planned assertions are recorded explicitly as `SKIPPED`, ensuring `summary` and `assertions` reflect the full planned assertion set.

## Artifact metadata
Stable ID, run ID, kind, relative path, SHA-256, size, media type, timestamp and trust classification. Guest artifacts remain untrusted until validated; never embed arbitrary binary contents into report.

## HTML safety
Escape every guest-controlled string, restrictive CSP, no remote scripts / resources, logs as text, safe file names, no auto-open links, no environment dumps or credentials.
