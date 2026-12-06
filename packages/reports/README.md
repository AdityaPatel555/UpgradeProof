# UpgradeProof Reports (`packages/reports`)

Versioned JSON Schema definitions and golden conformance fixtures for UpgradeProof test reports.

## Contents

- `upgradeproof.report.v1.schema.json`: JSON Schema Draft 2020-12 definition for `report_schema_version = 1`.
- `fixtures/valid/`: Canonical valid golden fixtures covering `PASSED`, `FAILED`, `BLOCKED`, `INFRASTRUCTURE_ERROR`, `TIMED_OUT`, `CANCELLED`, and `SIMULATED` terminal runs.
- `fixtures/invalid/`: Negative golden fixtures covering schema, enum, path-safety, identity, status/verdict, simulation-boundary, and strict unknown-property rejections.

## Running conformance tests

```powershell
python -m pytest packages/python-engine/tests/test_report_schema_v1.py -v
```
