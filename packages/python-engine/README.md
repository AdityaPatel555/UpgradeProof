# UpgradeProof Python Engine (`packages/python-engine`)

Python 3.13+ domain logic for contract validation, deterministic test planning, safe path validation, continuity assertions, and versioned reporting.

## Dependency review

- Standard library first (`dataclasses`, `enum`, `json`, `hashlib`, `pathlib`, `ntpath`, `os`, `stat`).
- `jsonschema>=4.26,<5` (MIT license): official Draft 2020-12 JSON Schema validator used for strict contract conformance checks (`docs/COMPONENT_DESIGN.md`).
- `pytest>=9.0,<10` (MIT license): test runner for unit, contract, and security tests.

## Running tests

```powershell
python -m pytest packages/python-engine -v
```
