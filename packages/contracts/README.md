# UpgradeProof Contracts (`packages/contracts`)

Versioned JSON Schema definitions, canonical examples, and positive/negative validation fixtures for `upgradeproof.json`.

## Contents

- `upgradeproof.contract.v1.schema.json`: JSON Schema Draft 2020-12 definition for contract `schema_version = 1`.
- `examples/`: Valid example contracts including the specification illustration (`docs-illustrative.v1.contract.json`) and M0 sample target (`sample-notes.v1.contract.json`).
- `fixtures/valid/` & `fixtures/invalid/`: Conformance test fixtures covering positive cases and security/schema rejection cases.
- `tests/test_contract_schema_v1.py`: Automated `pytest` verification against `jsonschema` (`Draft202012Validator`).

## Running validation tests

```powershell
pytest packages/contracts -v
```
