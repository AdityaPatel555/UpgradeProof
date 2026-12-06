"""Schema discovery and loading for UpgradeProof contract definitions."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

SUPPORTED_CONTRACT_SCHEMA_VERSION = 1


def default_contract_v1_schema_path() -> Path:
    """Resolves `packages/contracts/upgradeproof.contract.v1.schema.json` in the workspace."""
    # .../packages/python-engine/src/upgradeproof/contracts/schema_loader.py
    packages_dir = Path(__file__).resolve().parents[4]
    return packages_dir / "contracts" / "upgradeproof.contract.v1.schema.json"


@lru_cache(maxsize=4)
def load_contract_v1_schema(schema_path: Path | None = None) -> dict[str, Any]:
    """Loads and checks the Contract JSON Schema v1 definition."""
    target = schema_path or default_contract_v1_schema_path()
    schema = json.loads(target.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return schema
