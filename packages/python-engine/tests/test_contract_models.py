"""Unit tests for typed contract domain models."""

from __future__ import annotations

import json
from pathlib import Path

from upgradeproof.contracts.models import (
    AssertionType,
    ContractV1,
    GuestNetworkPolicy,
    InstallerAdapter,
    PlatformOS,
    StepName,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_contract_v1_from_dict_builds_frozen_typed_models() -> None:
    sample_path = (
        REPO_ROOT / "packages" / "contracts" / "examples" / "sample-notes.v1.contract.json"
    )
    raw = json.loads(sample_path.read_text(encoding="utf-8"))

    contract = ContractV1.from_dict(raw)

    assert contract.schema_version == 1
    assert contract.project.application_id == "com.upgradeproof.samplenotes"
    assert contract.platform.os is PlatformOS.WINDOWS
    assert contract.upgrade.from_release.adapter is InstallerAdapter.TAURI_NSIS
    assert contract.guest.network is GuestNetworkPolicy.DISABLED
    assert contract.fixtures is not None
    assert contract.fixtures.seed == 42
    assert StepName.SEED_FIXTURES in contract.steps.declared_step_names()
    assert contract.assertions[0].type is AssertionType.JSON_PATH_EQUALS
    assert contract.assertions[2].params["identity_key"] == "id"
