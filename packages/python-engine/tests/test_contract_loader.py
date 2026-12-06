"""Unit and boundary tests for the Python contract loader and validator (UP-011)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from upgradeproof.contracts import (
    ContractValidationError,
    load_contract_bytes,
    load_contract_file,
    load_contract_json,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_DIR = REPO_ROOT / "packages" / "contracts"


def _sample_dict() -> dict:
    return json.loads(
        (CONTRACTS_DIR / "examples" / "sample-notes.v1.contract.json").read_text(
            encoding="utf-8"
        )
    )


@pytest.mark.parametrize(
    "contract_path",
    sorted((CONTRACTS_DIR / "examples").glob("*.json"))
    + sorted((CONTRACTS_DIR / "fixtures" / "valid").glob("*.json")),
    ids=lambda p: p.name,
)
def test_loader_accepts_all_valid_examples_and_fixtures(contract_path: Path) -> None:
    loaded = load_contract_file(contract_path)
    assert loaded.contract.schema_version == 1
    assert loaded.sha256.startswith("sha256:")
    assert len(loaded.sha256) == 71
    assert loaded.raw_size_bytes > 0


def test_canonical_hash_is_independent_of_key_order_or_whitespace() -> None:
    data_a = _sample_dict()
    data_b = dict(reversed(list(data_a.items())))
    loaded_a = load_contract_json(json.dumps(data_a, indent=2))
    loaded_b = load_contract_json(json.dumps(data_b, separators=(",", ":")))
    assert loaded_a.sha256 == loaded_b.sha256


def test_malformed_json_and_empty_inputs_produce_structured_errors() -> None:
    with pytest.raises(ContractValidationError) as exc_info:
        load_contract_json("{bad json")
    err = exc_info.value
    assert err.code == "CONTRACT_PARSE_ERROR"
    assert err.issues[0].path == "$"
    assert "line 1" in err.issues[0].reason

    with pytest.raises(ContractValidationError) as empty_exc:
        load_contract_json("")
    assert empty_exc.value.code == "CONTRACT_PARSE_ERROR"

    with pytest.raises(ContractValidationError) as root_exc:
        load_contract_json("[]")
    assert root_exc.value.code == "CONTRACT_VALIDATION_FAILED"
    assert root_exc.value.issues[0].path == "$"


def test_invalid_utf8_and_oversized_contracts_fail_safely(tmp_path: Path) -> None:
    with pytest.raises(ContractValidationError) as utf8_exc:
        load_contract_bytes(b"\xff\xfe\x00")
    assert utf8_exc.value.code == "CONTRACT_PARSE_ERROR"

    big_file = tmp_path / "oversized.json"
    big_file.write_bytes(b"{}" * 600)
    with pytest.raises(ContractValidationError) as size_exc:
        load_contract_file(big_file, max_bytes=128)
    assert size_exc.value.code == "CONTRACT_TOO_LARGE"
    assert size_exc.value.issues[0].path == "$"

    missing_file = tmp_path / "does-not-exist.json"
    with pytest.raises(ContractValidationError) as io_exc:
        load_contract_file(missing_file)
    assert io_exc.value.code == "CONTRACT_IO_ERROR"

    with pytest.raises(ContractValidationError) as dir_exc:
        load_contract_file(tmp_path)
    assert dir_exc.value.code == "CONTRACT_IO_ERROR"


def test_unsupported_or_non_integer_schema_version_reports_field_path() -> None:
    unsupported = _sample_dict()
    unsupported["schema_version"] = 2
    with pytest.raises(ContractValidationError) as exc_info:
        load_contract_json(json.dumps(unsupported))
    err = exc_info.value
    assert err.code == "CONTRACT_SCHEMA_VERSION_UNSUPPORTED"
    assert err.issues[0].path == "$.schema_version"
    assert err.to_error_dict()["details"][0]["path"] == "$.schema_version"

    bool_ver = _sample_dict()
    bool_ver["schema_version"] = True
    with pytest.raises(ContractValidationError) as bool_exc:
        load_contract_json(json.dumps(bool_ver))
    assert bool_exc.value.issues[0].path == "$.schema_version"

    missing_ver = _sample_dict()
    del missing_ver["schema_version"]
    with pytest.raises(ContractValidationError) as missing_exc:
        load_contract_json(json.dumps(missing_ver))
    assert missing_exc.value.issues[0].path == "$.schema_version"


def test_schema_errors_report_actionable_paths_for_assertions_and_network() -> None:
    bad_net = _sample_dict()
    bad_net["guest"]["network"] = "nat"
    with pytest.raises(ContractValidationError) as net_exc:
        load_contract_json(json.dumps(bad_net))
    assert any(issue.path == "$.guest.network" for issue in net_exc.value.issues)

    bad_assert = _sample_dict()
    bad_assert["assertions"].append(
        {"id": "bad-one", "type": "nonexistent_assertion", "required": True}
    )
    with pytest.raises(ContractValidationError) as assert_exc:
        load_contract_json(json.dumps(bad_assert))
    assert any("$.assertions[" in issue.path for issue in assert_exc.value.issues)


def test_semantic_rules_catch_duplicates_bounds_and_missing_step_refs() -> None:
    dup_ids = copy.deepcopy(_sample_dict())
    dup_ids["assertions"].append(copy.deepcopy(dup_ids["assertions"][0]))
    with pytest.raises(ContractValidationError) as dup_exc:
        load_contract_json(json.dumps(dup_ids))
    assert any("duplicate assertion id" in i.reason for i in dup_exc.value.issues)
    assert dup_exc.value.issues[0].path.endswith(".id")

    bad_size = copy.deepcopy(_sample_dict())
    bad_size["assertions"] = [
        {
            "id": "size-bounds",
            "type": "file_size_within",
            "required": True,
            "path": "state/after.json",
            "min_bytes": 500,
            "max_bytes": 100,
        }
    ]
    with pytest.raises(ContractValidationError) as size_exc:
        load_contract_json(json.dumps(bad_size))
    assert size_exc.value.issues[0].path == "$.assertions[0]"

    bad_step_ref = copy.deepcopy(_sample_dict())
    del bad_step_ref["steps"]["seed_fixtures"]
    bad_step_ref["assertions"] = [
        {
            "id": "missing-step-exit",
            "type": "command_exit_code",
            "required": True,
            "step": "seed_fixtures",
            "expected_exit_codes": [0],
        }
    ]
    with pytest.raises(ContractValidationError) as step_exc:
        load_contract_json(json.dumps(bad_step_ref))
    assert step_exc.value.issues[0].path == "$.assertions[0].step"

    bad_timeout = copy.deepcopy(_sample_dict())
    bad_timeout["steps"]["upgrade"]["timeout_seconds"] = 2000
    with pytest.raises(ContractValidationError) as timeout_exc:
        load_contract_json(json.dumps(bad_timeout))
    assert timeout_exc.value.issues[0].path == "$.steps.upgrade.timeout_seconds"

    bad_transform = copy.deepcopy(_sample_dict())
    bad_transform["assertions"] = [
        {
            "id": "const-without-value",
            "type": "json_field_transformed",
            "required": True,
            "input": "state/after.json",
            "baseline": "state/before.json",
            "record_collection_path": "$.records",
            "identity_key": "id",
            "source_field": "body",
            "target_field": "priority",
            "transform": "constant",
        }
    ]
    with pytest.raises(ContractValidationError) as tr_exc:
        load_contract_json(json.dumps(bad_transform))
    assert tr_exc.value.issues[0].path == "$.assertions[0].transform_params"
