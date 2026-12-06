"""Conformance tests for UpgradeProof Contract JSON Schema v1."""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError

CONTRACTS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = CONTRACTS_DIR.parent.parent
SCHEMA_PATH = CONTRACTS_DIR / "upgradeproof.contract.v1.schema.json"


def _load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validator() -> Draft202012Validator:
    schema = _load_schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _baseline_contract() -> dict:
    return json.loads(
        (CONTRACTS_DIR / "examples" / "sample-notes.v1.contract.json").read_text(
            encoding="utf-8"
        )
    )


def test_schema_itself_is_valid_draft_2020_12() -> None:
    schema = _load_schema()
    Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize(
    "contract_path",
    sorted((CONTRACTS_DIR / "examples").glob("*.json"))
    + sorted((CONTRACTS_DIR / "fixtures" / "valid").glob("*.json")),
    ids=lambda p: p.name,
)
def test_valid_examples_and_fixtures_pass_schema(contract_path: Path) -> None:
    validator = _validator()
    instance = json.loads(contract_path.read_text(encoding="utf-8"))
    validator.validate(instance)


def test_docs_contract_spec_illustrative_json_passes_schema() -> None:
    spec_text = (REPO_ROOT / "docs" / "CONTRACT_SPEC.md").read_text(encoding="utf-8")
    match = re.search(r"```json\n(.*?)\n```", spec_text, re.DOTALL)
    assert match is not None, "Expected JSON block in docs/CONTRACT_SPEC.md"
    instance = json.loads(match.group(1))
    _validator().validate(instance)


@pytest.mark.parametrize(
    "invalid_path",
    sorted((CONTRACTS_DIR / "fixtures" / "invalid").glob("*.json")),
    ids=lambda p: p.name,
)
def test_invalid_fixtures_are_rejected(invalid_path: Path) -> None:
    validator = _validator()
    instance = json.loads(invalid_path.read_text(encoding="utf-8"))
    with pytest.raises(ValidationError):
        validator.validate(instance)


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\Users\\demo\\setup.exe",
        "D:relative.exe",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\\\.\\PhysicalDrive0",
        "artifacts\\..\\..\\evil.exe",
        "./artifacts/setup.exe",
        "artifacts/./setup.exe",
        "artifacts/setup.exe:hidden",
        "artifacts/trailing-dot.",
        "artifacts/trailing-space ",
        "artifacts/bad*name.json",
    ],
)
def test_unsafe_paths_are_rejected_by_schema(unsafe_path: str) -> None:
    validator = _validator()
    contract = _baseline_contract()
    contract["upgrade"]["from"]["artifact"] = unsafe_path
    with pytest.raises(ValidationError):
        validator.validate(contract)


def test_boundary_limits_are_enforced() -> None:
    validator = _validator()

    bad_memory = copy.deepcopy(_baseline_contract())
    bad_memory["guest"]["memory_mb"] = 512
    with pytest.raises(ValidationError):
        validator.validate(bad_memory)

    bad_timeout = copy.deepcopy(_baseline_contract())
    bad_timeout["steps"]["upgrade"]["timeout_seconds"] = 0
    with pytest.raises(ValidationError):
        validator.validate(bad_timeout)

    empty_assertions = copy.deepcopy(_baseline_contract())
    empty_assertions["assertions"] = []
    with pytest.raises(ValidationError):
        validator.validate(empty_assertions)

    bad_executable = copy.deepcopy(_baseline_contract())
    bad_executable["steps"]["verify"]["executable"] = "powershell.exe && whoami"
    with pytest.raises(ValidationError):
        validator.validate(bad_executable)
