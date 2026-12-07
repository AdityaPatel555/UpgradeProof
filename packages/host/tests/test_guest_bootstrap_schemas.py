"""Conformance tests for UP-026 guest input manifest and bootstrap result v1 schemas."""

from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

HOST_DIR = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = HOST_DIR / "schemas"
FIXTURES_DIR = HOST_DIR / "fixtures" / "guest-bootstrap"
MANIFEST_SCHEMA_PATH = SCHEMAS_DIR / "guest-input-manifest.v1.schema.json"
RESULT_SCHEMA_PATH = SCHEMAS_DIR / "guest-bootstrap-result.v1.schema.json"


def _build_format_checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: Any) -> bool:
        if not isinstance(value, str):
            return True
        normalized = f"{value[:-1]}+00:00" if value.endswith(("Z", "z")) else value
        parsed = datetime.fromisoformat(normalized)
        return parsed.tzinfo is not None and parsed.utcoffset() is not None

    return checker


def _manifest_validator() -> Draft202012Validator:
    schema = json.loads(MANIFEST_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=_build_format_checker())


def _result_validator() -> Draft202012Validator:
    schema = json.loads(RESULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=_build_format_checker())


def test_schemas_are_valid_draft_2020_12() -> None:
    manifest_schema = json.loads(MANIFEST_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(manifest_schema)
    assert manifest_schema["properties"]["manifest_version"]["const"] == 1

    result_schema = json.loads(RESULT_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(result_schema)
    assert result_schema["properties"]["result_version"]["const"] == 1


@pytest.mark.parametrize(
    "fixture_path",
    sorted((FIXTURES_DIR / "valid").glob("manifest-*.json")),
    ids=lambda p: p.name,
)
def test_valid_manifest_fixtures_pass(fixture_path: Path) -> None:
    validator = _manifest_validator()
    instance = json.loads(fixture_path.read_text(encoding="utf-8"))
    validator.validate(instance)


@pytest.mark.parametrize(
    "fixture_path",
    sorted((FIXTURES_DIR / "invalid").glob("manifest-*.json")),
    ids=lambda p: p.name,
)
def test_invalid_manifest_fixtures_fail(fixture_path: Path) -> None:
    validator = _manifest_validator()
    instance = json.loads(fixture_path.read_text(encoding="utf-8"))
    with pytest.raises(ValidationError):
        validator.validate(instance)


@pytest.mark.parametrize(
    "fixture_path",
    sorted((FIXTURES_DIR / "valid").glob("result-*.json")),
    ids=lambda p: p.name,
)
def test_valid_result_fixtures_pass(fixture_path: Path) -> None:
    validator = _result_validator()
    instance = json.loads(fixture_path.read_text(encoding="utf-8"))
    validator.validate(instance)


@pytest.mark.parametrize(
    "fixture_path",
    sorted((FIXTURES_DIR / "invalid").glob("result-*.json")),
    ids=lambda p: p.name,
)
def test_invalid_result_fixtures_fail(fixture_path: Path) -> None:
    validator = _result_validator()
    instance = json.loads(fixture_path.read_text(encoding="utf-8"))
    with pytest.raises(ValidationError):
        validator.validate(instance)


def test_manifest_schema_rejects_limit_and_path_attacks() -> None:
    validator = _manifest_validator()
    base = json.loads((FIXTURES_DIR / "valid" / "manifest-empty-files.v1.json").read_text(encoding="utf-8"))

    # 513 files exceeds maxItems = 512
    too_many = copy.deepcopy(base)
    too_many["files"] = [
        {
            "path": f"artifacts/file_{i}.bin",
            "kind": "other",
            "size_bytes": 0,
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        }
        for i in range(513)
    ]
    with pytest.raises(ValidationError):
        validator.validate(too_many)

    for unsafe in [
        "/etc/passwd",
        r"\Windows\System32\cmd.exe",
        r"C:\Temp\a.exe",
        "D:a.exe",
        r"\\server\share\a.exe",
        r"\\?\C:\a.exe",
        "artifacts//a.exe",
        "artifacts/sub/",
        "artifacts/trailing.",
        "artifacts/trailing ",
        "artifacts/CON.txt",
        "artifacts/a.exe:Zone.Identifier",
        "a" * 261,
        "SCRIPTS/Start-UpgradeProofGuest.ps1",
        "Manifest.json",
        "contract.snapshot.json",
    ]:
        bad = copy.deepcopy(base)
        bad["files"] = [
            {
                "path": unsafe,
                "kind": "other",
                "size_bytes": 1,
                "sha256": "a" * 64,
            }
        ]
        with pytest.raises(ValidationError):
            validator.validate(bad)


def test_live_powershell_emitted_results_conform_to_result_schema(tmp_path: Path) -> None:
    import hashlib
    import os
    import shutil
    import subprocess

    if os.name != "nt" or shutil.which("powershell.exe") is None:
        pytest.skip("Windows PowerShell 5.1 host required")

    script_path = HOST_DIR / "guest" / "Start-UpgradeProofGuest.ps1"
    result_validator = _result_validator()
    manifest_validator = _manifest_validator()

    # READY case
    in_ok = tmp_path / "ok" / "input"
    out_ok = tmp_path / "ok" / "output"
    (in_ok / "artifacts").mkdir(parents=True)
    (in_ok / "scripts").mkdir(parents=True)
    out_ok.mkdir(parents=True)

    contract_bytes = b'{"schema_version":1}'
    (in_ok / "contract.snapshot.json").write_bytes(contract_bytes)
    payload_bytes = b"sample-installer"
    (in_ok / "artifacts" / "app.exe").write_bytes(payload_bytes)
    manifest = {
        "manifest_version": 1,
        "run_id": "run_schema_live_01",
        "contract_snapshot": {
            "path": "contract.snapshot.json",
            "size_bytes": len(contract_bytes),
            "sha256": hashlib.sha256(contract_bytes).hexdigest(),
        },
        "files": [
            {
                "path": "artifacts/app.exe",
                "kind": "installer",
                "size_bytes": len(payload_bytes),
                "sha256": hashlib.sha256(payload_bytes).hexdigest(),
            }
        ],
    }
    manifest_validator.validate(manifest)
    (in_ok / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    ps_cmd = (
        f"& {{ . '{str(script_path).replace(chr(39), chr(39)*2)}'; "
        f"exit (Invoke-UpgradeProofGuestBootstrap -InputRoot '{str(in_ok).replace(chr(39), chr(39)*2)}' "
        f"-OutputRoot '{str(out_ok).replace(chr(39), chr(39)*2)}') }}"
    )
    proc_ok = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0
    raw_ok = (out_ok / "guest-result.json").read_bytes()
    assert not raw_ok.startswith(b"\xef\xbb\xbf")
    assert len(raw_ok) <= 65536
    result_validator.validate(json.loads(raw_ok.decode("utf-8")))

    # FAILED case (missing manifest)
    in_fail = tmp_path / "fail" / "input"
    out_fail = tmp_path / "fail" / "output"
    in_fail.mkdir(parents=True)
    out_fail.mkdir(parents=True)
    ps_fail_cmd = (
        f"& {{ . '{str(script_path).replace(chr(39), chr(39)*2)}'; "
        f"exit (Invoke-UpgradeProofGuestBootstrap -InputRoot '{str(in_fail).replace(chr(39), chr(39)*2)}' "
        f"-OutputRoot '{str(out_fail).replace(chr(39), chr(39)*2)}') }}"
    )
    proc_fail = subprocess.run(
        ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_fail_cmd],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 2
    raw_fail = (out_fail / "guest-result.json").read_bytes()
    assert not raw_fail.startswith(b"\xef\xbb\xbf")
    result_validator.validate(json.loads(raw_fail.decode("utf-8")))
