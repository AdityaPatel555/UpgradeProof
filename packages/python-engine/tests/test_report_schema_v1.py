"""Conformance tests for UpgradeProof Report JSON Schema v1 (UP-019)."""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from upgradeproof.contracts.models import InstallerAdapter
from upgradeproof.domain import (
    ACTIVE_RUN_STATUSES,
    TERMINAL_RUN_STATUSES,
    ArtifactKind,
    ArtifactRecord,
    ArtifactTrustStatus,
    AssertionResult,
    AssertionStatus,
    ExecutionMode,
    RunLifecycleStatus,
    RunSummary,
    TestVerdict,
    normalize_sha256,
    validate_application_id,
    validate_identifier,
    validate_non_empty_text,
    validate_status_and_verdict,
    validate_version,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
REPORTS_DIR = REPO_ROOT / "packages" / "reports"
SCHEMA_PATH = REPORTS_DIR / "upgradeproof.report.v1.schema.json"
VALID_FIXTURES_DIR = REPORTS_DIR / "fixtures" / "valid"
INVALID_FIXTURES_DIR = REPORTS_DIR / "fixtures" / "invalid"

_RFC3339_DT_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})$"
)


def _load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _format_checker() -> FormatChecker:
    checker = FormatChecker()
    if "date-time" not in checker.checkers:

        @checker.checks("date-time", ValueError)
        def _check_rfc3339_datetime(instance: object) -> bool:
            if not isinstance(instance, str):
                return True
            if _RFC3339_DT_RE.fullmatch(instance) is None:
                raise ValueError(f"invalid RFC 3339 date-time: {instance!r}")
            # Python's datetime.fromisoformat rejects leap-second ':60'; normalize ':60' to ':59' for calendar check.
            normalized = re.sub(r":60(?=(?:\.[0-9]+)?(?:[Zz]|[+-]))", ":59", instance)
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise ValueError(f"missing timezone offset in date-time: {instance!r}")
            return True

    return checker


def _validator() -> Draft202012Validator:
    schema = _load_schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=_format_checker())


def _baseline_passed_report() -> dict[str, Any]:
    return json.loads(
        (VALID_FIXTURES_DIR / "passed-sandbox-run.json").read_text(encoding="utf-8")
    )


def _baseline_failed_report() -> dict[str, Any]:
    return json.loads(
        (VALID_FIXTURES_DIR / "failed-missing-records.json").read_text(encoding="utf-8")
    )


def _baseline_simulated_report() -> dict[str, Any]:
    return json.loads(
        (VALID_FIXTURES_DIR / "simulated-run.json").read_text(encoding="utf-8")
    )


def _format_error_path(err: ValidationError) -> str:
    if not err.absolute_path:
        return "$"
    out = "$"
    for part in err.absolute_path:
        if isinstance(part, int):
            out += f"[{part}]"
        else:
            out += f".{part}"
    return out


def _assert_valid(validator: Draft202012Validator, instance: dict[str, Any], *, label: str) -> None:
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    if errors:
        formatted = "; ".join(f"{_format_error_path(e)}: {e.message}" for e in errors)
        pytest.fail(f"{label} failed schema validation unexpectedly: {formatted}")


def test_schema_itself_is_valid_draft_2020_12() -> None:
    schema = _load_schema()
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["report_schema_version"]["const"] == 1


@pytest.mark.parametrize(
    "fixture_path",
    sorted(VALID_FIXTURES_DIR.glob("*.json")),
    ids=lambda p: p.name,
)
def test_valid_golden_fixtures_pass_schema(fixture_path: Path) -> None:
    validator = _validator()
    instance = json.loads(fixture_path.read_text(encoding="utf-8"))
    _assert_valid(validator, instance, label=fixture_path.name)


def test_valid_golden_fixtures_are_semantically_coherent_and_cover_core_states() -> None:
    valid_paths = sorted(VALID_FIXTURES_DIR.glob("*.json"))
    assert len(valid_paths) >= 7

    seen_run_statuses: set[str] = set()
    seen_assertion_statuses: set[str] = set()
    seen_trust_statuses: set[str] = set()
    seen_optional_assertion = False

    for path in valid_paths:
        report = json.loads(path.read_text(encoding="utf-8"))
        run = report["run"]
        seen_run_statuses.add(run["status"])

        started = datetime.fromisoformat(run["started_at"])
        finished = datetime.fromisoformat(run["finished_at"])
        assert finished >= started, f"{path.name}: finished_at precedes started_at"
        expected_ms = int(round((finished - started).total_seconds() * 1000))
        assert run["duration_ms"] == expected_ms, f"{path.name}: duration_ms mismatch"

        assert report["upgrade"]["from_version"] != report["upgrade"]["to_version"]

        artifact_ids = {item["id"] for item in report["artifacts"]}
        assert len(artifact_ids) == len(report["artifacts"]), f"{path.name}: duplicate artifact IDs"
        for artifact in report["artifacts"]:
            assert artifact["run_id"] == run["id"], f"{path.name}: artifact run_id mismatch"
            seen_trust_statuses.add(artifact["trusted_status"])
            ArtifactRecord.from_dict(artifact)

        validate_identifier(run["id"], field="run.id")
        validate_status_and_verdict(
            RunLifecycleStatus(run["status"]),
            TestVerdict(run["verdict"]),
            ExecutionMode(run["execution_mode"]),
        )
        validate_identifier(report["project"]["id"], field="project.id")
        validate_non_empty_text(report["project"]["name"], field="project.name", max_length=256)
        validate_application_id(report["project"]["application_id"])
        validate_version(report["upgrade"]["from_version"], field="upgrade.from_version")
        validate_version(report["upgrade"]["to_version"], field="upgrade.to_version")

        seen_result_ids: set[str] = set()
        seen_assertion_ids: set[str] = set()
        domain_assertions: list[AssertionResult] = []
        expected_counts = {
            "required_passed": 0,
            "required_failed": 0,
            "required_blocked": 0,
            "required_error": 0,
            "required_skipped": 0,
            "optional_passed": 0,
            "optional_failed": 0,
            "optional_blocked": 0,
            "optional_error": 0,
            "optional_skipped": 0,
        }
        status_to_suffix = {
            "PASS": "passed",
            "FAIL": "failed",
            "BLOCKED": "blocked",
            "ERROR": "error",
            "SKIPPED": "skipped",
        }

        for assertion in report["assertions"]:
            assert assertion["id"] not in seen_result_ids, f"{path.name}: duplicate assertion result id"
            assert assertion["assertion_id"] not in seen_assertion_ids, f"{path.name}: duplicate assertion_id"
            seen_result_ids.add(assertion["id"])
            seen_assertion_ids.add(assertion["assertion_id"])
            seen_assertion_statuses.add(assertion["status"])
            domain_assertions.append(
                AssertionResult.from_dict({**assertion, "run_id": run["id"]})
            )
            if not assertion["required"]:
                seen_optional_assertion = True
            for eid in assertion["evidence_ids"]:
                assert eid in artifact_ids, f"{path.name}: missing evidence artifact {eid!r}"
            prefix = "required" if assertion["required"] else "optional"
            key = f"{prefix}_{status_to_suffix[assertion['status']]}"
            expected_counts[key] += 1

        summary = report["summary"]
        domain_summary = RunSummary.from_dict(summary)
        assert domain_summary == RunSummary.from_assertion_results(domain_assertions)
        assert summary["total_assertions"] == len(report["assertions"])
        assert summary["total_assertions"] == sum(expected_counts.values())
        for key, count in expected_counts.items():
            assert summary[key] == count, f"{path.name}: summary.{key} mismatch"

    assert seen_run_statuses == {s.value for s in TERMINAL_RUN_STATUSES}
    assert seen_assertion_statuses == {s.value for s in AssertionStatus}
    assert seen_trust_statuses == {s.value for s in ArtifactTrustStatus}
    assert seen_optional_assertion


def test_docs_report_schema_illustrative_json_passes_schema() -> None:
    spec_text = (REPO_ROOT / "docs" / "REPORT_SCHEMA.md").read_text(encoding="utf-8")
    match = re.search(r"```json\n(.*?)\n```", spec_text, re.DOTALL)
    assert match is not None, "Expected JSON block in docs/REPORT_SCHEMA.md"
    instance = json.loads(match.group(1))
    _assert_valid(_validator(), instance, label="docs/REPORT_SCHEMA.md example")


EXPECTED_INVALID_FIXTURE_REASONS: dict[str, tuple[str, str]] = {
    "missing-required-top-level-field.json": ("$", "required"),
    "unsupported-report-schema-version.json": ("$.report_schema_version", "const"),
    "unknown-top-level-property.json": ("$", "additionalProperties"),
    "unknown-nested-property.json": ("$.project", "additionalProperties"),
    "invalid-terminal-run-status.json": ("$.run.status", "enum"),
    "invalid-status-verdict-combination.json": ("$.run.verdict", "const"),
    "simulated-claiming-pass.json": ("$.run", "const"),
    "invalid-execution-mode.json": ("$.run.execution_mode", "enum"),
    "invalid-assertion-status.json": ("$.assertions[0].status", "enum"),
    "invalid-sha256.json": ("$.contract.sha256", "minLength"),
    "traversal-artifact-path.json": ("$.artifacts[0].relative_path", "not"),
    "absolute-artifact-path.json": ("$.artifacts[0].relative_path", "not"),
    "negative-artifact-size.json": ("$.artifacts[0].size_bytes", "minimum"),
    "negative-assertion-count.json": ("$.summary.required_failed", "minimum"),
    "invalid-timestamp.json": ("$.run.started_at", "minLength"),
    "missing-assertion-identity.json": ("$.assertions[0]", "required"),
    "invalid-artifact-trust-status.json": ("$.artifacts[0].trusted_status", "enum"),
}


def test_invalid_fixture_inventory_matches_expected_list() -> None:
    actual_names = {p.name for p in INVALID_FIXTURES_DIR.glob("*.json")}
    assert actual_names == set(EXPECTED_INVALID_FIXTURE_REASONS)


@pytest.mark.parametrize(
    "invalid_path",
    sorted(INVALID_FIXTURES_DIR.glob("*.json")),
    ids=lambda p: p.name,
)
def test_invalid_golden_fixtures_fail_only_for_intended_reason(invalid_path: Path) -> None:
    validator = _validator()
    instance = json.loads(invalid_path.read_text(encoding="utf-8"))
    errors = sorted(validator.iter_errors(instance), key=lambda e: (_format_error_path(e), e.validator))
    assert errors, f"Invalid fixture {invalid_path.name} unexpectedly passed schema validation"

    expected_path_prefix, expected_validator = EXPECTED_INVALID_FIXTURE_REASONS[invalid_path.name]
    for err in errors:
        actual_path = _format_error_path(err)
        assert actual_path.startswith(expected_path_prefix), (
            f"{invalid_path.name}: unexpected unrelated error at {actual_path} "
            f"({err.validator}: {err.message}); expected path prefix {expected_path_prefix}"
        )
    assert any(err.validator == expected_validator for err in errors), (
        f"{invalid_path.name}: expected validator {expected_validator!r}, got "
        f"{[( _format_error_path(e), e.validator, e.message) for e in errors]}"
    )


def test_strict_unknown_field_rejection_at_every_object_level() -> None:
    validator = _validator()

    def mutate_and_assert_rejected(mutator: Any, expected_path: str) -> None:
        doc = _baseline_passed_report()
        mutator(doc)
        errors = list(validator.iter_errors(doc))
        assert errors, f"Expected unknown field rejection at {expected_path}"
        assert all(_format_error_path(e) == expected_path and e.validator == "additionalProperties" for e in errors)

    mutate_and_assert_rejected(lambda d: d.__setitem__("extra", 1), "$")
    mutate_and_assert_rejected(lambda d: d["run"].__setitem__("phase", "VERIFYING"), "$.run")
    mutate_and_assert_rejected(lambda d: d["project"].__setitem__("project_root", "D:/Projects/App"), "$.project")
    mutate_and_assert_rejected(lambda d: d["upgrade"].__setitem__("extra_step", "noop"), "$.upgrade")
    mutate_and_assert_rejected(lambda d: d["environment"].__setitem__("USERPROFILE", "C:\\Users\\demo"), "$.environment")
    mutate_and_assert_rejected(lambda d: d["contract"].__setitem__("content_json", "{}"), "$.contract")
    mutate_and_assert_rejected(lambda d: d["summary"].__setitem__("unknown_count", 0), "$.summary")
    mutate_and_assert_rejected(lambda d: d["assertions"][0].__setitem__("run_id", "run_1"), "$.assertions[0]")
    mutate_and_assert_rejected(lambda d: d["artifacts"][0].__setitem__("content_base64", "AA=="), "$.artifacts[0]")
    mutate_and_assert_rejected(lambda d: d["integrity"].__setitem__("report_sha256", "sha256:" + "0" * 64), "$.integrity")


def test_sha256_normalization_pattern_compatibility() -> None:
    validator = _validator()
    raw_inputs = [
        "A" * 64,
        "fF" * 32,
        f"sha256:{'09aBcDeF' * 8}",
    ]
    for raw in raw_inputs:
        normalized = normalize_sha256(raw)
        doc = _baseline_passed_report()
        doc["upgrade"]["from_artifact_sha256"] = normalized
        doc["contract"]["sha256"] = normalized
        doc["artifacts"][0]["sha256"] = normalized
        doc["integrity"]["manifest_sha256"] = normalized
        _assert_valid(validator, doc, label=f"normalized sha256 {normalized}")

    bad_digests = [
        "A" * 64,  # unprefixed uppercase
        "a" * 64,  # unprefixed lowercase
        f"sha256:{'A' * 64}",  # non-canonical uppercase
        f"sha256:{'a' * 63}",  # too short
        f"sha256:{'a' * 65}",  # too long
        f"sha256:{'g' * 64}",  # non-hex
        f"sha256:{'a' * 64}\n",  # trailing newline
    ]
    for bad in bad_digests:
        doc = _baseline_passed_report()
        doc["contract"]["sha256"] = bad
        with pytest.raises(ValidationError):
            validator.validate(doc)


def test_exhaustive_status_verdict_and_execution_mode_alignment() -> None:
    validator = _validator()

    for status in RunLifecycleStatus:
        for verdict in TestVerdict:
            for mode in ExecutionMode:
                if status is RunLifecycleStatus.PASSED:
                    doc = _baseline_passed_report()
                elif mode is ExecutionMode.SIMULATED and status is RunLifecycleStatus.SIMULATED:
                    doc = _baseline_simulated_report()
                else:
                    doc = _baseline_failed_report()

                doc["run"]["status"] = status.value
                doc["run"]["verdict"] = verdict.value
                doc["run"]["execution_mode"] = mode.value
                if mode is ExecutionMode.SIMULATED:
                    doc["environment"]["sandbox_adapter"] = "simulated"
                else:
                    doc["environment"]["sandbox_adapter"] = "windows-sandbox"

                if status.is_active:
                    with pytest.raises(ValidationError):
                        validator.validate(doc)
                    continue

                try:
                    validate_status_and_verdict(status, verdict, mode)
                    domain_valid = True
                except Exception:
                    domain_valid = False

                if domain_valid:
                    _assert_valid(
                        validator,
                        doc,
                        label=f"({status.value}, {verdict.value}, {mode.value})",
                    )
                else:
                    with pytest.raises(ValidationError):
                        validator.validate(doc)

    # Simulated execution mode must never declare real windows-sandbox adapter.
    bad_sim_adapter = _baseline_simulated_report()
    bad_sim_adapter["environment"]["sandbox_adapter"] = "windows-sandbox"
    with pytest.raises(ValidationError):
        validator.validate(bad_sim_adapter)


def test_passed_run_safety_invariants() -> None:
    validator = _validator()

    # Empty assertions cannot pass.
    empty_assertions = _baseline_passed_report()
    empty_assertions["assertions"] = []
    empty_assertions["summary"] = {
        k: 0 for k in empty_assertions["summary"]
    }
    with pytest.raises(ValidationError):
        validator.validate(empty_assertions)

    # Required non-PASS assertion cannot pass.
    for bad_status in ("FAIL", "BLOCKED", "ERROR", "SKIPPED"):
        doc = _baseline_passed_report()
        doc["assertions"][0]["status"] = bad_status
        with pytest.raises(ValidationError):
            validator.validate(doc)

    # Required non-zero failure/error/blocked/skipped counts cannot pass.
    for count_field in ("required_failed", "required_blocked", "required_error", "required_skipped"):
        doc = _baseline_passed_report()
        doc["summary"][count_field] = 1
        with pytest.raises(ValidationError):
            validator.validate(doc)

    # Optional non-PASS assertion is allowed on a PASSED run when required assertions pass.
    opt_fail = _baseline_passed_report()
    opt_fail["assertions"][2]["status"] = "FAIL"
    opt_fail["summary"]["optional_skipped"] = 0
    opt_fail["summary"]["optional_failed"] = 1
    _assert_valid(validator, opt_fail, label="PASSED with optional FAIL")


def test_assertion_and_artifact_enums_coverage() -> None:
    validator = _validator()

    for status in AssertionStatus:
        doc = _baseline_failed_report()
        doc["assertions"][2]["status"] = status.value
        _assert_valid(validator, doc, label=f"assertion status {status.value}")

    for kind in ArtifactKind:
        doc = _baseline_passed_report()
        doc["artifacts"][0]["kind"] = kind.value
        _assert_valid(validator, doc, label=f"artifact kind {kind.value}")

    for trust in ArtifactTrustStatus:
        doc = _baseline_passed_report()
        doc["artifacts"][0]["trusted_status"] = trust.value
        _assert_valid(validator, doc, label=f"artifact trust {trust.value}")

    for adapter in InstallerAdapter:
        doc = _baseline_passed_report()
        doc["upgrade"]["from_installer_adapter"] = adapter.value
        doc["upgrade"]["to_installer_adapter"] = adapter.value
        _assert_valid(validator, doc, label=f"installer adapter {adapter.value}")


@pytest.mark.parametrize(
    "json_value",
    [
        {"nested": {"items": [1, 2, 3], "ok": True}},
        ["alpha", 42, None, False],
        "expected-string-value",
        0,
        3.14159,
        True,
        False,
        None,
    ],
)
def test_expected_and_observed_accept_arbitrary_json_values(json_value: Any) -> None:
    validator = _validator()
    doc = _baseline_passed_report()
    doc["assertions"][0]["expected"] = copy.deepcopy(json_value)
    doc["assertions"][0]["observed"] = copy.deepcopy(json_value)
    _assert_valid(validator, doc, label=f"arbitrary JSON {type(json_value).__name__}")


def test_format_checker_and_timestamp_validation() -> None:
    validator = _validator()
    for valid_ts in (
        "2026-01-01T10:00:00Z",
        "2026-01-01T10:00:00.123456Z",
        "2026-01-01T10:00:00+00:00",
        "2026-01-01T05:00:00-05:00",
    ):
        doc = _baseline_passed_report()
        doc["run"]["started_at"] = valid_ts
        _assert_valid(validator, doc, label=f"valid ts {valid_ts}")

    for bad_ts in (
        "2026-01-01T10:00:00",  # missing timezone
        "2026-01-01",  # date only
        "2026-02-30T10:00:00Z",  # invalid calendar date (caught by FormatChecker)
        "2026-13-01T10:00:00Z",  # invalid month
        "2026-01-01T10:00:00Z\n",  # trailing newline
        "not-a-timestamp",
    ):
        doc = _baseline_passed_report()
        doc["run"]["started_at"] = bad_ts
        with pytest.raises(ValidationError):
            validator.validate(doc)


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\Users\\demo\\state.json",
        "c:/users/demo/state.json",
        "D:relative.json",
        "\\\\fileserver\\share\\state.json",
        "//fileserver/share/state.json",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\\\.\\PhysicalDrive0",
        "..",
        "../secret.json",
        "evidence/../../secret.json",
        "evidence\\..\\..\\secret.json",
        ".",
        "./evidence/after.json",
        "evidence/./after.json",
        "evidence//after.json",
        "evidence/sub/",
        "evidence/after.json:Zone.Identifier",
        "evidence/CON",
        "evidence/con.exe",
        "evidence/Nul.json",
        "evidence/LPT1.txt",
        "evidence/trailing-dot.",
        "evidence/dir./after.json",
        "evidence/dir /after.json",
        "evidence/trailing-space ",
        " evidence/leading-space.json",
        "evidence/bad*name.json",
        "evidence/bad<pipe>.json",
        "evidence/bad\nname.json",
        "evidence/after.json\n",
    ],
)
def test_unsafe_artifact_paths_rejected(unsafe_path: str) -> None:
    validator = _validator()
    doc = _baseline_passed_report()
    doc["artifacts"][0]["relative_path"] = unsafe_path
    with pytest.raises(ValidationError):
        validator.validate(doc)


def test_nullability_and_omission_rules() -> None:
    validator = _validator()

    # Optional/nullable fields omitted cleanly.
    omitted = _baseline_passed_report()
    del omitted["run"]["error_code"]
    del omitted["run"]["error_summary"]
    del omitted["environment"]["host_os"]
    del omitted["environment"]["host_build"]
    del omitted["environment"]["sandbox_adapter"]
    del omitted["environment"]["sandbox_network"]
    del omitted["assertions"][0]["duration_ms"]
    _assert_valid(validator, omitted, label="optional fields omitted")

    # Optional/nullable fields explicitly null.
    nulled = _baseline_passed_report()
    nulled["run"]["error_code"] = None
    nulled["run"]["error_summary"] = None
    nulled["environment"]["host_os"] = None
    nulled["environment"]["host_build"] = None
    nulled["environment"]["sandbox_adapter"] = None
    nulled["environment"]["sandbox_network"] = None
    nulled["assertions"][0]["duration_ms"] = None
    nulled["integrity"]["manifest_sha256"] = None
    _assert_valid(validator, nulled, label="nullable fields set to null")

    # Required non-null fields must reject null.
    for path_mutator in (
        lambda d: d["environment"].__setitem__("engine_version", None),
        lambda d: d["run"].__setitem__("verdict", None),
        lambda d: d["run"].__setitem__("finished_at", None),
        lambda d: d["run"].__setitem__("duration_ms", None),
    ):
        bad = _baseline_passed_report()
        path_mutator(bad)
        with pytest.raises(ValidationError):
            validator.validate(bad)


def test_integer_strictness_and_bounds() -> None:
    validator = _validator()

    # Booleans must be rejected for integer fields.
    for mutator in (
        lambda d: d.__setitem__("report_schema_version", True),
        lambda d: d["run"].__setitem__("duration_ms", False),
        lambda d: d["contract"].__setitem__("schema_version", True),
        lambda d: d["summary"].__setitem__("required_passed", True),
        lambda d: d["assertions"][0].__setitem__("duration_ms", True),
        lambda d: d["artifacts"][0].__setitem__("size_bytes", False),
    ):
        doc = _baseline_passed_report()
        mutator(doc)
        with pytest.raises(ValidationError):
            validator.validate(doc)

    # Zero contract schema_version, negative duration_ms, bad identifier '..', newline in message.
    bad_contract_ver = _baseline_passed_report()
    bad_contract_ver["contract"]["schema_version"] = 0
    with pytest.raises(ValidationError):
        validator.validate(bad_contract_ver)

    bad_duration = _baseline_passed_report()
    bad_duration["run"]["duration_ms"] = -5
    with pytest.raises(ValidationError):
        validator.validate(bad_duration)

    bad_assertion_duration = _baseline_passed_report()
    bad_assertion_duration["assertions"][0]["duration_ms"] = -1
    with pytest.raises(ValidationError):
        validator.validate(bad_assertion_duration)

    float_assertion_duration = _baseline_passed_report()
    float_assertion_duration["assertions"][0]["duration_ms"] = 1.5
    with pytest.raises(ValidationError):
        validator.validate(float_assertion_duration)

    bad_id = _baseline_passed_report()
    bad_id["run"]["id"] = "run..evil"
    with pytest.raises(ValidationError):
        validator.validate(bad_id)

    bad_newline_id = _baseline_passed_report()
    bad_newline_id["run"]["id"] = "run_01JPASS00001\n"
    with pytest.raises(ValidationError):
        validator.validate(bad_newline_id)

    bad_network = _baseline_passed_report()
    bad_network["environment"]["sandbox_network"] = "enabled"
    with pytest.raises(ValidationError):
        validator.validate(bad_network)
