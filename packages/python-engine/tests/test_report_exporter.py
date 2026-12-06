"""Comprehensive tests for UpgradeProof Canonical JSON Report Exporter (UP-020)."""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import shutil
from typing import Any

from jsonschema import Draft202012Validator
import pytest

from upgradeproof.contracts import InstallerAdapter, compute_canonical_contract_sha256, load_contract_json
from upgradeproof.domain import (
    ACTIVE_RUN_STATUSES,
    ArtifactKind,
    ArtifactRecord,
    ArtifactTrustStatus,
    AssertionResult,
    AssertionStatus,
    ContractSnapshot,
    ExecutionMode,
    Project,
    Release,
    RunLifecycleStatus,
    RunSummary,
    TestRun,
    TestVerdict,
)
from upgradeproof.planning import RunStateMachine, build_execution_plan
from upgradeproof.reporting import (
    DEFAULT_REPORT_SCHEMA_ENV_VAR,
    ReportConfigurationError,
    ReportExportError,
    ReportExporter,
    ReportRelationshipError,
    ReportSchemaConfig,
    ReportSchemaError,
    ReportSchemaValidationError,
    ReportSerializationError,
    ReportValidationError,
    build_report_document,
    build_report_format_checker,
    clear_report_schema_cache,
    default_report_v1_schema_path,
    export_report_json,
    load_report_schema,
    serialize_report_json,
    validate_report_document,
)

UTC = timezone.utc
T0 = datetime(2026, 2, 10, 9, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 2, 10, 9, 5, 12, 500_000, tzinfo=UTC)

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "packages" / "reports" / "upgradeproof.report.v1.schema.json"

DIGEST_FROM = "A" * 64
DIGEST_TO = "b" * 64
DIGEST_MANIFEST = "c" * 64
DIGEST_ART_1 = "1" * 64
DIGEST_ART_2 = "2" * 64
DIGEST_ART_3 = "3" * 64


@pytest.fixture(autouse=True)
def _reset_schema_cache() -> None:
    clear_report_schema_cache()


def _schema_validator() -> Draft202012Validator:
    raw = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(raw)
    return Draft202012Validator(raw, format_checker=build_report_format_checker())


def _make_project(
    *,
    project_id: str = "sample-notes-m0",
    name: str = "Sample Notes",
    application_id: str = "com.upgradeproof.samplenotes",
    project_root: str = r"C:\Users\Alice\Projects\SecretLocalWorkspace",
) -> Project:
    return Project(
        id=project_id,
        name=name,
        application_id=application_id,
        project_root=project_root,
        created_at=T0 - timedelta(days=2),
        updated_at=T0 - timedelta(days=1),
    )


def _make_snapshot(
    *,
    snapshot_id: str = "cnt_01JREPORT01",
    project_id: str = "sample-notes-m0",
) -> ContractSnapshot:
    payload = {
        "schema_version": 1,
        "project": {
            "id": project_id,
            "name": "Sample Notes",
            "application_id": "com.upgradeproof.samplenotes",
        },
        "secret_internal_note": "must-not-embed-full-contract-json",
    }
    return ContractSnapshot(
        id=snapshot_id,
        project_id=project_id,
        schema_version=1,
        sha256=compute_canonical_contract_sha256(payload),
        content_json=json.dumps(payload, sort_keys=True, separators=(",", ":")),
        created_at=T0 - timedelta(hours=1),
    )


def _make_releases(
    *,
    project_id: str = "sample-notes-m0",
    from_id: str = "rel_01JFROM",
    to_id: str = "rel_01JTO",
) -> tuple[Release, Release]:
    from_rel = Release(
        id=from_id,
        project_id=project_id,
        version="1.0.0",
        artifact_relative_path="installers/sample-1.0.0.exe",
        artifact_sha256=DIGEST_FROM,
        artifact_size_bytes=2_030_374,
        installer_adapter=InstallerAdapter.TAURI_NSIS,
        created_at=T0 - timedelta(hours=2),
    )
    to_rel = Release(
        id=to_id,
        project_id=project_id,
        version="2.0.0",
        artifact_relative_path="installers/sample-2.0.0.exe",
        artifact_sha256=f"sha256:{DIGEST_TO.upper()}",
        artifact_size_bytes=2_030_306,
        installer_adapter=InstallerAdapter.TAURI_NSIS,
        created_at=T0 - timedelta(hours=1),
    )
    return from_rel, to_rel


def _make_run(
    *,
    run_id: str = "run_01JEXPORT001",
    project_id: str = "sample-notes-m0",
    snapshot_id: str = "cnt_01JREPORT01",
    from_release_id: str = "rel_01JFROM",
    to_release_id: str = "rel_01JTO",
    status: RunLifecycleStatus = RunLifecycleStatus.PASSED,
    verdict: TestVerdict | None = TestVerdict.PASS,
    execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
    started_at: datetime = T0,
    finished_at: datetime | None = T1,
    environment: dict[str, Any] | None = None,
    manifest_sha256: str | None = DIGEST_MANIFEST,
    error_code: str | None = None,
    error_summary: str | None = None,
) -> TestRun:
    default_env: dict[str, Any] = {
        "host_os": "Windows 11 Pro",
        "host_build": "10.0.26300",
        "sandbox_adapter": (
            "simulated" if execution_mode is ExecutionMode.SIMULATED else "windows-sandbox"
        ),
        "sandbox_network": "disabled",
    }
    return TestRun(
        id=run_id,
        project_id=project_id,
        contract_snapshot_id=snapshot_id,
        from_release_id=from_release_id,
        to_release_id=to_release_id,
        status=status,
        verdict=verdict,
        execution_mode=execution_mode,
        started_at=started_at,
        finished_at=finished_at,
        environment=default_env if environment is None else environment,
        manifest_sha256=manifest_sha256,
        error_code=error_code,
        error_summary=error_summary,
    )


def _make_artifact(
    artifact_id: str = "art_state_after",
    *,
    run_id: str = "run_01JEXPORT001",
    kind: ArtifactKind = ArtifactKind.STATE_SNAPSHOT,
    relative_path: str = "evidence/state/after.json",
    sha256: str = DIGEST_ART_1,
    size_bytes: int = 4096,
    media_type: str = "application/json",
    trusted_status: ArtifactTrustStatus = ArtifactTrustStatus.VALIDATED,
) -> ArtifactRecord:
    return ArtifactRecord(
        id=artifact_id,
        run_id=run_id,
        kind=kind,
        relative_path=relative_path,
        sha256=sha256,
        size_bytes=size_bytes,
        media_type=media_type,
        trusted_status=trusted_status,
        created_at=T0 + timedelta(minutes=2),
    )


def _make_assertion(
    result_id: str = "asr_01J1",
    *,
    run_id: str = "run_01JEXPORT001",
    assertion_id: str = "schema-version-updated",
    status: AssertionStatus = AssertionStatus.PASS,
    required: bool = True,
    expected: Any = 2,
    observed: Any = 2,
    message: str = "Schema version updated to 2.",
    evidence_ids: tuple[str, ...] = ("art_state_after",),
    duration_ms: int | None = 12,
) -> AssertionResult:
    return AssertionResult(
        id=result_id,
        run_id=run_id,
        assertion_id=assertion_id,
        status=status,
        required=required,
        expected=expected,
        observed=observed,
        message=message,
        evidence_ids=evidence_ids,
        duration_ms=duration_ms,
    )


# ---------------------------------------------------------------------------
# Successful export scenarios across all terminal states & optional metadata
# ---------------------------------------------------------------------------


def test_export_passed_sandbox_run_and_domain_mappings() -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run(
        environment={
            "host_os": "Windows 11 Pro",
            "host_build": "10.0.26300",
            "sandbox_adapter": "windows-sandbox",
            "sandbox_network": "disabled",
            "engine_version": "9.9.9-ignored",
            "USERPROFILE": r"C:\Users\Alice",
            "GITHUB_TOKEN": "ghp_super_secret",
        }
    )
    art_before = _make_artifact(
        "art_state_before",
        relative_path="evidence/state/before.json",
        sha256=DIGEST_ART_1,
    )
    art_after = _make_artifact(
        "art_state_after",
        relative_path="evidence/state/after.json",
        sha256=DIGEST_ART_2,
    )
    req_pass = _make_assertion(
        "asr_req_1",
        assertion_id="schema-version-updated",
        status=AssertionStatus.PASS,
        required=True,
        expected=2,
        observed=2,
        evidence_ids=("art_state_after",),
        duration_ms=5,
    )
    opt_fail = _make_assertion(
        "asr_opt_1",
        assertion_id="optional-notice",
        status=AssertionStatus.FAIL,
        required=False,
        expected={"notice": True},
        observed={"notice": False},
        message="Optional check failed without failing run.",
        evidence_ids=("art_state_before", "art_state_after"),
        duration_ms=None,
    )
    limitations = ["Guest networking remained disabled during execution."]

    exporter = ReportExporter(
        engine_version="0.1.0",
        schema_config=ReportSchemaConfig.from_path(SCHEMA_PATH),
    )
    doc = exporter.build_document(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[req_pass, opt_fail],
        artifacts=[art_before, art_after],
        limitations=limitations,
    )
    raw_json = exporter.export_json(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[req_pass, opt_fail],
        artifacts=[art_before, art_after],
        limitations=limitations,
    )

    _schema_validator().validate(doc)
    assert json.loads(raw_json) == doc

    assert doc["report_schema_version"] == 1
    assert doc["run"] == {
        "id": "run_01JEXPORT001",
        "status": "PASSED",
        "verdict": "PASS",
        "execution_mode": "windows-sandbox",
        "started_at": "2026-02-10T09:00:00Z",
        "finished_at": "2026-02-10T09:05:12.500000Z",
        "duration_ms": 312500,
        "error_code": None,
        "error_summary": None,
    }
    assert doc["project"] == {
        "id": "sample-notes-m0",
        "name": "Sample Notes",
        "application_id": "com.upgradeproof.samplenotes",
    }
    assert doc["upgrade"] == {
        "from_version": "1.0.0",
        "to_version": "2.0.0",
        "from_artifact_sha256": f"sha256:{'a' * 64}",
        "to_artifact_sha256": f"sha256:{'b' * 64}",
        "from_installer_adapter": "tauri-nsis",
        "to_installer_adapter": "tauri-nsis",
    }
    assert doc["environment"] == {
        "host_os": "Windows 11 Pro",
        "host_build": "10.0.26300",
        "sandbox_adapter": "windows-sandbox",
        "sandbox_network": "disabled",
        "engine_version": "0.1.0",
    }
    assert doc["contract"] == {
        "schema_version": 1,
        "sha256": snapshot.sha256,
    }
    assert doc["summary"] == {
        "total_assertions": 2,
        "required_passed": 1,
        "required_failed": 0,
        "required_blocked": 0,
        "required_error": 0,
        "required_skipped": 0,
        "optional_passed": 0,
        "optional_failed": 1,
        "optional_blocked": 0,
        "optional_error": 0,
        "optional_skipped": 0,
    }
    assert "run_id" not in doc["assertions"][0]
    assert "run_id" not in doc["assertions"][1]
    assert doc["assertions"][1]["duration_ms"] is None
    assert [item["id"] for item in doc["artifacts"]] == ["art_state_before", "art_state_after"]
    assert doc["artifacts"][0]["run_id"] == run.id
    assert doc["limitations"] == limitations
    assert doc["integrity"] == {"manifest_sha256": f"sha256:{'c' * 64}"}


@pytest.mark.parametrize(
    ("status", "verdict", "mode", "error_code", "error_summary", "with_assertions", "manifest"),
    [
        (
            RunLifecycleStatus.FAILED,
            TestVerdict.FAIL,
            ExecutionMode.SANDBOX,
            "CONTINUITY_ASSERTION_FAILED",
            "1 required assertion(s) failed.",
            True,
            DIGEST_MANIFEST,
        ),
        (
            RunLifecycleStatus.BLOCKED,
            TestVerdict.BLOCKED,
            ExecutionMode.SANDBOX,
            "PREREQUISITE_MISSING",
            "Windows Sandbox is unavailable on this host.",
            False,
            None,
        ),
        (
            RunLifecycleStatus.INFRASTRUCTURE_ERROR,
            TestVerdict.ERROR,
            ExecutionMode.SANDBOX,
            "INCOMPLETE_ASSERTION_EVALUATION",
            "Required assertion was not evaluated.",
            True,
            None,
        ),
        (
            RunLifecycleStatus.TIMED_OUT,
            TestVerdict.ERROR,
            ExecutionMode.SANDBOX,
            "STEP_TIMED_OUT",
            "Guest upgrade exceeded timeout.",
            False,
            None,
        ),
        (
            RunLifecycleStatus.CANCELLED,
            TestVerdict.CANCELLED,
            ExecutionMode.SANDBOX,
            "RUN_CANCELLED",
            "User requested cancellation.",
            False,
            None,
        ),
        (
            RunLifecycleStatus.SIMULATED,
            TestVerdict.SIMULATED,
            ExecutionMode.SIMULATED,
            None,
            None,
            True,
            DIGEST_MANIFEST,
        ),
        (
            RunLifecycleStatus.FAILED,
            TestVerdict.FAIL,
            ExecutionMode.SIMULATED,
            "SIMULATED_FAILURE",
            "Simulated run exercised failure path.",
            True,
            None,
        ),
    ],
)
def test_export_all_non_passed_terminal_run_states(
    status: RunLifecycleStatus,
    verdict: TestVerdict,
    mode: ExecutionMode,
    error_code: str | None,
    error_summary: str | None,
    with_assertions: bool,
    manifest: str | None,
) -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run(
        status=status,
        verdict=verdict,
        execution_mode=mode,
        manifest_sha256=manifest,
        error_code=error_code,
        error_summary=error_summary,
    )
    artifact = _make_artifact("art_log", kind=ArtifactKind.LOG, relative_path="logs/run.log", media_type="text/plain")
    assertions: list[AssertionResult] = []
    if with_assertions:
        assertion_status = (
            AssertionStatus.FAIL
            if status is RunLifecycleStatus.FAILED
            else AssertionStatus.ERROR
            if status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
            else AssertionStatus.PASS
        )
        assertions.append(
            _make_assertion(
                "asr_1",
                status=assertion_status,
                evidence_ids=("art_log",),
            )
        )

    doc = build_report_document(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=assertions,
        artifacts=[artifact],
        limitations=["Simulated mode only."] if mode is ExecutionMode.SIMULATED else [],
        engine_version="0.1.0",
        schema_path=SCHEMA_PATH,
    )

    _schema_validator().validate(doc)
    assert doc["run"]["status"] == status.value
    assert doc["run"]["verdict"] == verdict.value
    assert doc["run"]["execution_mode"] == mode.value
    assert doc["run"]["error_code"] == error_code
    assert doc["run"]["error_summary"] == error_summary
    assert doc["integrity"]["manifest_sha256"] == (
        f"sha256:{manifest.lower()}" if manifest else None
    )


def test_export_covers_all_optional_outcomes_and_all_artifact_kinds_and_trusts() -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run(
        status=RunLifecycleStatus.INFRASTRUCTURE_ERROR,
        verdict=TestVerdict.ERROR,
        environment={},  # Missing optional metadata must become explicit null, never fabricated.
        manifest_sha256=None,
        error_code="ASSERTION_EVALUATION_ERROR",
        error_summary="One optional and one required check reported issues.",
    )

    artifacts = [
        _make_artifact(
            f"art_{idx}",
            kind=kind,
            relative_path=f"evidence/item_{idx}.dat",
            sha256=f"{idx:064x}",
            size_bytes=idx * 100,
            media_type="application/octet-stream",
            trusted_status=list(ArtifactTrustStatus)[idx % len(ArtifactTrustStatus)],
        )
        for idx, kind in enumerate(ArtifactKind, start=1)
    ]

    assertions = [
        _make_assertion(
            "asr_req_pass",
            assertion_id="req-pass",
            status=AssertionStatus.PASS,
            required=True,
            evidence_ids=("art_1",),
        ),
        _make_assertion(
            "asr_req_err",
            assertion_id="req-err",
            status=AssertionStatus.ERROR,
            required=True,
            expected=None,
            observed=None,
            evidence_ids=(),
            duration_ms=None,
        ),
        *[
            _make_assertion(
                f"asr_opt_{status.value.lower()}",
                assertion_id=f"opt-{status.value.lower()}",
                status=status,
                required=False,
                expected={"status": status.value},
                observed={"count": idx},
                evidence_ids=("art_2",),
            )
            for idx, status in enumerate(AssertionStatus)
        ],
    ]

    doc = build_report_document(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=assertions,
        artifacts=artifacts,
        limitations=[],
        engine_version="0.2.0-rc1",
        schema_path=SCHEMA_PATH,
    )

    _schema_validator().validate(doc)
    assert doc["environment"] == {
        "host_os": None,
        "host_build": None,
        "sandbox_adapter": None,
        "sandbox_network": None,
        "engine_version": "0.2.0-rc1",
    }
    assert doc["integrity"] == {"manifest_sha256": None}
    assert doc["summary"] == {
        "total_assertions": 7,
        "required_passed": 1,
        "required_failed": 0,
        "required_blocked": 0,
        "required_error": 1,
        "required_skipped": 0,
        "optional_passed": 1,
        "optional_failed": 1,
        "optional_blocked": 1,
        "optional_error": 1,
        "optional_skipped": 1,
    }
    assert {a["kind"] for a in doc["artifacts"]} == {k.value for k in ArtifactKind}
    assert {a["trusted_status"] for a in doc["artifacts"]} == {t.value for t in ArtifactTrustStatus}


def test_export_normalizes_non_utc_timestamps_and_integrates_with_run_state_machine() -> None:
    contract_doc = json.loads(
        (REPO_ROOT / "packages" / "contracts" / "examples" / "sample-notes.v1.contract.json").read_text(
            encoding="utf-8"
        )
    )
    loaded = load_contract_json(json.dumps(contract_doc))
    project = _make_project(project_id=loaded.contract.project.id)
    snapshot = ContractSnapshot(
        id="cnt_sample_notes",
        project_id=project.id,
        schema_version=loaded.contract.schema_version,
        sha256=loaded.sha256,
        content_json=json.dumps(contract_doc, sort_keys=True, separators=(",", ":")),
        created_at=T0 - timedelta(minutes=5),
    )
    from_rel, to_rel = _make_releases(project_id=project.id)
    plan = build_execution_plan(loaded, run_id="run_01JMACHINE01")

    plus_0530 = timezone(timedelta(hours=5, minutes=30))
    t_start = datetime(2026, 2, 10, 14, 30, 0, tzinfo=plus_0530)  # 09:00:00Z
    machine = RunStateMachine.create(
        run_id="run_01JMACHINE01",
        project_id=project.id,
        contract_snapshot_id=snapshot.id,
        from_release_id=from_rel.id,
        to_release_id=to_rel.id,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=t_start,
        plan=plan,
        environment={"host_os": "Windows 11 Pro", "sandbox_adapter": "windows-sandbox"},
    )

    step_time = t_start + timedelta(seconds=1)
    for step_status in (
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.STAGING,
        RunLifecycleStatus.STARTING_SANDBOX,
        RunLifecycleStatus.GUEST_BOOTSTRAP,
        RunLifecycleStatus.INSTALLING_BASELINE,
        RunLifecycleStatus.SEEDING_FIXTURES,
        RunLifecycleStatus.CAPTURING_BASELINE,
        RunLifecycleStatus.UPGRADING,
        RunLifecycleStatus.VERIFYING,
        RunLifecycleStatus.COLLECTING_EVIDENCE,
    ):
        machine.transition(step_status, occurred_at=step_time)
        step_time += timedelta(seconds=1)

    artifact = _make_artifact("art_machine_after", run_id=machine.run.id)
    results = [
        _make_assertion(
            f"asr_{planned.id}",
            run_id=machine.run.id,
            assertion_id=planned.id,
            status=AssertionStatus.PASS,
            required=planned.required,
            evidence_ids=("art_machine_after",),
        )
        for planned in plan.assertions
    ]
    machine.complete_with_assertions(
        results,
        occurred_at=t_start + timedelta(seconds=60),
        manifest_sha256=DIGEST_MANIFEST,
    )

    exported = export_report_json(
        run=machine.run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=machine.assertion_results,
        artifacts=[artifact],
        limitations=["Guest networking disabled."],
        engine_version="0.1.0",
        schema_path=SCHEMA_PATH,
        summary=machine.summary,
    )
    parsed = json.loads(exported)
    _schema_validator().validate(parsed)
    assert parsed["run"]["started_at"] == "2026-02-10T09:00:00Z"
    assert parsed["run"]["finished_at"] == "2026-02-10T09:01:00Z"
    assert parsed["run"]["duration_ms"] == 60_000
    assert parsed["summary"] == machine.summary.to_dict()  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# Consistency & relationship failures
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("active_status", sorted(ACTIVE_RUN_STATUSES, key=lambda s: s.value))
def test_rejects_active_run(active_status: RunLifecycleStatus) -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    active_run = _make_run(
        status=active_status,
        verdict=None,
        finished_at=None,
        manifest_sha256=None,
    )

    with pytest.raises(ReportValidationError) as exc_info:
        build_report_document(
            run=active_run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_info.value.code == "REPORT_ACTIVE_RUN_REJECTED"


def test_rejects_cross_entity_relationship_mismatches() -> None:
    project = _make_project()
    other_project = _make_project(project_id="other-project")
    snapshot = _make_snapshot()
    other_snapshot = _make_snapshot(snapshot_id="cnt_other", project_id="other-project")
    same_proj_other_snapshot = _make_snapshot(snapshot_id="cnt_other_same_proj", project_id=project.id)
    from_rel, to_rel = _make_releases()
    other_from_rel = _make_releases(project_id="other-project", from_id="rel_01JFROM")[0]
    other_to_rel = _make_releases(project_id="other-project", to_id="rel_01JTO")[1]
    wrong_id_from_rel = _make_releases(from_id="rel_wrong_from")[0]
    wrong_id_to_rel = _make_releases(to_id="rel_wrong_to")[1]
    run = _make_run()
    artifact = _make_artifact()
    assertion = _make_assertion()

    bad_cases = [
        ("run/project mismatch", {"project": other_project}),
        ("contract snapshot id mismatch", {"contract_snapshot": same_proj_other_snapshot}),
        ("contract snapshot/project mismatch", {"contract_snapshot": other_snapshot}),
        ("wrong from_release id", {"from_release": wrong_id_from_rel}),
        ("wrong to_release id", {"to_release": wrong_id_to_rel}),
        ("from_release from other project", {"from_release": other_from_rel}),
        ("to_release from other project", {"to_release": other_to_rel}),
    ]
    for label, overrides in bad_cases:
        kwargs: dict[str, Any] = {
            "run": run,
            "project": project,
            "contract_snapshot": snapshot,
            "from_release": from_rel,
            "to_release": to_rel,
            "assertion_results": [assertion],
            "artifacts": [artifact],
            "engine_version": "0.1.0",
            "schema_path": SCHEMA_PATH,
        }
        kwargs.update(overrides)
        with pytest.raises(ReportRelationshipError, match=".") as exc_info:
            build_report_document(**kwargs)
        assert exc_info.value.code == "REPORT_RELATIONSHIP_ERROR", label


def test_rejects_assertion_artifact_and_evidence_inconsistencies() -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run()
    art1 = _make_artifact("art_1")
    art2 = _make_artifact("art_2", relative_path="evidence/state/other.json", sha256=DIGEST_ART_2)

    # Duplicate assertion result id
    with pytest.raises(ReportValidationError) as exc_dup_res:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[
                _make_assertion("asr_dup", assertion_id="a-1", evidence_ids=("art_1",)),
                _make_assertion("asr_dup", assertion_id="a-2", evidence_ids=("art_1",)),
            ],
            artifacts=[art1],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_dup_res.value.code == "REPORT_DUPLICATE_ASSERTION_RESULT_ID"

    # Duplicate contract assertion_id
    with pytest.raises(ReportValidationError) as exc_dup_aid:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[
                _make_assertion("asr_1", assertion_id="same-id", evidence_ids=("art_1",)),
                _make_assertion("asr_2", assertion_id="same-id", evidence_ids=("art_1",)),
            ],
            artifacts=[art1],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_dup_aid.value.code == "REPORT_DUPLICATE_ASSERTION_ID"

    # Assertion belonging to another run
    with pytest.raises(ReportRelationshipError) as exc_asr_run:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[_make_assertion("asr_1", run_id="run_other", evidence_ids=("art_1",))],
            artifacts=[art1],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_asr_run.value.code == "REPORT_ASSERTION_RUN_MISMATCH"

    # Duplicate artifact id
    with pytest.raises(ReportValidationError) as exc_dup_art:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[_make_assertion("asr_1", evidence_ids=("art_1",))],
            artifacts=[art1, _make_artifact("art_1", relative_path="evidence/dup.json")],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_dup_art.value.code == "REPORT_DUPLICATE_ARTIFACT_ID"

    # Artifact belonging to another run
    with pytest.raises(ReportRelationshipError) as exc_art_run:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[_make_assertion("asr_1", evidence_ids=())],
            artifacts=[art1, _make_artifact("art_other", run_id="run_other")],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_art_run.value.code == "REPORT_ARTIFACT_RUN_MISMATCH"

    # Missing evidence reference (never silently removed)
    with pytest.raises(ReportRelationshipError) as exc_missing_ev:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[
                _make_assertion("asr_1", evidence_ids=("art_1", "art_missing")),
            ],
            artifacts=[art1, art2],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_missing_ev.value.code == "REPORT_MISSING_EVIDENCE_REFERENCE"


def test_rejects_invalid_passed_reports_and_summary_mismatch() -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run(status=RunLifecycleStatus.PASSED, verdict=TestVerdict.PASS)
    artifact = _make_artifact()

    # Empty assertions on PASSED run
    with pytest.raises(ReportValidationError) as exc_empty:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[],
            artifacts=[artifact],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_empty.value.code == "REPORT_INVALID_PASSED_RUN"

    # Only optional passing assertions (no required assertion)
    with pytest.raises(ReportValidationError) as exc_opt_only:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[_make_assertion("asr_opt", required=False)],
            artifacts=[artifact],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_opt_only.value.code == "REPORT_INVALID_PASSED_RUN"

    # Required FAIL/BLOCKED/ERROR/SKIPPED assertion on PASSED run
    for bad_status in (
        AssertionStatus.FAIL,
        AssertionStatus.BLOCKED,
        AssertionStatus.ERROR,
        AssertionStatus.SKIPPED,
    ):
        with pytest.raises(ReportValidationError) as exc_req_bad:
            build_report_document(
                run=run,
                project=project,
                contract_snapshot=snapshot,
                from_release=from_rel,
                to_release=to_rel,
                assertion_results=[_make_assertion("asr_req", status=bad_status, required=True)],
                artifacts=[artifact],
                engine_version="0.1.0",
                schema_path=SCHEMA_PATH,
            )
        assert exc_req_bad.value.code == "REPORT_INVALID_PASSED_RUN"

    # Caller summary disagrees with assertion results
    bad_summary = RunSummary(
        total_assertions=2,
        required_passed=2,
        required_failed=0,
        required_blocked=0,
        required_error=0,
        required_skipped=0,
        optional_passed=0,
        optional_failed=0,
        optional_blocked=0,
        optional_error=0,
        optional_skipped=0,
    )
    with pytest.raises(ReportValidationError) as exc_sum:
        build_report_document(
            run=run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[_make_assertion("asr_req")],
            artifacts=[artifact],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
            summary=bad_summary,
        )
    assert exc_sum.value.code == "REPORT_SUMMARY_MISMATCH"


def test_rejects_invalid_environment_and_limitations() -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    artifact = _make_artifact()
    assertion = _make_assertion()

    # Simulated run claiming windows-sandbox
    sim_run_bad_adapter = _make_run(
        status=RunLifecycleStatus.SIMULATED,
        verdict=TestVerdict.SIMULATED,
        execution_mode=ExecutionMode.SIMULATED,
        environment={"sandbox_adapter": "windows-sandbox", "sandbox_network": "disabled"},
    )
    with pytest.raises(ReportValidationError) as exc_sim:
        build_report_document(
            run=sim_run_bad_adapter,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[assertion],
            artifacts=[artifact],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_sim.value.code == "REPORT_INVALID_ENVIRONMENT"

    # Sandbox run claiming simulated adapter
    sandbox_run_bad_adapter = _make_run(
        environment={"sandbox_adapter": "simulated", "sandbox_network": "disabled"},
    )
    with pytest.raises(ReportValidationError) as exc_sbx:
        build_report_document(
            run=sandbox_run_bad_adapter,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[assertion],
            artifacts=[artifact],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_sbx.value.code == "REPORT_INVALID_ENVIRONMENT"

    # Schema rejects invalid allowlisted environment values
    for bad_env in (
        {"host_os": 123},
        {"host_os": ""},
        {"host_build": True},
        {"sandbox_adapter": "bad..id"},
        {"sandbox_network": "enabled"},
    ):
        bad_run = _make_run(environment=bad_env)
        with pytest.raises(ReportSchemaValidationError):
            build_report_document(
                run=bad_run,
                project=project,
                contract_snapshot=snapshot,
                from_release=from_rel,
                to_release=to_rel,
                assertion_results=[assertion],
                artifacts=[artifact],
                engine_version="0.1.0",
                schema_path=SCHEMA_PATH,
            )

    # Limitations reject non-strings and invalid text rather than coercing
    valid_run = _make_run()
    for bad_limitations in (
        [123],  # type: ignore[list-item]
        [None],  # type: ignore[list-item]
        [RunLifecycleStatus.PASSED],  # type: ignore[list-item]
        ["   "],
        ["line\nbreak"],
        ["x" * 513],
        ["ok"] * 65,
    ):
        with pytest.raises(ReportValidationError) as exc_lim:
            build_report_document(
                run=valid_run,
                project=project,
                contract_snapshot=snapshot,
                from_release=from_rel,
                to_release=to_rel,
                assertion_results=[assertion],
                artifacts=[artifact],
                limitations=bad_limitations,
                engine_version="0.1.0",
                schema_path=SCHEMA_PATH,
            )
        assert exc_lim.value.code == "REPORT_INVALID_LIMITATIONS"


# ---------------------------------------------------------------------------
# Schema configuration, caching, validation & fail-closed behavior
# ---------------------------------------------------------------------------


def test_explicit_schema_config_options_work_outside_repo_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    packaged_dir = tmp_path / "bundled_resources" / "schemas"
    packaged_dir.mkdir(parents=True)
    copied_schema = packaged_dir / "upgradeproof.report.v1.schema.json"
    shutil.copy2(SCHEMA_PATH, copied_schema)

    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run()
    artifact = _make_artifact()
    assertion = _make_assertion()

    # Directory-based config
    dir_cfg = ReportSchemaConfig.from_directory(packaged_dir)
    doc_from_dir = build_report_document(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[assertion],
        artifacts=[artifact],
        engine_version="0.1.0",
        schema_config=dir_cfg,
    )

    # Environment-variable config
    monkeypatch.setenv(DEFAULT_REPORT_SCHEMA_ENV_VAR, str(copied_schema))
    env_cfg = ReportSchemaConfig.from_env()
    doc_from_env = build_report_document(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[assertion],
        artifacts=[artifact],
        engine_version="0.1.0",
        schema_config=env_cfg,
    )

    # Workspace helper config (explicit opt-in)
    ws_cfg = ReportSchemaConfig.from_workspace_default()
    assert ws_cfg.resolved_schema_path == default_report_v1_schema_path()
    assert doc_from_dir == doc_from_env


def test_schema_loading_caches_safely_and_detects_modifications(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    schema_copy = tmp_path / "upgradeproof.report.v1.schema.json"
    shutil.copy2(SCHEMA_PATH, schema_copy)
    config = ReportSchemaConfig.from_path(schema_copy)

    check_calls = 0
    original_check_schema = Draft202012Validator.check_schema

    def counting_check_schema(schema: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal check_calls
        check_calls += 1
        return original_check_schema(schema, *args, **kwargs)

    monkeypatch.setattr(Draft202012Validator, "check_schema", counting_check_schema)

    loaded1 = load_report_schema(config)
    loaded2 = load_report_schema(config)
    assert check_calls == 1
    assert loaded1.validator is loaded2.validator

    # Mutating returned schema copy cannot corrupt cached validator or future reads
    mutated = loaded1.schema
    mutated["properties"]["report_schema_version"]["const"] = 999
    assert loaded2.schema["properties"]["report_schema_version"]["const"] == 1

    # Deleting the schema file causes immediate fail-closed error (never stale cache)
    schema_copy.unlink()
    with pytest.raises(ReportSchemaError) as exc_deleted:
        load_report_schema(config)
    assert exc_deleted.value.code == "REPORT_SCHEMA_NOT_FOUND"


def test_configuration_and_schema_loading_fail_closed_without_leaking_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run()

    # Missing schema config
    with pytest.raises(ReportConfigurationError):
        ReportExporter(engine_version="0.1.0")

    # Conflicting schema_config and schema_path
    with pytest.raises(ReportConfigurationError):
        ReportExporter(
            engine_version="0.1.0",
            schema_config=ReportSchemaConfig.from_path(SCHEMA_PATH),
            schema_path=SCHEMA_PATH,
        )

    # Unsupported report_schema_version (including bool True == 1 trap)
    for bad_ver in (2, 0, True, "1"):
        with pytest.raises(ReportConfigurationError):
            ReportSchemaConfig.from_path(SCHEMA_PATH, report_schema_version=bad_ver)  # type: ignore[arg-type]

    # Invalid engine_version or indent
    with pytest.raises(ReportConfigurationError):
        ReportExporter(engine_version="", schema_path=SCHEMA_PATH)
    with pytest.raises(ReportConfigurationError):
        ReportExporter(engine_version="0.1.0", schema_path=SCHEMA_PATH, indent=True)  # type: ignore[arg-type]
    with pytest.raises(ReportConfigurationError):
        ReportExporter(engine_version="0.1.0", schema_path=SCHEMA_PATH, indent=-1)

    # Missing env var
    monkeypatch.delenv(DEFAULT_REPORT_SCHEMA_ENV_VAR, raising=False)
    with pytest.raises(ReportConfigurationError):
        ReportSchemaConfig.from_env()

    # Missing schema file on disk — error must NOT leak filesystem path
    secret_dir = tmp_path / "Users" / "AliceSecret" / "private"
    secret_dir.mkdir(parents=True)
    missing_file = secret_dir / "missing.schema.json"
    with pytest.raises(ReportSchemaError) as exc_missing:
        ReportExporter(engine_version="0.1.0", schema_path=missing_file)
    assert exc_missing.value.code == "REPORT_SCHEMA_NOT_FOUND"
    assert "AliceSecret" not in str(exc_missing.value)
    assert str(tmp_path) not in str(exc_missing.value)

    # Malformed JSON schema
    malformed = secret_dir / "malformed.schema.json"
    malformed.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ReportSchemaError) as exc_malformed:
        ReportExporter(engine_version="0.1.0", schema_path=malformed)
    assert exc_malformed.value.code == "REPORT_SCHEMA_INVALID"
    assert "AliceSecret" not in str(exc_malformed.value)

    # Invalid Draft 2020-12 schema
    bad_schema = secret_dir / "bad-draft.schema.json"
    bad_schema.write_text(
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "not-a-valid-type",
                "properties": {"report_schema_version": {"const": 1}},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ReportSchemaError) as exc_bad_schema:
        ReportExporter(engine_version="0.1.0", schema_path=bad_schema)
    assert exc_bad_schema.value.code == "REPORT_SCHEMA_INVALID"
    assert "AliceSecret" not in str(exc_bad_schema.value)

    # Schema declaring unsupported report_schema_version = 2
    v2_schema = secret_dir / "v2.schema.json"
    v2_doc = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    v2_doc["properties"]["report_schema_version"]["const"] = 2
    v2_schema.write_text(json.dumps(v2_doc), encoding="utf-8")
    with pytest.raises(ReportSchemaError) as exc_v2:
        ReportExporter(engine_version="0.1.0", schema_path=v2_schema)
    assert exc_v2.value.code == "REPORT_SCHEMA_VERSION_UNSUPPORTED"
    assert "AliceSecret" not in str(exc_v2.value)

    # Invalid generated document fails validate_report_document (calendar date & bad sha256)
    valid_doc = build_report_document(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[_make_assertion()],
        artifacts=[_make_artifact()],
        engine_version="0.1.0",
        schema_path=SCHEMA_PATH,
    )
    bad_ts_doc = copy.deepcopy(valid_doc)
    bad_ts_doc["run"]["started_at"] = "2026-02-30T10:00:00Z"
    with pytest.raises(ReportSchemaValidationError):
        validate_report_document(bad_ts_doc, schema_path=SCHEMA_PATH)

    bad_sha_doc = copy.deepcopy(valid_doc)
    bad_sha_doc["contract"]["sha256"] = "sha256:" + ("A" * 64)
    with pytest.raises(ReportSchemaValidationError):
        validate_report_document(bad_sha_doc, schema_path=SCHEMA_PATH)

    # Tampered domain model with non-canonical sha256 or bad timestamp fails before returning
    tampered_run = _make_run()
    object.__setattr__(tampered_run, "manifest_sha256", "A" * 64)
    with pytest.raises(ReportValidationError) as exc_tampered_sha:
        build_report_document(
            run=tampered_run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[_make_assertion()],
            artifacts=[_make_artifact()],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_tampered_sha.value.code == "REPORT_INVALID_SHA256"

    tampered_ts_run = _make_run()
    object.__setattr__(tampered_ts_run, "finished_at", T0 - timedelta(seconds=1))
    with pytest.raises(ReportValidationError) as exc_tampered_ts:
        build_report_document(
            run=tampered_ts_run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[_make_assertion()],
            artifacts=[_make_artifact()],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    assert exc_tampered_ts.value.code == "REPORT_INVALID_TIMESTAMP"


# ---------------------------------------------------------------------------
# Determinism, serialization & security/privacy
# ---------------------------------------------------------------------------


def test_deterministic_serialization_unicode_nulls_and_nested_values() -> None:
    project = _make_project(name="Café Notes — 日本語テスト 🚀")
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run(manifest_sha256=None, error_code=None, error_summary=None)
    artifact = _make_artifact()

    nested_expected_a = {
        "z_key": [True, False, None, 0, 3.5, ""],
        "a_key": {"nested_b": "Café ☕", "nested_a": [1, 2, 3]},
    }
    nested_expected_b = {
        "a_key": {"nested_a": [1, 2, 3], "nested_b": "Café ☕"},
        "z_key": [True, False, None, 0, 3.5, ""],
    }
    assertion_a = _make_assertion(
        "asr_unicode",
        assertion_id="unicode-check",
        expected=nested_expected_a,
        observed=None,
        message="Verified Café ☕ records — αβγ.",
        duration_ms=None,
    )
    assertion_b = _make_assertion(
        "asr_unicode",
        assertion_id="unicode-check",
        expected=nested_expected_b,
        observed=None,
        message="Verified Café ☕ records — αβγ.",
        duration_ms=None,
    )

    exporter = ReportExporter(engine_version="0.1.0", schema_path=SCHEMA_PATH)
    json_1 = exporter.export_json(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[assertion_a],
        artifacts=[artifact],
        limitations=["UTF-8 limitation: αβγ — 日本語."],
    )
    json_2 = exporter.export_json(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[assertion_b],
        artifacts=[artifact],
        limitations=["UTF-8 limitation: αβγ — 日本語."],
    )

    assert json_1 == json_2
    assert "Café Notes — 日本語テスト 🚀" in json_1
    assert "\\u" not in json_1
    assert json_1.encode("utf-8").decode("utf-8") == json_1

    round_tripped = json.loads(json_1)
    _schema_validator().validate(round_tripped)
    assert round_tripped["assertions"][0]["expected"] == nested_expected_a
    assert round_tripped["assertions"][0]["observed"] is None
    assert round_tripped["assertions"][0]["duration_ms"] is None
    assert round_tripped["run"]["error_code"] is None
    assert round_tripped["run"]["error_summary"] is None
    assert round_tripped["integrity"]["manifest_sha256"] is None

    # Pretty-printed export remains valid and round-trips identically
    pretty_json = exporter.export_json(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[assertion_a],
        artifacts=[artifact],
        limitations=["UTF-8 limitation: αβγ — 日本語."],
        indent=2,
    )
    assert "\n" in pretty_json
    assert json.loads(pretty_json) == round_tripped


def test_preserves_input_array_ordering_and_exporter_properties() -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run()

    art_b = _make_artifact("art_z_second", relative_path="evidence/z.json", sha256=DIGEST_ART_2)
    art_a = _make_artifact("art_a_first", relative_path="evidence/a.json", sha256=DIGEST_ART_1)
    asr_b = _make_assertion(
        "asr_z_second",
        assertion_id="z-check",
        expected={"arr": [3, 1, 2]},
        observed={"arr": [9, 8, 7]},
        evidence_ids=("art_z_second", "art_a_first"),
    )
    asr_a = _make_assertion(
        "asr_a_first",
        assertion_id="a-check",
        expected=[10, 5, 20],
        observed=[10, 5, 20],
        evidence_ids=("art_a_first",),
    )

    cfg = ReportSchemaConfig.from_path(SCHEMA_PATH)
    exporter = ReportExporter(engine_version="0.1.0", schema_config=cfg, indent=2)
    assert exporter.engine_version == "0.1.0"
    assert exporter.schema_config == cfg
    assert exporter.report_schema_version == 1
    assert exporter.indent == 2

    exported = exporter.export_json(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[asr_b, asr_a],
        artifacts=[art_b, art_a],
        limitations=["Second item first", "First item second"],
    )
    doc = json.loads(exported)
    assert [a["id"] for a in doc["assertions"]] == ["asr_z_second", "asr_a_first"]
    assert [a["id"] for a in doc["artifacts"]] == ["art_z_second", "art_a_first"]
    assert doc["assertions"][0]["evidence_ids"] == ["art_z_second", "art_a_first"]
    assert doc["assertions"][0]["expected"] == {"arr": [3, 1, 2]}
    assert doc["assertions"][1]["expected"] == [10, 5, 20]
    assert doc["limitations"] == ["Second item first", "First item second"]


def test_rejects_invalid_input_types_and_tampered_schema_variants(tmp_path: Path) -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run()
    artifact = _make_artifact()
    assertion = _make_assertion()

    bad_type_cases = [
        {"run": "not-a-run"},
        {"project": None},
        {"contract_snapshot": {}},
        {"from_release": "1.0.0"},
        {"to_release": 2},
        {"assertion_results": "not-a-sequence"},
        {"artifacts": {"art_1": artifact}},
        {"limitations": "single-string-not-sequence"},
        {"summary": {"total_assertions": 1}},
    ]
    for overrides in bad_type_cases:
        kwargs: dict[str, Any] = {
            "run": run,
            "project": project,
            "contract_snapshot": snapshot,
            "from_release": from_rel,
            "to_release": to_rel,
            "assertion_results": [assertion],
            "artifacts": [artifact],
            "engine_version": "0.1.0",
            "schema_path": SCHEMA_PATH,
        }
        kwargs.update(overrides)
        with pytest.raises(ReportValidationError) as exc_info:
            build_report_document(**kwargs)
        assert exc_info.value.code == "REPORT_INVALID_INPUT"

    # Config validation edge cases
    with pytest.raises(ReportConfigurationError):
        ReportSchemaConfig()
    with pytest.raises(ReportConfigurationError):
        ReportSchemaConfig(schema_path=SCHEMA_PATH, schema_dir=SCHEMA_PATH.parent)
    with pytest.raises(ReportConfigurationError):
        ReportSchemaConfig.from_path("   ")
    with pytest.raises(ReportConfigurationError):
        ReportSchemaConfig.from_path("bad\npath.json")

    # Directory passed as schema_path, empty schema file, wrong dialect, missing const
    with pytest.raises(ReportSchemaError) as exc_dir:
        ReportExporter(engine_version="0.1.0", schema_path=tmp_path)
    assert exc_dir.value.code == "REPORT_SCHEMA_IO_ERROR"

    empty_schema = tmp_path / "empty.schema.json"
    empty_schema.write_text("", encoding="utf-8")
    with pytest.raises(ReportSchemaError) as exc_empty:
        ReportExporter(engine_version="0.1.0", schema_path=empty_schema)
    assert exc_empty.value.code == "REPORT_SCHEMA_INVALID"

    wrong_dialect = tmp_path / "wrong-dialect.schema.json"
    wrong_dialect.write_text(json.dumps({"$schema": "http://json-schema.org/draft-07/schema#"}), encoding="utf-8")
    with pytest.raises(ReportSchemaError) as exc_dialect:
        ReportExporter(engine_version="0.1.0", schema_path=wrong_dialect)
    assert exc_dialect.value.code == "REPORT_SCHEMA_INVALID"

    missing_const = tmp_path / "missing-const.schema.json"
    missing_const.write_text(
        json.dumps(
            {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "properties": {},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ReportSchemaError) as exc_const:
        ReportExporter(engine_version="0.1.0", schema_path=missing_const)
    assert exc_const.value.code == "REPORT_SCHEMA_INVALID"


@pytest.mark.parametrize(
    "fixture_path",
    sorted((REPO_ROOT / "packages" / "reports" / "fixtures" / "valid").glob("*.json")),
    ids=lambda p: p.name,
)
def test_golden_valid_fixtures_reconstruct_and_export_schema_valid_reports(fixture_path: Path) -> None:
    golden = json.loads(fixture_path.read_text(encoding="utf-8"))
    run_data = golden["run"]
    proj_data = golden["project"]
    upg_data = golden["upgrade"]
    env_data = golden["environment"]
    contract_data = golden["contract"]

    project = Project(
        id=proj_data["id"],
        name=proj_data["name"],
        application_id=proj_data["application_id"],
        project_root=r"C:\Users\Alice\LocalCheckout",
        created_at=T0 - timedelta(days=3),
        updated_at=T0 - timedelta(days=2),
    )
    contract_payload = {"schema_version": contract_data["schema_version"], "fixture": fixture_path.name}
    raw_contract = json.dumps(contract_payload, sort_keys=True, separators=(",", ":"))
    snapshot = ContractSnapshot(
        id="cnt_golden_snapshot",
        project_id=project.id,
        schema_version=contract_data["schema_version"],
        sha256=compute_canonical_contract_sha256(contract_payload),
        content_json=raw_contract,
        created_at=T0 - timedelta(days=1),
    )
    from_rel = Release(
        id="rel_golden_from",
        project_id=project.id,
        version=upg_data["from_version"],
        artifact_relative_path="installers/from.exe",
        artifact_sha256=upg_data["from_artifact_sha256"],
        artifact_size_bytes=1024,
        installer_adapter=upg_data["from_installer_adapter"],
        created_at=T0 - timedelta(hours=2),
    )
    to_rel = Release(
        id="rel_golden_to",
        project_id=project.id,
        version=upg_data["to_version"],
        artifact_relative_path="installers/to.exe",
        artifact_sha256=upg_data["to_artifact_sha256"],
        artifact_size_bytes=2048,
        installer_adapter=upg_data["to_installer_adapter"],
        created_at=T0 - timedelta(hours=1),
    )
    run = TestRun(
        id=run_data["id"],
        project_id=project.id,
        contract_snapshot_id=snapshot.id,
        from_release_id=from_rel.id,
        to_release_id=to_rel.id,
        status=run_data["status"],
        verdict=run_data["verdict"],
        execution_mode=run_data["execution_mode"],
        started_at=run_data["started_at"],
        finished_at=run_data["finished_at"],
        environment=env_data,
        manifest_sha256=golden["integrity"]["manifest_sha256"],
        error_code=run_data.get("error_code"),
        error_summary=run_data.get("error_summary"),
    )
    artifacts = [ArtifactRecord.from_dict(item) for item in golden["artifacts"]]
    assertions = [
        AssertionResult.from_dict({**item, "run_id": run.id})
        for item in golden["assertions"]
    ]

    exported = export_report_json(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=assertions,
        artifacts=artifacts,
        limitations=golden["limitations"],
        engine_version=env_data["engine_version"],
        schema_path=SCHEMA_PATH,
        summary=RunSummary.from_dict(golden["summary"]),
    )
    doc = json.loads(exported)
    _schema_validator().validate(doc)
    assert doc["run"]["status"] == run_data["status"]
    assert doc["run"]["verdict"] == run_data["verdict"]
    assert doc["run"]["duration_ms"] == run_data["duration_ms"]
    assert doc["summary"] == golden["summary"]
    assert doc["limitations"] == golden["limitations"]
    assert doc["integrity"] == golden["integrity"]


def test_rejects_nan_infinity_and_non_json_objects_without_stringification() -> None:
    project = _make_project()
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run()
    artifact = _make_artifact()

    for bad_num in (float("nan"), float("inf"), float("-inf")):
        assert not math.isfinite(bad_num)
        tampered_assertion = _make_assertion()
        object.__setattr__(tampered_assertion, "observed", {"bad": bad_num})
        with pytest.raises(ReportSerializationError):
            export_report_json(
                run=run,
                project=project,
                contract_snapshot=snapshot,
                from_release=from_rel,
                to_release=to_rel,
                assertion_results=[tampered_assertion],
                artifacts=[artifact],
                engine_version="0.1.0",
                schema_path=SCHEMA_PATH,
            )

    class CustomUnserializable:
        def __str__(self) -> str:
            return "must-never-be-stringified"

    for bad_obj in (CustomUnserializable(), {1, 2, 3}, T0, Path("evidence/x.json"), b"raw-bytes", {1: "int-key"}):
        tampered_assertion = _make_assertion()
        object.__setattr__(tampered_assertion, "expected", bad_obj)
        with pytest.raises(ReportSerializationError):
            export_report_json(
                run=run,
                project=project,
                contract_snapshot=snapshot,
                from_release=from_rel,
                to_release=to_rel,
                assertion_results=[tampered_assertion],
                artifacts=[artifact],
                engine_version="0.1.0",
                schema_path=SCHEMA_PATH,
            )

    circular: dict[str, Any] = {}
    circular["self"] = circular
    with pytest.raises(ReportSerializationError):
        serialize_report_json(circular)


def test_privacy_and_security_exclusions_verified() -> None:
    secret_profile_root = r"C:\Users\AlicePrivateProfile\Documents\MySecretRepo"
    project = _make_project(project_root=secret_profile_root)
    snapshot = _make_snapshot()
    from_rel, to_rel = _make_releases()
    run = _make_run(
        environment={
            "host_os": "Windows 11 Pro",
            "sandbox_adapter": "windows-sandbox",
            "USERPROFILE": r"C:\Users\AlicePrivateProfile",
            "HOME": "/home/alice_private",
            "APPDATA": r"C:\Users\AlicePrivateProfile\AppData\Roaming",
            "SECRET_KEY": "super-sensitive-token",
        }
    )
    artifact = _make_artifact()
    assertion = _make_assertion()

    exported = export_report_json(
        run=run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=[assertion],
        artifacts=[artifact],
        engine_version="0.1.0",
        schema_path=SCHEMA_PATH,
    )

    for forbidden in (
        "AlicePrivateProfile",
        "MySecretRepo",
        "project_root",
        "USERPROFILE",
        "APPDATA",
        "SECRET_KEY",
        "super-sensitive-token",
        "alice_private",
        "must-not-embed-full-contract-json",
        "content_json",
        "content_base64",
    ):
        assert forbidden not in exported

    # Verify structured IPC error dict omits host details & paths on schema failure
    bad_env_run = _make_run(environment={"host_os": r"C:\Users\AlicePrivateProfile\very_long_" + "x" * 150})
    with pytest.raises(ReportExportError) as exc_info:
        export_report_json(
            run=bad_env_run,
            project=project,
            contract_snapshot=snapshot,
            from_release=from_rel,
            to_release=to_rel,
            assertion_results=[assertion],
            artifacts=[artifact],
            engine_version="0.1.0",
            schema_path=SCHEMA_PATH,
        )
    err_dict = exc_info.value.to_error_dict()
    assert err_dict["code"] == "REPORT_SCHEMA_VALIDATION_FAILED"
    assert "AlicePrivateProfile" not in json.dumps(err_dict)
    assert str(SCHEMA_PATH) not in json.dumps(err_dict)
