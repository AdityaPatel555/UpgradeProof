"""Unit, serialization, boundary, and invalid-state tests for Python domain models (UP-013)."""

from __future__ import annotations

import json
import math
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from upgradeproof.contracts import InstallerAdapter, compute_canonical_contract_sha256
from upgradeproof.domain import (
    ACTIVE_RUN_STATUSES,
    TERMINAL_RUN_STATUSES,
    ArtifactKind,
    ArtifactRecord,
    ArtifactTrustStatus,
    AssertionResult,
    AssertionStatus,
    ContractSnapshot,
    DomainValidationError,
    ExecutionMode,
    Project,
    Release,
    ReleasePair,
    RunEvent,
    RunLifecycleStatus,
    RunSummary,
    TestRun,
    TestVerdict,
    evaluate_assertion_verdict,
)

UTC = timezone.utc
T0 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)
T1 = datetime(2026, 1, 1, 10, 5, 0, tzinfo=UTC)
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64


def _sample_project() -> Project:
    return Project(
        id="proj_samplenotes",
        name="Sample Notes",
        application_id="com.upgradeproof.samplenotes",
        project_root="D:/Projects/SampleNotes",
        created_at=T0,
        updated_at=T0,
    )


def _sample_snapshot(project_id: str = "proj_samplenotes") -> ContractSnapshot:
    payload = {"schema_version": 1, "project": {"id": "sample-notes"}}
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = compute_canonical_contract_sha256(payload)
    return ContractSnapshot(
        id="cnt_01J001",
        project_id=project_id,
        schema_version=1,
        sha256=digest,
        content_json=raw,
        created_at=T0,
    )


def _sample_release(
    release_id: str,
    version: str,
    *,
    project_id: str = "proj_samplenotes",
    digest: str = DIGEST_A,
) -> Release:
    return Release(
        id=release_id,
        project_id=project_id,
        version=version,
        artifact_relative_path=f"artifacts/sample-{version}.exe",
        artifact_sha256=digest,
        artifact_size_bytes=2048,
        installer_adapter=InstallerAdapter.TAURI_NSIS,
        created_at=T0,
    )


def test_round_trip_serialization_and_deserialization_for_all_models() -> None:
    project = _sample_project().with_archived(T1)
    assert Project.from_json(project.to_json()) == project
    assert Project.from_dict(project.to_dict()) == project

    snapshot = _sample_snapshot()
    assert ContractSnapshot.from_json(snapshot.to_json()) == snapshot
    assert ContractSnapshot.from_dict(snapshot.to_dict()) == snapshot

    rel_v1 = _sample_release("rel_01J1", "1.0.0", digest=DIGEST_A)
    rel_v2 = _sample_release("rel_01J2", "2.0.0", digest=DIGEST_B)
    assert Release.from_json(rel_v1.to_json()) == rel_v1
    assert Release.from_dict(rel_v2.to_dict()) == rel_v2

    active_run = TestRun.create_initial(
        id="run_01JACTIVE",
        project_id=project.id,
        contract_snapshot_id=snapshot.id,
        from_release_id=rel_v1.id,
        to_release_id=rel_v2.id,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        environment={"host_os": "Windows 11", "sandbox_network": "disabled"},
    )
    assert active_run.status is RunLifecycleStatus.CREATED
    assert active_run.verdict is None
    assert active_run.duration_ms is None
    assert TestRun.from_json(active_run.to_json()) == active_run

    completed_run = TestRun(
        id="run_01JDONE",
        project_id=project.id,
        contract_snapshot_id=snapshot.id,
        from_release_id=rel_v1.id,
        to_release_id=rel_v2.id,
        status=RunLifecycleStatus.PASSED,
        verdict=TestVerdict.PASS,
        execution_mode=ExecutionMode.SANDBOX,
        started_at="2026-01-01T10:00:00Z",  # type: ignore[arg-type]
        finished_at="2026-01-01T10:05:00+00:00",  # type: ignore[arg-type]
        environment={"host_os": "Windows 11", "nested": {"build": 26300}},
        manifest_sha256=DIGEST_A.upper(),
    )
    assert completed_run.duration_ms == 300_000
    assert completed_run.manifest_sha256 == f"sha256:{DIGEST_A}"
    assert TestRun.from_json(completed_run.to_json()) == completed_run

    assertion = AssertionResult(
        id="asr_01J1",
        run_id=completed_run.id,
        assertion_id="records-preserved",
        status=AssertionStatus.PASS,
        required=True,
        expected={"record_count": 24, "tags": ["a", "b"]},
        observed={"record_count": 24, "tags": ["a", "b"]},
        message="All 24 records preserved.",
        evidence_ids=("art_01J1",),
        duration_ms=12,
    )
    assert AssertionResult.from_json(assertion.to_json()) == assertion

    event = RunEvent(
        id="evt_01J1",
        run_id=completed_run.id,
        sequence=1,
        occurred_at=T0,
        event_type="run.created",
        payload={"status": "CREATED", "nested": {"seq": 1}},
    )
    assert RunEvent.from_json(event.to_json()) == event

    artifact = ArtifactRecord(
        id="art_01J1",
        run_id=completed_run.id,
        kind=ArtifactKind.STATE_SNAPSHOT,
        relative_path="evidence\\state\\after.json",
        sha256=DIGEST_B,
        size_bytes=1024,
        media_type="application/json",
        created_at=T1,
    )
    assert artifact.relative_path == "evidence/state/after.json"
    assert artifact.trusted_status is ArtifactTrustStatus.UNTRUSTED
    assert ArtifactRecord.from_json(artifact.to_json()) == artifact

    validated_artifact = artifact.with_trust_status(ArtifactTrustStatus.VALIDATED)
    assert validated_artifact.trusted_status is ArtifactTrustStatus.VALIDATED
    assert ArtifactRecord.from_json(validated_artifact.to_json()) == validated_artifact

    summary = RunSummary.from_assertion_results([assertion])
    assert summary.total_assertions == 1
    assert summary.required_passed == 1
    assert RunSummary.from_json(summary.to_json()) == summary


def test_models_and_nested_json_payloads_are_immutable() -> None:
    project = _sample_project()
    with pytest.raises(FrozenInstanceError):
        project.name = "Mutated"  # type: ignore[misc]

    assertion = AssertionResult(
        id="asr_01J1",
        run_id="run_01J1",
        assertion_id="check-1",
        status=AssertionStatus.PASS,
        required=True,
        expected={"nested": {"count": 1}},
        observed={"items": [1, 2]},
        message="ok",
    )
    with pytest.raises(TypeError):
        assertion.expected["nested"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        assertion.expected["nested"]["count"] = 99  # type: ignore[index]
    assert isinstance(assertion.observed["items"], tuple)


def test_status_and_verdict_separation_rejects_invalid_combinations() -> None:
    assert ACTIVE_RUN_STATUSES.isdisjoint(TERMINAL_RUN_STATUSES)
    assert len(ACTIVE_RUN_STATUSES) + len(TERMINAL_RUN_STATUSES) == len(RunLifecycleStatus)

    # Active phase cannot carry a verdict or finished_at (no optimistic pass).
    for status in ACTIVE_RUN_STATUSES:
        with pytest.raises(DomainValidationError):
            TestRun(
                id="run_01J1",
                project_id="proj_1",
                contract_snapshot_id="cnt_1",
                from_release_id="rel_1",
                to_release_id="rel_2",
                status=status,
                verdict=TestVerdict.PASS,
                execution_mode=ExecutionMode.SANDBOX,
                started_at=T0,
            )

        with pytest.raises(DomainValidationError):
            TestRun(
                id="run_01J1",
                project_id="proj_1",
                contract_snapshot_id="cnt_1",
                from_release_id="rel_1",
                to_release_id="rel_2",
                status=status,
                verdict=None,
                execution_mode=ExecutionMode.SANDBOX,
                started_at=T0,
                finished_at=T1,
            )

    # Terminal state requires matching verdict and finished_at.
    with pytest.raises(DomainValidationError):
        TestRun(
            id="run_01J1",
            project_id="proj_1",
            contract_snapshot_id="cnt_1",
            from_release_id="rel_1",
            to_release_id="rel_2",
            status=RunLifecycleStatus.PASSED,
            verdict=None,
            execution_mode=ExecutionMode.SANDBOX,
            started_at=T0,
            finished_at=T1,
        )

    with pytest.raises(DomainValidationError):
        TestRun(
            id="run_01J1",
            project_id="proj_1",
            contract_snapshot_id="cnt_1",
            from_release_id="rel_1",
            to_release_id="rel_2",
            status=RunLifecycleStatus.FAILED,
            verdict=TestVerdict.PASS,
            execution_mode=ExecutionMode.SANDBOX,
            started_at=T0,
            finished_at=T1,
        )

    # Simulated runs must never produce real PASS status or verdict.
    with pytest.raises(DomainValidationError):
        TestRun(
            id="run_01J1",
            project_id="proj_1",
            contract_snapshot_id="cnt_1",
            from_release_id="rel_1",
            to_release_id="rel_2",
            status=RunLifecycleStatus.PASSED,
            verdict=TestVerdict.PASS,
            execution_mode=ExecutionMode.SIMULATED,
            started_at=T0,
            finished_at=T1,
        )

    # Real sandbox run must never carry SIMULATED terminal status.
    with pytest.raises(DomainValidationError):
        TestRun(
            id="run_01J1",
            project_id="proj_1",
            contract_snapshot_id="cnt_1",
            from_release_id="rel_1",
            to_release_id="rel_2",
            status=RunLifecycleStatus.SIMULATED,
            verdict=TestVerdict.SIMULATED,
            execution_mode=ExecutionMode.SANDBOX,
            started_at=T0,
            finished_at=T1,
        )

    # Valid SIMULATED run works cleanly.
    sim_run = TestRun(
        id="run_01JSIM",
        project_id="proj_1",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_1",
        to_release_id="rel_2",
        status=RunLifecycleStatus.SIMULATED,
        verdict=TestVerdict.SIMULATED,
        execution_mode=ExecutionMode.SIMULATED,
        started_at=T0,
        finished_at=T1,
    )
    assert sim_run.verdict is TestVerdict.SIMULATED


def test_evaluate_assertion_verdict_enforces_r07_and_simulation_boundaries() -> None:
    req_pass = AssertionResult(
        id="asr_1",
        run_id="run_1",
        assertion_id="a1",
        status=AssertionStatus.PASS,
        required=True,
        expected=1,
        observed=1,
        message="pass",
    )
    opt_fail = AssertionResult(
        id="asr_2",
        run_id="run_1",
        assertion_id="a2",
        status=AssertionStatus.FAIL,
        required=False,
        expected=1,
        observed=2,
        message="optional fail",
    )
    req_skipped = AssertionResult(
        id="asr_3",
        run_id="run_1",
        assertion_id="a3",
        status=AssertionStatus.SKIPPED,
        required=True,
        expected=1,
        observed=None,
        message="skipped required assertion",
    )
    req_fail = AssertionResult(
        id="asr_4",
        run_id="run_1",
        assertion_id="a4",
        status=AssertionStatus.FAIL,
        required=True,
        expected=1,
        observed=0,
        message="failed required assertion",
    )
    req_blocked = AssertionResult(
        id="asr_5",
        run_id="run_1",
        assertion_id="a5",
        status=AssertionStatus.BLOCKED,
        required=True,
        expected=1,
        observed=None,
        message="blocked",
    )

    assert evaluate_assertion_verdict([], execution_mode=ExecutionMode.SANDBOX) is TestVerdict.ERROR
    assert evaluate_assertion_verdict([opt_fail], execution_mode=ExecutionMode.SANDBOX) is TestVerdict.ERROR
    assert (
        evaluate_assertion_verdict([req_pass, opt_fail], execution_mode=ExecutionMode.SANDBOX)
        is TestVerdict.PASS
    )
    assert (
        evaluate_assertion_verdict([req_pass, req_skipped], execution_mode=ExecutionMode.SANDBOX)
        is TestVerdict.ERROR
    )
    assert (
        evaluate_assertion_verdict([req_pass, req_blocked], execution_mode=ExecutionMode.SANDBOX)
        is TestVerdict.BLOCKED
    )
    assert (
        evaluate_assertion_verdict([req_pass, req_fail], execution_mode=ExecutionMode.SANDBOX)
        is TestVerdict.FAIL
    )
    assert (
        evaluate_assertion_verdict([req_pass], execution_mode=ExecutionMode.SIMULATED)
        is TestVerdict.SIMULATED
    )


def test_release_pair_and_run_relationship_validation() -> None:
    project = _sample_project()
    snapshot = _sample_snapshot(project.id)
    rel_v1 = _sample_release("rel_v1", "1.0.0", project_id=project.id, digest=DIGEST_A)
    rel_v2 = _sample_release("rel_v2", "2.0.0", project_id=project.id, digest=DIGEST_B)
    other_rel = _sample_release("rel_other", "2.0.0", project_id="proj_other", digest=DIGEST_B)
    same_ver_rel = _sample_release("rel_v1b", "1.0.0", project_id=project.id, digest=DIGEST_B)

    run = TestRun.create_initial(
        id="run_01J1",
        project_id=project.id,
        contract_snapshot_id=snapshot.id,
        from_release_id=rel_v1.id,
        to_release_id=rel_v2.id,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    pair = run.validate_relationships(
        project=project,
        contract_snapshot=snapshot,
        from_release=rel_v1,
        to_release=rel_v2,
    )
    assert pair.from_release == rel_v1
    assert pair.to_release == rel_v2

    with pytest.raises(DomainValidationError):
        ReleasePair(project_id=project.id, from_release=rel_v1, to_release=rel_v1)

    with pytest.raises(DomainValidationError):
        ReleasePair(project_id=project.id, from_release=rel_v1, to_release=same_ver_rel)

    with pytest.raises(DomainValidationError):
        ReleasePair(project_id=project.id, from_release=rel_v1, to_release=other_rel)

    other_snapshot = _sample_snapshot(project_id="proj_other")
    with pytest.raises(DomainValidationError):
        run.validate_relationships(
            project=project,
            contract_snapshot=other_snapshot,
            from_release=rel_v1,
            to_release=rel_v2,
        )


def test_boundary_and_invalid_field_validations() -> None:
    # Bad identifiers and boundary lengths
    with pytest.raises(DomainValidationError):
        Project(
            id="x",  # < 2 chars
            name="App",
            application_id="com.example.app",
            project_root="D:/app",
            created_at=T0,
            updated_at=T0,
        )
    with pytest.raises(DomainValidationError):
        Project(
            id="a" * 65,  # > 64 chars
            name="App",
            application_id="com.example.app",
            project_root="D:/app",
            created_at=T0,
            updated_at=T0,
        )
    with pytest.raises(DomainValidationError):
        Project(
            id="bad..id",
            name="App",
            application_id="com.example.app",
            project_root="D:/app",
            created_at=T0,
            updated_at=T0,
        )

    # Naive or inverted timestamps
    with pytest.raises(DomainValidationError):
        Project(
            id="proj_1",
            name="App",
            application_id="com.example.app",
            project_root="D:/app",
            created_at=datetime(2026, 1, 1, 10, 0),
            updated_at=T0,
        )
    with pytest.raises(DomainValidationError):
        Project(
            id="proj_1",
            name="App",
            application_id="com.example.app",
            project_root="D:/app",
            created_at=T1,
            updated_at=T0,
        )

    # Unsafe release path, bad SHA-256, bool-as-int size
    with pytest.raises(DomainValidationError):
        Release(
            id="rel_1",
            project_id="proj_1",
            version="1.0.0",
            artifact_relative_path="../escape.exe",
            artifact_sha256=DIGEST_A,
            artifact_size_bytes=100,
            installer_adapter=InstallerAdapter.TAURI_NSIS,
            created_at=T0,
        )
    with pytest.raises(DomainValidationError):
        Release(
            id="rel_1",
            project_id="proj_1",
            version="1.0.0",
            artifact_relative_path="artifacts/app.exe",
            artifact_sha256="not-hex",
            artifact_size_bytes=100,
            installer_adapter=InstallerAdapter.TAURI_NSIS,
            created_at=T0,
        )
    with pytest.raises(DomainValidationError):
        Release(
            id="rel_1",
            project_id="proj_1",
            version="1.0.0",
            artifact_relative_path="artifacts/app.exe",
            artifact_sha256=DIGEST_A,
            artifact_size_bytes=True,  # type: ignore[arg-type]
            installer_adapter=InstallerAdapter.TAURI_NSIS,
            created_at=T0,
        )

    # Contract snapshot digest mismatch
    with pytest.raises(DomainValidationError):
        ContractSnapshot(
            id="cnt_1",
            project_id="proj_1",
            schema_version=1,
            sha256=DIGEST_A,
            content_json='{"schema_version":1}',
            created_at=T0,
        )

    # Artifact trust transitions cannot reverse or un-reject
    art = ArtifactRecord(
        id="art_1",
        run_id="run_1",
        kind=ArtifactKind.LOG,
        relative_path="logs/guest.log",
        sha256=DIGEST_A,
        size_bytes=0,
        media_type="text/plain",
        created_at=T0,
    )
    rejected = art.with_trust_status(ArtifactTrustStatus.REJECTED)
    with pytest.raises(DomainValidationError):
        rejected.with_trust_status(ArtifactTrustStatus.VALIDATED)

    # Non-finite float, bool required, duplicate evidence IDs, invalid event sequence
    with pytest.raises(DomainValidationError):
        AssertionResult(
            id="asr_1",
            run_id="run_1",
            assertion_id="a1",
            status=AssertionStatus.PASS,
            required=True,
            expected=math.nan,
            observed=1.0,
            message="nan",
        )
    with pytest.raises(DomainValidationError):
        AssertionResult(
            id="asr_1",
            run_id="run_1",
            assertion_id="a1",
            status=AssertionStatus.PASS,
            required=1,  # type: ignore[arg-type]
            expected=1,
            observed=1,
            message="bool check",
        )
    with pytest.raises(DomainValidationError):
        AssertionResult(
            id="asr_1",
            run_id="run_1",
            assertion_id="a1",
            status=AssertionStatus.PASS,
            required=True,
            expected=1,
            observed=1,
            message="dup evidence",
            evidence_ids=("art_1", "art_1"),
        )
    with pytest.raises(DomainValidationError):
        RunEvent(
            id="evt_1",
            run_id="run_1",
            sequence=0,
            occurred_at=T0,
            event_type="run.created",
        )

    # RunSummary component mismatch & finished_at < started_at
    with pytest.raises(DomainValidationError):
        RunSummary(
            total_assertions=5,
            required_passed=1,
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
    with pytest.raises(DomainValidationError):
        TestRun(
            id="run_1",
            project_id="proj_1",
            contract_snapshot_id="cnt_1",
            from_release_id="rel_1",
            to_release_id="rel_2",
            status=RunLifecycleStatus.CANCELLED,
            verdict=TestVerdict.CANCELLED,
            execution_mode=ExecutionMode.SANDBOX,
            started_at=T1,
            finished_at=T1 - timedelta(seconds=1),
        )
