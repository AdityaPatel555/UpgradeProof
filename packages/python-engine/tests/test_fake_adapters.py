"""Comprehensive tests for UP-021 Fake Sandbox Adapter (`upgradeproof.testing.fake_adapters`)."""

from __future__ import annotations

import builtins
import copy
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socket
import subprocess
import time
from typing import Any
import urllib.request

from jsonschema import Draft202012Validator
import pytest

from upgradeproof.contracts import (
    ContractValidationError,
    InstallerAdapter,
    load_contract_json,
)
from upgradeproof.domain import (
    AssertionStatus,
    ContractSnapshot,
    DomainValidationError,
    ExecutionMode,
    Project,
    Release,
    RunLifecycleStatus,
    RunSummary,
    TestRun,
    TestVerdict,
)
from upgradeproof.planning import (
    ExecutionPlan,
    PlanPhaseName,
    PlanningPrerequisites,
    ReconstructionMode,
    RunStateMachine,
    build_execution_plan,
)
from upgradeproof.reporting import (
    ReportExporter,
    ReportSchemaConfig,
    ReportSchemaValidationError,
    build_report_format_checker,
    load_report_schema,
    validate_report_document,
)
from upgradeproof.testing import (
    DEFAULT_SIMULATED_LIMITATIONS,
    SIMULATED_ADAPTER_ID,
    FakeAdapterValidationError,
    FakeSandboxAdapter,
    SimulatedRunResult,
    run_simulated_execution,
)

UTC = timezone.utc
T0 = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_DIR = REPO_ROOT / "packages" / "contracts"
REPORT_SCHEMA_PATH = REPO_ROOT / "packages" / "reports" / "upgradeproof.report.v1.schema.json"


def _load_contract_dict(rel_path: str) -> dict[str, Any]:
    return json.loads((CONTRACTS_DIR / rel_path).read_text(encoding="utf-8"))


def _make_plan(
    rel_path: str = "examples/sample-notes.v1.contract.json",
    *,
    run_id: str = "run_01JSIMTEST01",
    execution_mode: ExecutionMode = ExecutionMode.SIMULATED,
    mutate_contract: Any = None,
) -> tuple[dict[str, Any], ExecutionPlan]:
    raw = _load_contract_dict(rel_path)
    if mutate_contract is not None:
        mutate_contract(raw)
    loaded = load_contract_json(json.dumps(raw))
    plan = build_execution_plan(
        loaded,
        run_id=run_id,
        execution_mode=execution_mode,
        preflight=PlanningPrerequisites(
            sandbox_available=(execution_mode is ExecutionMode.SANDBOX),
            host_os="windows",
            host_architecture="x64",
        ),
    )
    return raw, plan


def _make_state_machine(
    plan: ExecutionPlan | None,
    *,
    run_id: str = "run_01JSIMTEST01",
    execution_mode: ExecutionMode = ExecutionMode.SIMULATED,
    environment: dict[str, Any] | None = None,
    project_id: str | None = None,
) -> RunStateMachine:
    resolved_project_id = (
        project_id
        if project_id is not None
        else (plan.project_id if plan is not None else "sample-notes-m0")
    )
    return RunStateMachine.create(
        run_id=run_id,
        project_id=resolved_project_id,
        contract_snapshot_id="cnt_01JSIM01",
        from_release_id="rel_01JV1",
        to_release_id="rel_01JV2",
        execution_mode=execution_mode,
        started_at=T0,
        plan=plan,
        environment=environment,
    )


def _stepping_clock(start: datetime = T0, step_seconds: int = 5):
    current = start

    def _tick() -> datetime:
        nonlocal current
        current = current + timedelta(seconds=step_seconds)
        return current

    return _tick


def test_complete_simulated_lifecycle_with_optional_phases_and_deterministic_clock() -> None:
    _, plan = _make_plan("examples/sample-notes.v1.contract.json", run_id="run_01JSIMFULL01")
    sm = _make_state_machine(plan, run_id="run_01JSIMFULL01")

    result = FakeSandboxAdapter(clock=_stepping_clock(T0, step_seconds=2)).execute(sm)

    assert isinstance(result, SimulatedRunResult)
    assert result.adapter_id == SIMULATED_ADAPTER_ID == "simulated"
    assert result.execution_performed is False
    assert result.artifacts == ()
    assert result.limitations == DEFAULT_SIMULATED_LIMITATIONS

    # Terminal run assertions
    assert result.run is sm.run
    assert result.run.execution_mode is ExecutionMode.SIMULATED
    assert result.run.status is RunLifecycleStatus.SIMULATED
    assert result.run.verdict is TestVerdict.SIMULATED
    assert result.run.environment["sandbox_adapter"] == "simulated"
    assert result.run.error_code is None
    assert result.run.error_summary is None
    assert sm.is_terminal

    expected_statuses = [
        RunLifecycleStatus.CREATED,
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
        RunLifecycleStatus.SIMULATED,
    ]
    assert [rec.to_status for rec in result.history] == expected_statuses
    assert [rec.sequence for rec in result.history] == list(range(1, len(expected_statuses) + 1))
    assert [evt.sequence for evt in result.events] == list(range(1, len(expected_statuses) + 1))
    assert [evt.id for evt in result.events] == [
        f"evt_run_01JSIMFULL01_{seq:04d}" for seq in range(1, len(expected_statuses) + 1)
    ]

    # Deterministic timestamps from injected clock (CREATED at T0, 11 transitions at +2s each)
    expected_times = [T0 + timedelta(seconds=2 * idx) for idx in range(len(expected_statuses))]
    assert [rec.occurred_at for rec in result.history] == expected_times
    assert [evt.occurred_at for evt in result.events] == expected_times
    assert result.run.started_at == T0
    assert result.run.finished_at == expected_times[-1]
    assert result.run.duration_ms == 22_000

    # Every simulated transition carries explicit non-executing metadata
    expected_phases = [
        PlanPhaseName.VALIDATE_INPUTS.value,
        PlanPhaseName.STAGE_INPUTS.value,
        PlanPhaseName.START_SANDBOX.value,
        PlanPhaseName.GUEST_BOOTSTRAP.value,
        PlanPhaseName.INSTALL_PREVIOUS.value,
        PlanPhaseName.SEED_FIXTURES.value,
        PlanPhaseName.CAPTURE_BASELINE.value,
        PlanPhaseName.INSTALL_TARGET.value,
        PlanPhaseName.VERIFY_POST_UPGRADE.value,
        PlanPhaseName.COLLECT_EVIDENCE.value,
        RunLifecycleStatus.SIMULATED.value,
    ]
    for record, event, phase_label in zip(
        result.history[1:], result.events[1:], expected_phases, strict=True
    ):
        assert record.metadata["adapter"] == "simulated"
        assert record.metadata["simulated"] is True
        assert record.metadata["execution_performed"] is False
        assert record.metadata["phase"] == phase_label
        assert event.payload["metadata"]["adapter"] == "simulated"
        assert event.payload["metadata"]["simulated"] is True
        assert event.payload["metadata"]["execution_performed"] is False
        assert event.payload["metadata"]["phase"] == phase_label

    assert result.events[-1].event_type == "run.completed"
    assert result.events[-1].payload["status"] == "SIMULATED"
    assert result.events[-1].payload["verdict"] == "SIMULATED"

    # Full history + events round-trip cleanly through RunStateMachine.from_persisted()
    reconstructed = RunStateMachine.from_persisted(
        result.run,
        plan=result.plan,
        history=result.history,
        events=result.events,
    )
    assert reconstructed.reconstruction_mode is ReconstructionMode.VERIFIED_HISTORY
    assert reconstructed.has_complete_history is True
    assert reconstructed.status is RunLifecycleStatus.SIMULATED
    assert reconstructed.verdict is TestVerdict.SIMULATED

    # Deterministic repeatability across two independent runs
    sm_repeat = _make_state_machine(plan, run_id="run_01JSIMFULL01")
    result_repeat = run_simulated_execution(sm_repeat, clock=_stepping_clock(T0, step_seconds=2))
    assert result_repeat == result


@pytest.mark.parametrize(
    ("omit_steps", "expected_optional_statuses"),
    [
        (("seed_fixtures", "capture_baseline"), []),
        (("capture_baseline",), [RunLifecycleStatus.SEEDING_FIXTURES]),
        (("seed_fixtures",), [RunLifecycleStatus.CAPTURING_BASELINE]),
        ((), [RunLifecycleStatus.SEEDING_FIXTURES, RunLifecycleStatus.CAPTURING_BASELINE]),
    ],
)
def test_optional_phases_follow_execution_plan_for_all_combinations(
    omit_steps: tuple[str, ...],
    expected_optional_statuses: list[RunLifecycleStatus],
) -> None:
    def _mutate(raw: dict[str, Any]) -> None:
        for step_name in omit_steps:
            raw["steps"].pop(step_name, None)
        if "capture_baseline" in omit_steps:
            # Remove assertions referencing capture_baseline or baseline files if needed
            raw["assertions"] = [
                a for a in raw["assertions"] if a["type"] != "json_record_set_preserved"
            ]
        if "seed_fixtures" in omit_steps:
            raw["assertions"] = [
                a for a in raw["assertions"] if a.get("step") != "seed_fixtures"
            ]

    _, plan = _make_plan(
        "examples/sample-notes.v1.contract.json",
        run_id="run_01JOPTCOMBO",
        mutate_contract=_mutate,
    )
    sm = _make_state_machine(plan, run_id="run_01JOPTCOMBO")
    result = FakeSandboxAdapter(clock=_stepping_clock(T0, step_seconds=1)).execute(sm)

    statuses = [rec.to_status for rec in result.history]
    assert RunLifecycleStatus.SEEDING_FIXTURES in statuses if RunLifecycleStatus.SEEDING_FIXTURES in expected_optional_statuses else RunLifecycleStatus.SEEDING_FIXTURES not in statuses
    assert RunLifecycleStatus.CAPTURING_BASELINE in statuses if RunLifecycleStatus.CAPTURING_BASELINE in expected_optional_statuses else RunLifecycleStatus.CAPTURING_BASELINE not in statuses
    assert result.run.status is RunLifecycleStatus.SIMULATED
    assert result.run.verdict is TestVerdict.SIMULATED


def test_plan_without_optional_phases_skips_seed_and_capture() -> None:
    _, plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JMINIMAL")
    sm = _make_state_machine(plan, run_id="run_01JMINIMAL")

    result = run_simulated_execution(sm, clock=lambda: T0)

    expected_statuses = [
        RunLifecycleStatus.CREATED,
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.STAGING,
        RunLifecycleStatus.STARTING_SANDBOX,
        RunLifecycleStatus.GUEST_BOOTSTRAP,
        RunLifecycleStatus.INSTALLING_BASELINE,
        RunLifecycleStatus.UPGRADING,
        RunLifecycleStatus.VERIFYING,
        RunLifecycleStatus.COLLECTING_EVIDENCE,
        RunLifecycleStatus.SIMULATED,
    ]
    assert [rec.to_status for rec in result.history] == expected_statuses
    assert result.run.status is RunLifecycleStatus.SIMULATED
    assert result.run.verdict is TestVerdict.SIMULATED
    assert result.run.duration_ms == 0


def test_every_planned_assertion_gets_skipped_result_preserving_flags_and_no_fabricated_evidence() -> None:
    _, plan = _make_plan("fixtures/valid/all-assertion-types.json", run_id="run_01JALLASR")
    sm = _make_state_machine(plan, run_id="run_01JALLASR")

    result = FakeSandboxAdapter(clock=_stepping_clock(T0)).execute(sm)

    assert len(result.assertion_results) == len(plan.assertions)
    assert len(result.assertion_results) >= 2

    req_count = sum(1 for item in plan.assertions if item.required)
    opt_count = sum(1 for item in plan.assertions if not item.required)
    assert req_count >= 1
    assert opt_count >= 1

    for planned, actual in zip(plan.assertions, result.assertion_results, strict=True):
        assert actual.run_id == "run_01JALLASR"
        assert actual.assertion_id == planned.id
        assert actual.status is AssertionStatus.SKIPPED
        assert actual.required is planned.required
        assert actual.evidence_ids == ()
        assert actual.observed is None
        assert actual.duration_ms is None
        assert actual.expected == {
            "assertion_type": planned.type.value,
            "evaluated": False,
            "simulated": True,
        }
        assert "not evaluated" in actual.message.lower()
        assert "simulated" in actual.message.lower()
        assert "no application behaviour was tested" in actual.message.lower()

    assert result.summary.total_assertions == len(plan.assertions)
    assert result.summary.required_skipped == req_count
    assert result.summary.optional_skipped == opt_count
    assert result.summary.required_passed == 0
    assert result.summary.optional_passed == 0
    assert result.summary.required_failed == 0
    assert result.summary.required_blocked == 0
    assert result.summary.required_error == 0
    assert result.run.status is RunLifecycleStatus.SIMULATED
    assert result.run.verdict is TestVerdict.SIMULATED


def test_optional_only_assertions_still_finish_as_simulated_never_pass() -> None:
    _, base_plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JOPTONLYSIM")
    optional_only_plan = replace(
        base_plan,
        assertions=tuple(replace(item, required=False) for item in base_plan.assertions),
    )
    sm = _make_state_machine(optional_only_plan, run_id="run_01JOPTONLYSIM")

    result = run_simulated_execution(sm, clock=_stepping_clock(T0))

    assert result.run.status is RunLifecycleStatus.SIMULATED
    assert result.run.verdict is TestVerdict.SIMULATED
    assert result.run.status is not RunLifecycleStatus.PASSED
    assert result.run.verdict is not TestVerdict.PASS
    assert result.summary.required_skipped == 0
    assert result.summary.optional_skipped == len(optional_only_plan.assertions)
    assert result.summary.required_passed == 0
    assert result.summary.optional_passed == 0


def test_impossible_to_produce_pass_and_result_is_immutable() -> None:
    _, plan = _make_plan("examples/sample-notes.v1.contract.json", run_id="run_01JNVRPASS")
    sm = _make_state_machine(plan, run_id="run_01JNVRPASS")

    result = FakeSandboxAdapter(clock=_stepping_clock(T0)).execute(sm)

    assert result.run.status is RunLifecycleStatus.SIMULATED
    assert result.run.verdict is TestVerdict.SIMULATED
    assert result.run.status is not RunLifecycleStatus.PASSED
    assert result.run.verdict is not TestVerdict.PASS
    assert all(item.status is not AssertionStatus.PASS for item in result.assertion_results)

    with pytest.raises(FrozenInstanceError):
        result.run = result.run  # type: ignore[misc]

    # Terminal simulated machine cannot transition to PASSED or be re-executed.
    with pytest.raises(FakeAdapterValidationError) as exc_info:
        FakeSandboxAdapter().execute(sm)
    assert exc_info.value.code == "SIMULATION_INVALID_STATE"


def test_rejects_sandbox_execution_mode_without_fallback_or_mutation() -> None:
    _, sandbox_plan = _make_plan(
        "fixtures/valid/minimal-three-steps.json",
        run_id="run_01JSBXMODE",
        execution_mode=ExecutionMode.SANDBOX,
    )
    sm_sandbox = _make_state_machine(
        sandbox_plan,
        run_id="run_01JSBXMODE",
        execution_mode=ExecutionMode.SANDBOX,
    )
    snapshot = (sm_sandbox.run, sm_sandbox.history, sm_sandbox.events)

    with pytest.raises(FakeAdapterValidationError) as exc_info:
        FakeSandboxAdapter().execute(sm_sandbox)
    assert exc_info.value.code == "SIMULATION_MODE_REQUIRED"
    assert {issue.path for issue in exc_info.value.issues} == {
        "$.run.execution_mode",
        "$.plan.execution_mode",
    }
    assert (sm_sandbox.run, sm_sandbox.history, sm_sandbox.events) == snapshot
    assert sm_sandbox.status is RunLifecycleStatus.CREATED

    # Even if run uses SIMULATED, a SANDBOX plan attached out-of-band is rejected.
    sm_mixed = _make_state_machine(None, run_id="run_01JSBXMODE", execution_mode=ExecutionMode.SIMULATED)
    sm_mixed._plan = sandbox_plan  # noqa: SLF001 - simulate corrupted wiring
    with pytest.raises(FakeAdapterValidationError) as mixed_exc:
        FakeSandboxAdapter().execute(sm_mixed)
    assert mixed_exc.value.code == "SIMULATION_MODE_REQUIRED"
    assert mixed_exc.value.issues[0].path == "$.plan.execution_mode"
    assert sm_mixed.status is RunLifecycleStatus.CREATED
    assert len(sm_mixed.history) == 1


def test_rejects_missing_or_mismatched_plan_before_mutation() -> None:
    sm_missing = _make_state_machine(None, run_id="run_01JNOPLAN")
    before_missing = (sm_missing.run, sm_missing.history, sm_missing.events)

    with pytest.raises(FakeAdapterValidationError) as missing_exc:
        FakeSandboxAdapter().execute(sm_missing)
    assert missing_exc.value.code == "SIMULATION_PLAN_REQUIRED"
    assert missing_exc.value.issues[0].path == "$.plan"
    assert (sm_missing.run, sm_missing.history, sm_missing.events) == before_missing

    _, other_plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JOTHER")
    sm_mismatch = _make_state_machine(None, run_id="run_01JEXPECTED")
    sm_mismatch._plan = other_plan  # noqa: SLF001 - simulate corrupted wiring
    before_mismatch = (sm_mismatch.run, sm_mismatch.history, sm_mismatch.events)

    with pytest.raises(FakeAdapterValidationError) as mismatch_exc:
        FakeSandboxAdapter().execute(sm_mismatch)
    assert mismatch_exc.value.code == "SIMULATION_PLAN_MISMATCH"
    assert mismatch_exc.value.issues[0].path == "$.plan.run_id"
    assert (sm_mismatch.run, sm_mismatch.history, sm_mismatch.events) == before_mismatch


@pytest.mark.parametrize(
    "bad_status",
    [
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.COLLECTING_EVIDENCE,
        RunLifecycleStatus.BLOCKED,
        RunLifecycleStatus.CANCELLED,
        RunLifecycleStatus.INFRASTRUCTURE_ERROR,
        RunLifecycleStatus.TIMED_OUT,
        RunLifecycleStatus.SIMULATED,
    ],
)
def test_rejects_non_created_initial_state_without_mutation(
    bad_status: RunLifecycleStatus,
) -> None:
    _, plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JBADSTATE")
    sm = _make_state_machine(plan, run_id="run_01JBADSTATE")

    if bad_status is RunLifecycleStatus.VALIDATING:
        sm.transition(RunLifecycleStatus.VALIDATING, occurred_at=T0 + timedelta(seconds=1))
    elif bad_status is RunLifecycleStatus.CANCELLED:
        sm.request_cancellation(occurred_at=T0 + timedelta(seconds=1))
    elif bad_status is RunLifecycleStatus.INFRASTRUCTURE_ERROR:
        sm.fail_infrastructure(occurred_at=T0 + timedelta(seconds=1), reason="pre-existing failure")
    elif bad_status is RunLifecycleStatus.BLOCKED:
        sm.transition(RunLifecycleStatus.VALIDATING, occurred_at=T0 + timedelta(seconds=1))
        sm.block(occurred_at=T0 + timedelta(seconds=2), reason="pre-existing block")
    elif bad_status is RunLifecycleStatus.TIMED_OUT:
        sm.transition(RunLifecycleStatus.VALIDATING, occurred_at=T0 + timedelta(seconds=1))
        sm.transition(RunLifecycleStatus.STAGING, occurred_at=T0 + timedelta(seconds=2))
        sm.timeout(occurred_at=T0 + timedelta(seconds=3))
    elif bad_status in (RunLifecycleStatus.COLLECTING_EVIDENCE, RunLifecycleStatus.SIMULATED):
        for step_idx, status in enumerate(
            (
                RunLifecycleStatus.VALIDATING,
                RunLifecycleStatus.STAGING,
                RunLifecycleStatus.STARTING_SANDBOX,
                RunLifecycleStatus.GUEST_BOOTSTRAP,
                RunLifecycleStatus.INSTALLING_BASELINE,
                RunLifecycleStatus.UPGRADING,
                RunLifecycleStatus.VERIFYING,
                RunLifecycleStatus.COLLECTING_EVIDENCE,
            ),
            start=1,
        ):
            sm.transition(status, occurred_at=T0 + timedelta(seconds=step_idx))
        if bad_status is RunLifecycleStatus.SIMULATED:
            sim_sm = _make_state_machine(plan, run_id="run_01JBADSTATE")
            run_simulated_execution(sim_sm, clock=_stepping_clock(T0))
            sm = sim_sm

    before = (sm.run, sm.history, sm.events)
    with pytest.raises(FakeAdapterValidationError) as exc_info:
        FakeSandboxAdapter().execute(sm)
    assert exc_info.value.code == "SIMULATION_INVALID_STATE"
    assert exc_info.value.issues[0].path == "$.run.status"
    assert (sm.run, sm.history, sm.events) == before


def test_sandbox_adapter_metadata_enforcement_and_preservation() -> None:
    _, plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JADAPTER")

    # 1. Rejects windows-sandbox (and mixed-case / unexpected adapter names) before mutation.
    for bad_adapter in ("windows-sandbox", "WINDOWS-SANDBOX", "hyper-v", 123):
        sm_bad = _make_state_machine(
            plan,
            run_id="run_01JADAPTER",
            environment={"sandbox_adapter": bad_adapter, "host_os": "Windows 11 Pro"},
        )
        snapshot = (sm_bad.run, sm_bad.history, sm_bad.events)
        with pytest.raises(FakeAdapterValidationError) as exc_info:
            FakeSandboxAdapter().execute(sm_bad)
        assert exc_info.value.code == "SIMULATION_INVALID_ADAPTER"
        assert exc_info.value.issues[0].path == "$.run.environment.sandbox_adapter"
        assert (sm_bad.run, sm_bad.history, sm_bad.events) == snapshot

    # 2. Populates sandbox_adapter="simulated" when absent while preserving safe host metadata.
    sm_unset = _make_state_machine(
        plan,
        run_id="run_01JADAPTER",
        environment={"host_os": "Windows 11 Pro", "sandbox_network": "disabled"},
    )
    result = FakeSandboxAdapter(clock=_stepping_clock(T0)).execute(sm_unset)
    assert result.run.environment["sandbox_adapter"] == "simulated"
    assert result.run.environment["host_os"] == "Windows 11 Pro"
    assert result.run.environment["sandbox_network"] == "disabled"
    assert sm_unset.run.environment["sandbox_adapter"] == "simulated"

    # 3. Also succeeds when sandbox_adapter="simulated" was already set.
    sm_preset = _make_state_machine(
        plan,
        run_id="run_01JADAPTER",
        environment={"sandbox_adapter": "simulated"},
    )
    result_preset = FakeSandboxAdapter(clock=_stepping_clock(T0)).execute(sm_preset)
    assert result_preset.run.environment["sandbox_adapter"] == "simulated"


def test_simulated_adapter_never_runs_subprocesses_network_sleeps_or_file_io(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("FakeSandboxAdapter must never invoke processes, network, sleeps, or file I/O")

    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(os, "system", _forbid)
    if hasattr(os, "spawnv"):
        monkeypatch.setattr(os, "spawnv", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)
    monkeypatch.setattr(time, "sleep", _forbid)

    _, plan = _make_plan("examples/sample-notes.v1.contract.json", run_id="run_01JNOIO")
    sm = _make_state_machine(plan, run_id="run_01JNOIO")

    # Block file opening during execution itself (after fixture contract has been loaded).
    monkeypatch.setattr(builtins, "open", _forbid)
    monkeypatch.setattr(Path, "open", _forbid)

    result = FakeSandboxAdapter(clock=_stepping_clock(T0)).execute(sm)
    assert result.run.status is RunLifecycleStatus.SIMULATED
    assert result.run.verdict is TestVerdict.SIMULATED
    assert result.execution_performed is False


def test_empty_assertion_plan_rejected_per_contract_rules_before_mutation() -> None:
    raw = _load_contract_dict("fixtures/valid/minimal-three-steps.json")
    raw_empty = copy.deepcopy(raw)
    raw_empty["assertions"] = []
    with pytest.raises(ContractValidationError):
        load_contract_json(json.dumps(raw_empty))

    _, base_plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JEMPTYASR")
    empty_plan = replace(base_plan, assertions=())
    sm = _make_state_machine(empty_plan, run_id="run_01JEMPTYASR")
    before = (sm.run, sm.history, sm.events)

    with pytest.raises(FakeAdapterValidationError) as exc_info:
        FakeSandboxAdapter().execute(sm)
    assert exc_info.value.code == "SIMULATION_EMPTY_ASSERTIONS"
    assert exc_info.value.issues[0].path == "$.plan.assertions"
    assert exc_info.value.to_error_dict()["code"] == "SIMULATION_EMPTY_ASSERTIONS"
    assert (sm.run, sm.history, sm.events) == before
    assert sm.status is RunLifecycleStatus.CREATED


def test_report_exporter_integration_produces_valid_simulated_v1_report() -> None:
    raw_contract, plan = _make_plan(
        "examples/sample-notes.v1.contract.json",
        run_id="run_01JSIMEXPORT",
    )
    sm = _make_state_machine(
        plan,
        run_id="run_01JSIMEXPORT",
        environment={"host_os": "Windows 11 Pro", "sandbox_network": "disabled"},
    )
    sim_result = FakeSandboxAdapter(clock=_stepping_clock(T0, step_seconds=3)).execute(sm)

    project = Project(
        id=plan.project_id,
        name=raw_contract["project"]["name"],
        application_id=raw_contract["project"]["application_id"],
        project_root=r"C:\Users\Developer\Work\SampleNotes",
        created_at=T0 - timedelta(days=1),
        updated_at=T0 - timedelta(hours=1),
    )
    snapshot = ContractSnapshot(
        id="cnt_01JSIM01",
        project_id=project.id,
        schema_version=plan.contract_schema_version,
        sha256=plan.contract_sha256,
        content_json=json.dumps(raw_contract, sort_keys=True, separators=(",", ":")),
        created_at=T0 - timedelta(minutes=30),
    )
    from_rel = Release(
        id="rel_01JV1",
        project_id=project.id,
        version=raw_contract["upgrade"]["from"]["version"],
        artifact_relative_path=raw_contract["upgrade"]["from"]["artifact"],
        artifact_sha256=raw_contract["upgrade"]["from"]["sha256"],
        artifact_size_bytes=2_030_374,
        installer_adapter=InstallerAdapter(raw_contract["upgrade"]["from"]["adapter"]),
        created_at=T0 - timedelta(hours=2),
    )
    to_rel = Release(
        id="rel_01JV2",
        project_id=project.id,
        version=raw_contract["upgrade"]["to"]["version"],
        artifact_relative_path=raw_contract["upgrade"]["to"]["artifact"],
        artifact_sha256=raw_contract["upgrade"]["to"]["sha256"],
        artifact_size_bytes=2_030_306,
        installer_adapter=InstallerAdapter(raw_contract["upgrade"]["to"]["adapter"]),
        created_at=T0 - timedelta(hours=1),
    )

    exporter = ReportExporter(
        engine_version="0.1.0",
        schema_config=ReportSchemaConfig.from_path(REPORT_SCHEMA_PATH),
    )
    report_json = exporter.export_json(
        run=sim_result.run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=sim_result.assertion_results,
        artifacts=sim_result.artifacts,
        limitations=sim_result.limitations,
        summary=sim_result.summary,
    )

    doc = json.loads(report_json)
    raw_schema = json.loads(REPORT_SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(raw_schema, format_checker=build_report_format_checker()).validate(doc)

    assert doc["report_schema_version"] == 1
    assert doc["run"]["status"] == "SIMULATED"
    assert doc["run"]["verdict"] == "SIMULATED"
    assert doc["run"]["execution_mode"] == "simulated"
    assert doc["run"]["duration_ms"] == 33_000
    assert doc["environment"]["sandbox_adapter"] == "simulated"
    assert doc["environment"]["host_os"] == "Windows 11 Pro"
    assert doc["environment"]["sandbox_network"] == "disabled"
    assert doc["artifacts"] == []
    assert doc["summary"]["total_assertions"] == len(plan.assertions)
    assert doc["summary"]["required_skipped"] == len(plan.assertions)
    assert doc["summary"]["required_passed"] == 0
    assert doc["summary"]["optional_passed"] == 0
    assert all(item["status"] == "SKIPPED" for item in doc["assertions"])
    assert all(item["evidence_ids"] == [] for item in doc["assertions"])
    assert all(item["observed"] is None for item in doc["assertions"])
    assert doc["limitations"] == list(DEFAULT_SIMULATED_LIMITATIONS)
    assert "Sample Notes" in report_json
    assert "SampleNotes" not in report_json
    assert "Developer" not in report_json

    built_doc = exporter.build_document(
        run=sim_result.run,
        project=project,
        contract_snapshot=snapshot,
        from_release=from_rel,
        to_release=to_rel,
        assertion_results=sim_result.assertion_results,
        artifacts=sim_result.artifacts,
        limitations=sim_result.limitations,
        summary=sim_result.summary,
    )
    assert built_doc == doc

    # Simulated report must never be re-classified as PASSED or PASS by domain or schema.
    with pytest.raises(DomainValidationError):
        TestRun(
            id=sim_result.run.id,
            project_id=sim_result.run.project_id,
            contract_snapshot_id=sim_result.run.contract_snapshot_id,
            from_release_id=sim_result.run.from_release_id,
            to_release_id=sim_result.run.to_release_id,
            status=RunLifecycleStatus.PASSED,
            verdict=TestVerdict.PASS,
            execution_mode=ExecutionMode.SIMULATED,
            started_at=sim_result.run.started_at,
            finished_at=sim_result.run.finished_at,
            environment=sim_result.run.environment,
        )

    loaded_schema = load_report_schema(ReportSchemaConfig.from_path(REPORT_SCHEMA_PATH))
    tampered_passed = copy.deepcopy(doc)
    tampered_passed["run"]["status"] = "PASSED"
    tampered_passed["run"]["verdict"] = "PASS"
    with pytest.raises(ReportSchemaValidationError):
        validate_report_document(tampered_passed, loaded_schema=loaded_schema)

    tampered_adapter = copy.deepcopy(doc)
    tampered_adapter["environment"]["sandbox_adapter"] = "windows-sandbox"
    with pytest.raises(ReportSchemaValidationError):
        validate_report_document(tampered_adapter, loaded_schema=loaded_schema)


def test_rejects_duplicate_planned_assertions_before_mutation() -> None:
    _, base_plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JDUPASR")
    dup_plan = replace(
        base_plan,
        assertions=(base_plan.assertions[0], base_plan.assertions[0]),
    )
    sm = _make_state_machine(None, run_id="run_01JDUPASR")
    sm._plan = dup_plan  # noqa: SLF001 - simulate corrupted plan attached after creation
    before = (sm.run, sm.history, sm.events)

    with pytest.raises(FakeAdapterValidationError) as exc_info:
        FakeSandboxAdapter().execute(sm)
    assert exc_info.value.code == "SIMULATION_INVALID_PLAN"
    assert exc_info.value.issues[0].path == "$.plan.assertions[1].id"
    assert (sm.run, sm.history, sm.events) == before


def test_run_state_machine_rejects_reserved_finalization_metadata_and_bad_env_updates() -> None:
    _, plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JSMMETA")
    sm = _make_state_machine(plan, run_id="run_01JSMMETA")

    with pytest.raises(DomainValidationError, match="sandbox_adapter"):
        sm.transition(
            RunLifecycleStatus.VALIDATING,
            occurred_at=T0 + timedelta(seconds=1),
            environment={"sandbox_adapter": "windows-sandbox"},
        )
    assert sm.status is RunLifecycleStatus.CREATED

    # Advance to COLLECTING_EVIDENCE and ensure reserved metadata keys cannot be overwritten.
    for idx, status in enumerate(
        (
            RunLifecycleStatus.VALIDATING,
            RunLifecycleStatus.STAGING,
            RunLifecycleStatus.STARTING_SANDBOX,
            RunLifecycleStatus.GUEST_BOOTSTRAP,
            RunLifecycleStatus.INSTALLING_BASELINE,
            RunLifecycleStatus.UPGRADING,
            RunLifecycleStatus.VERIFYING,
            RunLifecycleStatus.COLLECTING_EVIDENCE,
        ),
        start=1,
    ):
        sm.transition(status, occurred_at=T0 + timedelta(seconds=idx))

    with pytest.raises(DomainValidationError) as reserved_exc:
        sm.complete_with_assertions(
            [],
            occurred_at=T0 + timedelta(seconds=20),
            metadata={"summary": {"tampered": True}},
        )
    assert reserved_exc.value.code == "RESERVED_FINALIZATION_METADATA"
    assert sm.status is RunLifecycleStatus.COLLECTING_EVIDENCE


def test_rejects_non_state_machine_and_invalid_clock_input() -> None:
    with pytest.raises(FakeAdapterValidationError) as bad_clock_init:
        FakeSandboxAdapter(clock="not-a-clock")  # type: ignore[arg-type]
    assert bad_clock_init.value.code == "SIMULATION_INVALID_CLOCK"

    with pytest.raises(FakeAdapterValidationError) as bad_sm:
        FakeSandboxAdapter().execute("not-a-state-machine")  # type: ignore[arg-type]
    assert bad_sm.value.code == "SIMULATION_INVALID_INPUT"

    _, plan = _make_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JCLOCK")
    sm = _make_state_machine(plan, run_id="run_01JCLOCK")
    with pytest.raises(FakeAdapterValidationError) as bad_clock_exec:
        FakeSandboxAdapter().execute(sm, clock=123)  # type: ignore[arg-type]
    assert bad_clock_exec.value.code == "SIMULATION_INVALID_CLOCK"
    assert sm.status is RunLifecycleStatus.CREATED

    # Default UTC clock also works cleanly without explicit clock argument.
    sm_default = _make_state_machine(plan, run_id="run_01JCLOCK")
    default_result = FakeSandboxAdapter().execute(sm_default)
    assert default_result.run.status is RunLifecycleStatus.SIMULATED
    assert default_result.run.verdict is TestVerdict.SIMULATED
