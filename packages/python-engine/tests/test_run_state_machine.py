"""Exhaustive transition, cancellation, interruption, reconstruction, and verdict tests for RunStateMachine (UP-015 / UP-015A / UP-015B / UP-015C)."""

from __future__ import annotations

import copy
from dataclasses import replace
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from upgradeproof.contracts import load_contract_json
from upgradeproof.domain import (
    TERMINAL_RUN_STATUSES,
    AssertionResult,
    AssertionStatus,
    DomainValidationError,
    ExecutionMode,
    RunEvent,
    RunLifecycleStatus,
    TestRun,
    TestVerdict,
)
from upgradeproof.planning import (
    ExecutionPlan,
    IllegalStateTransitionError,
    PlanPhaseName,
    ReconstructionMode,
    RunStateMachine,
    TransitionRecord,
    allowed_transitions,
    build_execution_plan,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_DIR = REPO_ROOT / "packages" / "contracts"
UTC = timezone.utc
T0 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=UTC)


def _ts(seconds: int) -> datetime:
    return T0 + timedelta(seconds=seconds)


def _make_run_in_state(
    status: RunLifecycleStatus,
    *,
    execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
) -> TestRun:
    verdict = None
    finished_at = None
    if status.is_terminal:
        mapping = {
            RunLifecycleStatus.PASSED: TestVerdict.PASS,
            RunLifecycleStatus.FAILED: TestVerdict.FAIL,
            RunLifecycleStatus.BLOCKED: TestVerdict.BLOCKED,
            RunLifecycleStatus.INFRASTRUCTURE_ERROR: TestVerdict.ERROR,
            RunLifecycleStatus.CANCELLED: TestVerdict.CANCELLED,
            RunLifecycleStatus.TIMED_OUT: TestVerdict.ERROR,
            RunLifecycleStatus.SIMULATED: TestVerdict.SIMULATED,
        }
        verdict = mapping[status]
        finished_at = _ts(60)

    return TestRun(
        id="run_01JEXH",
        project_id="proj_sample",
        contract_snapshot_id="cnt_01J1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        status=status,
        verdict=verdict,
        execution_mode=execution_mode,
        started_at=T0,
        finished_at=finished_at,
    )


def _advance_to_collecting(
    sm: RunStateMachine,
    *,
    include_optional: bool = True,
) -> int:
    phases = [
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.STAGING,
        RunLifecycleStatus.STARTING_SANDBOX,
        RunLifecycleStatus.GUEST_BOOTSTRAP,
        RunLifecycleStatus.INSTALLING_BASELINE,
    ]
    if include_optional:
        phases.extend(
            [
                RunLifecycleStatus.SEEDING_FIXTURES,
                RunLifecycleStatus.CAPTURING_BASELINE,
            ]
        )
    phases.extend(
        [
            RunLifecycleStatus.UPGRADING,
            RunLifecycleStatus.VERIFYING,
            RunLifecycleStatus.COLLECTING_EVIDENCE,
        ]
    )

    sec = 10
    for phase in phases:
        sm.transition(phase, occurred_at=_ts(sec), reason=f"enter {phase.value}")
        sec += 10
    return sec


@pytest.mark.parametrize("execution_mode", [ExecutionMode.SANDBOX, ExecutionMode.SIMULATED])
def test_exhaustive_transition_matrix_across_all_lifecycle_states(
    execution_mode: ExecutionMode,
) -> None:
    all_statuses = tuple(RunLifecycleStatus)
    assert len(all_statuses) == 18

    for from_status in all_statuses:
        if execution_mode is ExecutionMode.SIMULATED and from_status is RunLifecycleStatus.PASSED:
            continue
        if execution_mode is ExecutionMode.SANDBOX and from_status is RunLifecycleStatus.SIMULATED:
            continue

        expected_legal = allowed_transitions(from_status, execution_mode=execution_mode)

        for to_status in all_statuses:
            sm = RunStateMachine.from_persisted(
                _make_run_in_state(from_status, execution_mode=execution_mode)
            )
            if to_status in expected_legal:
                updated = sm.transition(to_status, occurred_at=_ts(120), reason="matrix legal test")
                assert updated.status is to_status
                assert len(sm.history) == 2
                assert len(sm.events) == 2
            else:
                with pytest.raises(IllegalStateTransitionError) as exc_info:
                    sm.transition(to_status, occurred_at=_ts(120), reason="matrix illegal test")
                assert exc_info.value.from_status is from_status
                assert exc_info.value.to_status is to_status
                assert sm.status is from_status
                assert len(sm.history) == 1


def test_full_sandbox_lifecycle_records_timestamps_history_and_pass_verdict() -> None:
    sm = RunStateMachine.create(
        run_id="run_01JPASS",
        project_id="proj_sample",
        contract_snapshot_id="cnt_01J1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    assert sm.verdict is None
    assert not sm.is_terminal

    next_sec = _advance_to_collecting(sm, include_optional=True)
    assert sm.status is RunLifecycleStatus.COLLECTING_EVIDENCE
    assert sm.verdict is None

    assertions = [
        AssertionResult(
            id="asr_1",
            run_id="run_01JPASS",
            assertion_id="records-preserved",
            status=AssertionStatus.PASS,
            required=True,
            expected=24,
            observed=24,
            message="All 24 records preserved.",
        )
    ]
    final_run = sm.complete_with_assertions(
        assertions,
        occurred_at=_ts(next_sec),
        manifest_sha256="a" * 64,
    )

    assert final_run.status is RunLifecycleStatus.PASSED
    assert final_run.verdict is TestVerdict.PASS
    assert final_run.finished_at == _ts(next_sec)
    assert final_run.manifest_sha256 == f"sha256:{'a' * 64}"
    assert sm.is_terminal
    assert sm.summary is not None
    assert sm.summary.required_passed == 1

    # Verify strictly monotonic sequence and timestamps in history & events.
    assert [h.sequence for h in sm.history] == list(range(1, len(sm.history) + 1))
    assert [e.sequence for e in sm.events] == list(range(1, len(sm.events) + 1))
    assert sm.events[0].event_type == "run.created"
    assert sm.events[1].event_type == "run.phase_changed"
    assert sm.events[-1].event_type == "run.completed"
    for prev, curr in zip(sm.history, sm.history[1:]):
        assert curr.occurred_at >= prev.occurred_at


def test_outcomes_distinguish_fail_blocked_error_cancelled_timed_out_and_simulated() -> None:
    # 1. FAIL outcome on failed required assertion.
    sm_fail = RunStateMachine.create(
        run_id="run_01JFAIL",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    sec = _advance_to_collecting(sm_fail, include_optional=False)
    failed_run = sm_fail.complete_with_assertions(
        [
            AssertionResult(
                id="asr_1",
                run_id="run_01JFAIL",
                assertion_id="records-preserved",
                status=AssertionStatus.FAIL,
                required=True,
                expected=24,
                observed=23,
                message="Dropped rec_0024.",
            )
        ],
        occurred_at=_ts(sec),
    )
    assert failed_run.status is RunLifecycleStatus.FAILED
    assert failed_run.verdict is TestVerdict.FAIL
    assert sm_fail.events[-1].event_type == "run.failed"

    # 2. Required SKIPPED assertion -> INFRASTRUCTURE_ERROR / ERROR (R-07 safe, never PASS).
    sm_skip_err = RunStateMachine.create(
        run_id="run_01JSKIP",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    sec = _advance_to_collecting(sm_skip_err, include_optional=False)
    err_run = sm_skip_err.complete_with_assertions(
        [
            AssertionResult(
                id="asr_1",
                run_id="run_01JSKIP",
                assertion_id="records-preserved",
                status=AssertionStatus.SKIPPED,
                required=True,
                expected=24,
                observed=None,
                message="Required check skipped.",
            )
        ],
        occurred_at=_ts(sec),
    )
    assert err_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert err_run.verdict is TestVerdict.ERROR

    # 3. BLOCKED outcome during preflight / sandbox start.
    sm_block = RunStateMachine.create(
        run_id="run_01JBLK",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    sm_block.transition(RunLifecycleStatus.VALIDATING, occurred_at=_ts(1))
    sm_block.transition(RunLifecycleStatus.STAGING, occurred_at=_ts(2))
    sm_block.transition(RunLifecycleStatus.STARTING_SANDBOX, occurred_at=_ts(3))
    blocked_run = sm_block.block(occurred_at=_ts(4), reason="Windows Sandbox unavailable")
    assert blocked_run.status is RunLifecycleStatus.BLOCKED
    assert blocked_run.verdict is TestVerdict.BLOCKED
    assert sm_block.events[-1].event_type == "run.blocked"

    # 4. TIMED_OUT outcome (distinct from CANCELLED; maps to TestVerdict.ERROR).
    sm_timeout = RunStateMachine.create(
        run_id="run_01JTME",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    sm_timeout.transition(RunLifecycleStatus.VALIDATING, occurred_at=_ts(1))
    sm_timeout.transition(RunLifecycleStatus.STAGING, occurred_at=_ts(2))
    sm_timeout.transition(RunLifecycleStatus.STARTING_SANDBOX, occurred_at=_ts(3))
    sm_timeout.transition(RunLifecycleStatus.GUEST_BOOTSTRAP, occurred_at=_ts(4))
    timed_out_run = sm_timeout.timeout(occurred_at=_ts(604), reason="Guest bootstrap timed out")
    assert timed_out_run.status is RunLifecycleStatus.TIMED_OUT
    assert timed_out_run.verdict is TestVerdict.ERROR
    assert timed_out_run.error_code == "STEP_TIMED_OUT"

    # 5. SIMULATED outcome (even with passing assertions, never PASS).
    sm_sim = RunStateMachine.create(
        run_id="run_01JSIM",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SIMULATED,
        started_at=T0,
    )
    sec = _advance_to_collecting(sm_sim, include_optional=False)
    sim_run = sm_sim.complete_with_assertions(
        [
            AssertionResult(
                id="asr_1",
                run_id="run_01JSIM",
                assertion_id="records-preserved",
                status=AssertionStatus.PASS,
                required=True,
                expected=24,
                observed=24,
                message="Simulated pass.",
            )
        ],
        occurred_at=_ts(sec),
    )
    assert sim_run.status is RunLifecycleStatus.SIMULATED
    assert sim_run.verdict is TestVerdict.SIMULATED
    assert sm_sim.events[-1].event_type == "run.completed"


def test_cancellation_is_idempotent_and_interruption_recovers_active_runs() -> None:
    sm = RunStateMachine.create(
        run_id="run_01JCXL",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    sm.transition(RunLifecycleStatus.VALIDATING, occurred_at=_ts(1))
    first = sm.request_cancellation(occurred_at=_ts(5))
    assert not first.already_cancelled
    assert first.run.status is RunLifecycleStatus.CANCELLED
    assert first.run.verdict is TestVerdict.CANCELLED
    assert sm.events[-1].event_type == "run.cancelled"
    history_len = len(sm.history)

    # Repeating cancellation on CANCELLED is idempotent and does not append duplicate events.
    second = sm.request_cancellation(occurred_at=_ts(10))
    assert second.already_cancelled is True
    assert second.transition is None
    assert len(sm.history) == history_len

    # Raw transition out of CANCELLED (even to CANCELLED) is rejected.
    with pytest.raises(IllegalStateTransitionError):
        sm.transition(RunLifecycleStatus.VALIDATING, occurred_at=_ts(15))

    # Interruption on an active reconstructed run marks INFRASTRUCTURE_ERROR / ERROR.
    persisted_active = TestRun(
        id="run_01JINT",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        status=RunLifecycleStatus.UPGRADING,
        verdict=None,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    recovered_sm = RunStateMachine.from_persisted(persisted_active)
    interrupted = recovered_sm.interrupt(occurred_at=_ts(90))
    assert interrupted.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert interrupted.verdict is TestVerdict.ERROR
    assert interrupted.error_code == "RUN_INTERRUPTED"


def test_terminal_runs_cannot_be_resumed_or_retransitioned() -> None:
    for terminal_status in TERMINAL_RUN_STATUSES:
        mode = (
            ExecutionMode.SIMULATED
            if terminal_status is RunLifecycleStatus.SIMULATED
            else ExecutionMode.SANDBOX
        )
        persisted = _make_run_in_state(terminal_status, execution_mode=mode)
        sm = RunStateMachine.from_persisted(persisted)
        assert sm.is_terminal

        with pytest.raises(IllegalStateTransitionError) as exc_info:
            sm.transition(RunLifecycleStatus.VALIDATING, occurred_at=_ts(100))
        assert exc_info.value.code == "TERMINAL_RUN_IMMUTABLE"

        with pytest.raises(IllegalStateTransitionError):
            sm.interrupt(occurred_at=_ts(100))

        with pytest.raises(IllegalStateTransitionError):
            sm.timeout(occurred_at=_ts(100))

        if terminal_status is not RunLifecycleStatus.CANCELLED:
            with pytest.raises(IllegalStateTransitionError):
                sm.request_cancellation(occurred_at=_ts(100))


def test_plan_aware_transitions_and_monotonic_timestamps() -> None:
    raw_full = (CONTRACTS_DIR / "examples" / "sample-notes.v1.contract.json").read_text(
        encoding="utf-8"
    )
    full_plan = build_execution_plan(load_contract_json(raw_full), run_id="run_01JPLAN")
    sm_full = RunStateMachine.create(
        run_id="run_01JPLAN",
        project_id="sample-notes-m0",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        plan=full_plan,
    )
    for phase in (
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.STAGING,
        RunLifecycleStatus.STARTING_SANDBOX,
        RunLifecycleStatus.GUEST_BOOTSTRAP,
        RunLifecycleStatus.INSTALLING_BASELINE,
    ):
        sm_full.transition(phase, occurred_at=_ts(10))

    # Full plan includes SEED_FIXTURES; skipping directly to UPGRADING is rejected.
    with pytest.raises(IllegalStateTransitionError):
        sm_full.transition(RunLifecycleStatus.UPGRADING, occurred_at=_ts(20))

    # Minimal 3-step plan omits SEED_FIXTURES; entering SEEDING_FIXTURES is rejected.
    raw_min = (CONTRACTS_DIR / "fixtures" / "valid" / "minimal-three-steps.json").read_text(
        encoding="utf-8"
    )
    min_plan = build_execution_plan(load_contract_json(raw_min), run_id="run_01JMINP")
    sm_min = RunStateMachine.create(
        run_id="run_01JMINP",
        project_id="minimal-app",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        plan=min_plan,
    )
    for phase in (
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.STAGING,
        RunLifecycleStatus.STARTING_SANDBOX,
        RunLifecycleStatus.GUEST_BOOTSTRAP,
        RunLifecycleStatus.INSTALLING_BASELINE,
    ):
        sm_min.transition(phase, occurred_at=_ts(10))

    with pytest.raises(IllegalStateTransitionError):
        sm_min.transition(RunLifecycleStatus.SEEDING_FIXTURES, occurred_at=_ts(20))

    # Backwards timestamp is rejected.
    with pytest.raises(DomainValidationError):
        sm_min.transition(RunLifecycleStatus.UPGRADING, occurred_at=_ts(5))


def _load_plan(
    rel_path: str,
    *,
    run_id: str,
    execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
) -> ExecutionPlan:
    raw = (CONTRACTS_DIR / rel_path).read_text(encoding="utf-8")
    return build_execution_plan(
        load_contract_json(raw),
        run_id=run_id,
        execution_mode=execution_mode,
    )


def _make_planned_machine(
    rel_path: str,
    *,
    run_id: str,
    execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
) -> tuple[RunStateMachine, ExecutionPlan, int]:
    plan = _load_plan(rel_path, run_id=run_id, execution_mode=execution_mode)
    sm = RunStateMachine.create(
        run_id=run_id,
        project_id=plan.project_id,
        contract_snapshot_id="cnt_01JPLAN",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=execution_mode,
        started_at=T0,
        plan=plan,
    )
    next_sec = _advance_plan_to_collecting(sm, plan)
    return sm, plan, next_sec


def _advance_plan_to_collecting(sm: RunStateMachine, plan: ExecutionPlan) -> int:
    phase_names = {p.phase for p in plan.phases}
    phases = [
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.STAGING,
        RunLifecycleStatus.STARTING_SANDBOX,
        RunLifecycleStatus.GUEST_BOOTSTRAP,
        RunLifecycleStatus.INSTALLING_BASELINE,
    ]
    if PlanPhaseName.SEED_FIXTURES in phase_names:
        phases.append(RunLifecycleStatus.SEEDING_FIXTURES)
    if PlanPhaseName.CAPTURE_BASELINE in phase_names:
        phases.append(RunLifecycleStatus.CAPTURING_BASELINE)
    phases.extend(
        [
            RunLifecycleStatus.UPGRADING,
            RunLifecycleStatus.VERIFYING,
            RunLifecycleStatus.COLLECTING_EVIDENCE,
        ]
    )
    sec = 10
    for phase in phases:
        sm.transition(phase, occurred_at=_ts(sec), reason=f"enter {phase.value}")
        sec += 10
    return sec


def _result_for(
    run_id: str,
    assertion_id: str,
    *,
    result_id: str | None = None,
    status: AssertionStatus = AssertionStatus.PASS,
    required: bool = True,
    message: str | None = None,
) -> AssertionResult:
    return AssertionResult(
        id=result_id or f"asr_{assertion_id}",
        run_id=run_id,
        assertion_id=assertion_id,
        status=status,
        required=required,
        expected={"evaluated": True},
        observed={"status": status.value},
        message=message or f"Assertion '{assertion_id}' finished with {status.value}.",
    )


def test_incomplete_required_assertions_cannot_pass_and_produce_infrastructure_error() -> None:
    # sample-notes.v1.contract.json declares 4 required assertions.
    run_id = "run_01JINCOMP"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    assert len(plan.assertions) == 4
    assert all(a.required for a in plan.assertions)

    # Supply only one passing assertion result out of four planned required assertions.
    supplied = [
        _result_for(run_id, plan.assertions[0].id, status=AssertionStatus.PASS, required=True)
    ]
    final_run = sm.complete_with_assertions(supplied, occurred_at=_ts(next_sec))

    assert final_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert final_run.verdict is TestVerdict.ERROR
    assert final_run.error_code == "INCOMPLETE_ASSERTION_EVALUATION"
    assert final_run.error_summary is not None
    missing_ids = [a.id for a in plan.assertions[1:]]
    for missing_id in missing_ids:
        assert missing_id in final_run.error_summary

    assert sm.summary is not None
    assert sm.summary.total_assertions == 4
    assert sm.summary.required_passed == 1
    assert sm.summary.required_error == 3
    assert sm.summary.required_failed == 0
    assert sm.summary.required_blocked == 0
    assert sm.summary.required_skipped == 0

    assert len(sm.assertion_results) == 4
    assert tuple(r.assertion_id for r in sm.assertion_results) == tuple(a.id for a in plan.assertions)
    for res in sm.assertion_results[1:]:
        assert res.status is AssertionStatus.ERROR
        assert res.required is True
        assert res.observed is None
        assert "not evaluated" in res.message

    last_event = sm.events[-1]
    assert last_event.event_type == "run.failed"
    assert last_event.payload["metadata"]["missing_required_assertion_ids"] == tuple(missing_ids)
    assert last_event.to_dict()["payload"]["metadata"]["missing_required_assertion_ids"] == missing_ids
    assert last_event.payload["metadata"]["summary"]["required_error"] == 3


def test_missing_single_required_assertion_with_optional_passing_still_errors() -> None:
    # all-assertion-types.json has 8 required assertions and 3 optional assertions.
    run_id = "run_01JMIXMISS"
    sm, plan, next_sec = _make_planned_machine(
        "fixtures/valid/all-assertion-types.json",
        run_id=run_id,
    )
    missing_req = next(a for a in plan.assertions if a.required)
    supplied = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=a.required)
        for a in plan.assertions
        if a.id != missing_req.id
    ]

    final_run = sm.complete_with_assertions(supplied, occurred_at=_ts(next_sec))
    assert final_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert final_run.verdict is TestVerdict.ERROR
    assert final_run.error_code == "INCOMPLETE_ASSERTION_EVALUATION"
    assert missing_req.id in (final_run.error_summary or "")
    assert sm.summary is not None
    assert sm.summary.total_assertions == len(plan.assertions)
    assert sm.summary.required_error == 1
    assert sm.summary.required_passed == 7
    assert sm.summary.optional_passed == 3


def test_all_planned_required_assertions_passing_produces_pass_in_plan_order() -> None:
    run_id = "run_01JALLPASS"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    # Supply in reverse order to verify deterministic plan-order normalization.
    supplied = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=a.required)
        for a in reversed(plan.assertions)
    ]

    final_run = sm.complete_with_assertions(
        supplied,
        occurred_at=_ts(next_sec),
        manifest_sha256="b" * 64,
    )
    assert final_run.status is RunLifecycleStatus.PASSED
    assert final_run.verdict is TestVerdict.PASS
    assert final_run.error_code is None
    assert final_run.error_summary is None
    assert sm.summary is not None
    assert sm.summary.total_assertions == 4
    assert sm.summary.required_passed == 4
    assert tuple(r.assertion_id for r in sm.assertion_results) == tuple(a.id for a in plan.assertions)
    assert sm.events[-1].event_type == "run.completed"


def test_planned_required_fail_blocked_skipped_and_error_outcomes() -> None:
    # 1. One required assertion failing -> FAILED / FAIL.
    sm_fail, plan_fail, sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id="run_01JPFAIL",
    )
    fail_results = [
        _result_for(
            "run_01JPFAIL",
            a.id,
            status=AssertionStatus.FAIL if a.id == "records-preserved" else AssertionStatus.PASS,
            required=True,
        )
        for a in plan_fail.assertions
    ]
    failed_run = sm_fail.complete_with_assertions(fail_results, occurred_at=_ts(sec))
    assert failed_run.status is RunLifecycleStatus.FAILED
    assert failed_run.verdict is TestVerdict.FAIL
    assert failed_run.error_code == "CONTINUITY_ASSERTION_FAILED"
    assert sm_fail.summary is not None
    assert sm_fail.summary.total_assertions == 4
    assert sm_fail.summary.required_passed == 3
    assert sm_fail.summary.required_failed == 1

    # 2. One required assertion blocked -> BLOCKED / BLOCKED.
    sm_blk, plan_blk, sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id="run_01JPBLK",
    )
    blk_results = [
        _result_for(
            "run_01JPBLK",
            a.id,
            status=AssertionStatus.BLOCKED if a.id == "backup-created" else AssertionStatus.PASS,
            required=True,
        )
        for a in plan_blk.assertions
    ]
    blocked_run = sm_blk.complete_with_assertions(blk_results, occurred_at=_ts(sec))
    assert blocked_run.status is RunLifecycleStatus.BLOCKED
    assert blocked_run.verdict is TestVerdict.BLOCKED
    assert blocked_run.error_code == "ASSERTION_BLOCKED"
    assert sm_blk.events[-1].event_type == "run.blocked"
    assert sm_blk.summary is not None
    assert sm_blk.summary.required_blocked == 1

    # 3. Required assertion skipped or errored -> INFRASTRUCTURE_ERROR / ERROR (never PASS).
    for bad_status in (AssertionStatus.SKIPPED, AssertionStatus.ERROR):
        rid = f"run_01JP{bad_status.value}"
        sm_bad, plan_bad, sec = _make_planned_machine(
            "examples/sample-notes.v1.contract.json",
            run_id=rid,
        )
        bad_results = [
            _result_for(
                rid,
                a.id,
                status=bad_status if a.id == "word-count-transformed" else AssertionStatus.PASS,
                required=True,
            )
            for a in plan_bad.assertions
        ]
        err_run = sm_bad.complete_with_assertions(bad_results, occurred_at=_ts(sec))
        assert err_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
        assert err_run.verdict is TestVerdict.ERROR
        assert err_run.error_code == "ASSERTION_EVALUATION_ERROR"


def test_missing_optional_assertions_are_explicitly_recorded_as_skipped() -> None:
    run_id = "run_01JOPTSKIP"
    sm, plan, next_sec = _make_planned_machine(
        "fixtures/valid/all-assertion-types.json",
        run_id=run_id,
    )
    required_assertions = [a for a in plan.assertions if a.required]
    optional_assertions = [a for a in plan.assertions if not a.required]
    assert len(required_assertions) == 8
    assert len(optional_assertions) == 3

    # Evaluate all 8 required assertions (PASS) and 1 optional assertion (FAIL), omitting 2 optionals.
    supplied = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=True)
        for a in required_assertions
    ]
    supplied.append(
        _result_for(
            run_id,
            optional_assertions[0].id,
            status=AssertionStatus.FAIL,
            required=False,
        )
    )

    final_run = sm.complete_with_assertions(supplied, occurred_at=_ts(next_sec))
    assert final_run.status is RunLifecycleStatus.PASSED
    assert final_run.verdict is TestVerdict.PASS

    assert sm.summary is not None
    assert sm.summary.total_assertions == 11
    assert sm.summary.required_passed == 8
    assert sm.summary.optional_failed == 1
    assert sm.summary.optional_skipped == 2
    assert sm.summary.optional_passed == 0

    by_id = {res.assertion_id: res for res in sm.assertion_results}
    assert set(by_id) == {a.id for a in plan.assertions}
    for omitted_opt in optional_assertions[1:]:
        skipped = by_id[omitted_opt.id]
        assert skipped.status is AssertionStatus.SKIPPED
        assert skipped.required is False
        assert skipped.observed is None
        assert "SKIPPED" in skipped.message

    event_meta = sm.events[-1].payload["metadata"]
    assert event_meta["missing_required_assertion_ids"] == ()
    assert event_meta["missing_optional_assertion_ids"] == tuple(
        a.id for a in optional_assertions[1:]
    )
    assert event_meta["summary"]["optional_skipped"] == 2


def test_duplicate_unknown_wrong_run_and_mismatched_results_are_rejected_atomically() -> None:
    run_id = "run_01JVALERR"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    valid_all = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=a.required)
        for a in plan.assertions
    ]

    def _snapshot() -> tuple:
        return (
            sm.run,
            sm.status,
            sm.verdict,
            sm.is_terminal,
            sm.history,
            sm.events,
            sm.summary,
            sm.assertion_results,
        )

    baseline_snapshot = _snapshot()

    # 1. Duplicate assertion_id (two results for the same planned assertion).
    dup_assertion_results = [
        *valid_all[:-1],
        _result_for(
            run_id,
            plan.assertions[0].id,
            result_id="asr_duplicate_check",
            status=AssertionStatus.PASS,
            required=True,
        ),
    ]
    with pytest.raises(DomainValidationError) as exc_dup_assertion:
        sm.complete_with_assertions(dup_assertion_results, occurred_at=_ts(next_sec))
    assert exc_dup_assertion.value.code == "DUPLICATE_ASSERTION_RESULT"
    assert _snapshot() == baseline_snapshot

    # 2. Duplicate AssertionResult.id across distinct planned assertions.
    dup_result_id = [
        valid_all[0],
        _result_for(
            run_id,
            plan.assertions[1].id,
            result_id=valid_all[0].id,
            status=AssertionStatus.PASS,
            required=True,
        ),
        *valid_all[2:],
    ]
    with pytest.raises(DomainValidationError) as exc_dup_id:
        sm.complete_with_assertions(dup_result_id, occurred_at=_ts(next_sec))
    assert exc_dup_id.value.code == "DUPLICATE_ASSERTION_RESULT_ID"
    assert _snapshot() == baseline_snapshot

    # 3. Unknown assertion_id not present in execution plan.
    unknown_results = [
        *valid_all,
        _result_for(run_id, "invented-assertion-id", status=AssertionStatus.PASS, required=True),
    ]
    with pytest.raises(DomainValidationError) as exc_unknown:
        sm.complete_with_assertions(unknown_results, occurred_at=_ts(next_sec))
    assert exc_unknown.value.code == "UNKNOWN_ASSERTION_ID"
    assert _snapshot() == baseline_snapshot

    # 4. Result belonging to another run_id.
    other_run_results = [
        _result_for("run_OTHER", plan.assertions[0].id, status=AssertionStatus.PASS, required=True),
        *valid_all[1:],
    ]
    with pytest.raises(DomainValidationError) as exc_wrong_run:
        sm.complete_with_assertions(other_run_results, occurred_at=_ts(next_sec))
    assert exc_wrong_run.value.code == "ASSERTION_RUN_ID_MISMATCH"
    assert _snapshot() == baseline_snapshot

    # 5. Required flag mismatch (trying to downgrade a required assertion to optional).
    downgraded_results = [
        _result_for(run_id, plan.assertions[0].id, status=AssertionStatus.FAIL, required=False),
        *valid_all[1:],
    ]
    with pytest.raises(DomainValidationError) as exc_req_mismatch:
        sm.complete_with_assertions(downgraded_results, occurred_at=_ts(next_sec))
    assert exc_req_mismatch.value.code == "ASSERTION_REQUIRED_MISMATCH"
    assert _snapshot() == baseline_snapshot

    # 6. Backwards occurred_at timestamp during finalization leaves state unchanged.
    with pytest.raises(DomainValidationError):
        sm.complete_with_assertions(valid_all, occurred_at=_ts(next_sec - 50))
    assert _snapshot() == baseline_snapshot

    # 7. Invalid manifest_sha256 leaves state unchanged.
    with pytest.raises(DomainValidationError):
        sm.complete_with_assertions(valid_all, occurred_at=_ts(next_sec), manifest_sha256="not-a-sha")
    assert _snapshot() == baseline_snapshot

    # 8. Calling complete_with_assertions before COLLECTING_EVIDENCE leaves state unchanged.
    early_plan = _load_plan("examples/sample-notes.v1.contract.json", run_id="run_01JEARLY")
    early_sm = RunStateMachine.create(
        run_id="run_01JEARLY",
        project_id=early_plan.project_id,
        contract_snapshot_id="cnt_01JPLAN",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        plan=early_plan,
    )
    early_sm.transition(RunLifecycleStatus.VALIDATING, occurred_at=_ts(10))
    early_snapshot = (early_sm.run, early_sm.history, early_sm.events, early_sm.summary, early_sm.assertion_results)
    with pytest.raises(IllegalStateTransitionError):
        early_sm.complete_with_assertions([], occurred_at=_ts(20))
    assert (early_sm.run, early_sm.history, early_sm.events, early_sm.summary, early_sm.assertion_results) == early_snapshot

    # State machine remains completely healthy and can still finalize cleanly afterwards.
    completed = sm.complete_with_assertions(valid_all, occurred_at=_ts(next_sec))
    assert completed.status is RunLifecycleStatus.PASSED
    assert completed.verdict is TestVerdict.PASS

    # 9. Calling complete_with_assertions on a terminal run leaves state unchanged.
    terminal_snapshot = _snapshot()
    with pytest.raises(IllegalStateTransitionError):
        sm.complete_with_assertions(valid_all, occurred_at=_ts(next_sec + 10))
    assert _snapshot() == terminal_snapshot


def test_simulated_and_empty_assertion_sets_never_produce_pass() -> None:
    # 1. Simulated run with complete passing planned assertions -> SIMULATED (never PASS).
    sim_sm, sim_plan, sim_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id="run_01JSIMFULL",
        execution_mode=ExecutionMode.SIMULATED,
    )
    sim_results = [
        _result_for("run_01JSIMFULL", a.id, status=AssertionStatus.PASS, required=a.required)
        for a in sim_plan.assertions
    ]
    sim_run = sim_sm.complete_with_assertions(sim_results, occurred_at=_ts(sim_sec))
    assert sim_run.status is RunLifecycleStatus.SIMULATED
    assert sim_run.verdict is TestVerdict.SIMULATED
    assert sim_sm.summary is not None
    assert sim_sm.summary.required_passed == 4

    # 2. Simulated run with missing required planned assertion -> INFRASTRUCTURE_ERROR / ERROR.
    sim_inc_sm, sim_inc_plan, sim_inc_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id="run_01JSIMINC",
        execution_mode=ExecutionMode.SIMULATED,
    )
    sim_inc_run = sim_inc_sm.complete_with_assertions(
        [_result_for("run_01JSIMINC", sim_inc_plan.assertions[0].id)],
        occurred_at=_ts(sim_inc_sec),
    )
    assert sim_inc_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert sim_inc_run.verdict is TestVerdict.ERROR

    # 3. Empty assertion results with a plan -> INFRASTRUCTURE_ERROR / ERROR.
    empty_plan_sm, _, empty_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id="run_01JEMPTYPLAN",
    )
    empty_plan_run = empty_plan_sm.complete_with_assertions([], occurred_at=_ts(empty_sec))
    assert empty_plan_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert empty_plan_run.verdict is TestVerdict.ERROR
    assert empty_plan_sm.summary is not None
    assert empty_plan_sm.summary.total_assertions == 4
    assert empty_plan_sm.summary.required_error == 4

    # 4. Empty assertion results without a plan retains R-07 ERROR / INFRASTRUCTURE_ERROR.
    no_plan_sm = RunStateMachine.create(
        run_id="run_01JNOPLANEMPTY",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    no_plan_sec = _advance_to_collecting(no_plan_sm, include_optional=False)
    no_plan_run = no_plan_sm.complete_with_assertions([], occurred_at=_ts(no_plan_sec))
    assert no_plan_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert no_plan_run.verdict is TestVerdict.ERROR
    assert no_plan_sm.summary is not None
    assert no_plan_sm.summary.total_assertions == 0

    # 5. Manually crafted plan with zero assertions never passes (both SANDBOX and SIMULATED).
    for mode in (ExecutionMode.SANDBOX, ExecutionMode.SIMULATED):
        rid = f"run_01JZERO_{mode.name}"
        base_plan = _load_plan(
            "fixtures/valid/minimal-three-steps.json",
            run_id=rid,
            execution_mode=mode,
        )
        zero_plan = replace(base_plan, assertions=())
        zero_sm = RunStateMachine.create(
            run_id=rid,
            project_id=zero_plan.project_id,
            contract_snapshot_id="cnt_1",
            from_release_id="rel_v1",
            to_release_id="rel_v2",
            execution_mode=mode,
            started_at=T0,
            plan=zero_plan,
        )
        zero_sec = _advance_plan_to_collecting(zero_sm, zero_plan)
        zero_run = zero_sm.complete_with_assertions([], occurred_at=_ts(zero_sec))
        assert zero_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
        assert zero_run.verdict is TestVerdict.ERROR

    # 6. Plan containing only optional assertions cannot produce PASS even when empty or optional passes.
    opt_only_base = _load_plan(
        "fixtures/valid/minimal-three-steps.json",
        run_id="run_01JOPTONLY",
    )
    opt_only_plan = replace(
        opt_only_base,
        assertions=(replace(opt_only_base.assertions[0], required=False),),
    )
    opt_only_sm = RunStateMachine.create(
        run_id="run_01JOPTONLY",
        project_id=opt_only_plan.project_id,
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        plan=opt_only_plan,
    )
    opt_only_sec = _advance_plan_to_collecting(opt_only_sm, opt_only_plan)
    opt_only_run = opt_only_sm.complete_with_assertions([], occurred_at=_ts(opt_only_sec))
    assert opt_only_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert opt_only_run.verdict is TestVerdict.ERROR
    assert opt_only_sm.summary is not None
    assert opt_only_sm.summary.optional_skipped == 1

    # 7. Planless runs still reject duplicate assertion_id / id and wrong run_id atomically.
    planless_sm = RunStateMachine.create(
        run_id="run_01JPLANLESS",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    planless_sec = _advance_to_collecting(planless_sm, include_optional=False)
    with pytest.raises(DomainValidationError) as planless_dup:
        planless_sm.complete_with_assertions(
            [
                _result_for("run_01JPLANLESS", "chk-1", result_id="asr_1"),
                _result_for("run_01JPLANLESS", "chk-1", result_id="asr_2"),
            ],
            occurred_at=_ts(planless_sec),
        )
    assert planless_dup.value.code == "DUPLICATE_ASSERTION_RESULT"
    assert planless_sm.status is RunLifecycleStatus.COLLECTING_EVIDENCE


def test_long_missing_assertion_id_and_synthetic_id_collision_remain_valid() -> None:
    raw = json.loads(
        (CONTRACTS_DIR / "fixtures" / "valid" / "minimal-three-steps.json").read_text(
            encoding="utf-8"
        )
    )
    long_id = "a" * 60
    raw_copy = copy.deepcopy(raw)
    raw_copy["assertions"].append(
        {
            "id": long_id,
            "type": "file_exists",
            "required": True,
            "path": "state/extra.json",
        }
    )
    plan = build_execution_plan(load_contract_json(json.dumps(raw_copy)), run_id="run_01JLONGID")
    sm = RunStateMachine.create(
        run_id="run_01JLONGID",
        project_id=plan.project_id,
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        plan=plan,
    )
    sec = _advance_plan_to_collecting(sm, plan)

    # First supplied result collides with the default synthetic prefix for a missing short assertion id.
    short_missing_id = "state-extra-check"
    raw_copy["assertions"].append(
        {
            "id": short_missing_id,
            "type": "file_exists",
            "required": True,
            "path": "state/extra2.json",
        }
    )
    plan_with_collision = build_execution_plan(
        load_contract_json(json.dumps(raw_copy)),
        run_id="run_01JLONGID",
    )
    sm = RunStateMachine.create(
        run_id="run_01JLONGID",
        project_id=plan_with_collision.project_id,
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        plan=plan_with_collision,
    )
    sec = _advance_plan_to_collecting(sm, plan_with_collision)

    supplied = [
        _result_for(
            "run_01JLONGID",
            "state-file-exists",
            result_id=f"asr_missing_{short_missing_id}",
            status=AssertionStatus.PASS,
            required=True,
        )
    ]
    final_run = sm.complete_with_assertions(supplied, occurred_at=_ts(sec))
    assert final_run.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert final_run.verdict is TestVerdict.ERROR
    assert len(sm.assertion_results) == 3
    assert len({r.id for r in sm.assertion_results}) == 3
    for res in sm.assertion_results:
        assert len(res.id) <= 64
    assert sm.assertion_results[1].assertion_id == long_id
    assert sm.assertion_results[2].assertion_id == short_missing_id

    # Duplicate planned assertion ids inside a manually crafted plan are rejected upfront.
    bad_plan = replace(plan, assertions=(plan.assertions[0], plan.assertions[0]))
    with pytest.raises(DomainValidationError) as dup_plan_exc:
        RunStateMachine.create(
            run_id="run_01JBADPLAN",
            project_id=bad_plan.project_id,
            contract_snapshot_id="cnt_1",
            from_release_id="rel_v1",
            to_release_id="rel_v2",
            execution_mode=ExecutionMode.SANDBOX,
            started_at=T0,
            plan=replace(bad_plan, run_id="run_01JBADPLAN"),
        )
    assert dup_plan_exc.value.code == "DUPLICATE_PLANNED_ASSERTION_ID"


def test_reconstructs_full_event_sequence_and_payloads_from_persisted_history() -> None:
    run_id = "run_01JRECON"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    results = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=True)
        for a in plan.assertions
    ]
    sm.complete_with_assertions(results, occurred_at=_ts(next_sec), manifest_sha256="c" * 64)
    assert len(sm.history) == 12
    assert len(sm.events) == 12

    caller_history = list(sm.history)
    reconstructed = RunStateMachine.from_persisted(
        sm.run,
        plan=plan,
        history=caller_history,
        events=None,
    )
    # Mutating caller's list after reconstruction must not alter the machine.
    caller_history.pop()

    assert reconstructed.reconstruction_mode is ReconstructionMode.VERIFIED_HISTORY
    assert reconstructed.has_complete_history is True
    assert reconstructed.is_terminal is True
    assert reconstructed.history == sm.history
    assert len(reconstructed.events) == len(sm.history)
    assert reconstructed.events == sm.events
    assert [e.sequence for e in reconstructed.events] == list(range(1, 13))
    assert reconstructed.events[0].event_type == "run.created"
    assert reconstructed.events[1].event_type == "run.phase_changed"
    assert reconstructed.events[-1].event_type == "run.completed"
    assert reconstructed.events[-1].payload["verdict"] == "PASS"
    assert reconstructed.events[-1].payload["from_status"] == "COLLECTING_EVIDENCE"
    assert reconstructed.events[-1].payload["metadata"]["summary"]["required_passed"] == 4

    # Error terminal run also preserves error_code, reason, and event_type across full reconstruction.
    err_run_id = "run_01JRECONERR"
    sm_err, err_plan, err_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=err_run_id,
    )
    sm_err.fail_infrastructure(
        occurred_at=_ts(err_sec),
        reason="Guest artifact hash mismatch",
        error_code="ARTIFACT_REJECTED",
    )
    reconstructed_err = RunStateMachine.from_persisted(
        sm_err.run,
        plan=err_plan,
        history=sm_err.history,
    )
    assert reconstructed_err.events == sm_err.events
    assert reconstructed_err.events[-1].event_type == "run.failed"
    assert reconstructed_err.events[-1].payload["error_code"] == "ARTIFACT_REJECTED"
    assert reconstructed_err.events[-1].payload["reason"] == "Guest artifact hash mismatch"


def test_reconstructs_events_preserving_exact_sequences_and_non_utc_timestamps() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    t0_ist = T0.astimezone(ist)
    t1_ist = _ts(15).astimezone(ist)
    run = TestRun(
        id="run_01JTZ",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        status=RunLifecycleStatus.STAGING,
        verdict=None,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    history = [
        TransitionRecord(
            sequence=1,
            from_status=None,
            to_status=RunLifecycleStatus.CREATED,
            occurred_at=t0_ist,
            reason="run created",
            metadata={"execution_mode": ExecutionMode.SANDBOX.value},
        ),
        TransitionRecord(
            sequence=2,
            from_status=RunLifecycleStatus.CREATED,
            to_status=RunLifecycleStatus.VALIDATING,
            occurred_at=t1_ist,
            reason="validate inputs",
        ),
        TransitionRecord(
            sequence=3,
            from_status=RunLifecycleStatus.VALIDATING,
            to_status=RunLifecycleStatus.STAGING,
            occurred_at=t1_ist,  # equal consecutive timestamp allowed
            reason="stage inputs",
        ),
    ]
    sm = RunStateMachine.from_persisted(run, history=history)
    assert [r.sequence for r in sm.history] == [1, 2, 3]
    assert [e.sequence for e in sm.events] == [1, 2, 3]
    assert sm.events[0].occurred_at == T0
    assert sm.events[1].occurred_at == _ts(15)
    assert sm.events[2].occurred_at == _ts(15)
    assert [e.id for e in sm.events] == [
        "evt_run_01JTZ_0001",
        "evt_run_01JTZ_0002",
        "evt_run_01JTZ_0003",
    ]


def test_history_validation_rejects_malformed_sequences_chains_transitions_and_timestamps() -> None:
    run_id = "run_01JBADHIST"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    results = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=True)
        for a in plan.assertions
    ]
    sm.complete_with_assertions(results, occurred_at=_ts(next_sec))
    base_history = list(sm.history)

    # 1. Empty history rejected.
    with pytest.raises(DomainValidationError) as exc_empty:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=[])
    assert exc_empty.value.code == "EMPTY_TRANSITION_HISTORY"

    # 2. Non-contiguous sequence numbers rejected.
    gap_history = list(base_history)
    gap_history[2] = replace(gap_history[2], sequence=99)
    with pytest.raises(DomainValidationError) as exc_gap:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=gap_history)
    assert exc_gap.value.code == "NON_CONTIGUOUS_SEQUENCE"

    start_at_two = [replace(r, sequence=r.sequence + 1) for r in base_history]
    with pytest.raises(DomainValidationError) as exc_seq2:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=start_at_two)
    assert exc_seq2.value.code == "NON_CONTIGUOUS_SEQUENCE"

    # 3. Invalid first history record rejected (non-CREATED, non-None from_status, verdict on CREATED, checkpoint, pre-start).
    bad_first_status = list(base_history)
    bad_first_status[0] = replace(bad_first_status[0], to_status=RunLifecycleStatus.VALIDATING)
    with pytest.raises(DomainValidationError) as exc_first_status:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=bad_first_status)
    assert exc_first_status.value.code == "INVALID_INITIAL_HISTORY_RECORD"

    bad_first_from = list(base_history)
    bad_first_from[0] = replace(bad_first_from[0], from_status=RunLifecycleStatus.CREATED)
    with pytest.raises(DomainValidationError) as exc_first_from:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=bad_first_from)
    assert exc_first_from.value.code == "INVALID_INITIAL_HISTORY_RECORD"

    bad_first_verdict = list(base_history)
    bad_first_verdict[0] = replace(bad_first_verdict[0], verdict=TestVerdict.PASS)
    with pytest.raises(DomainValidationError):
        RunStateMachine.from_persisted(sm.run, plan=plan, history=bad_first_verdict)

    bad_first_checkpoint = list(base_history)
    bad_first_checkpoint[0] = replace(bad_first_checkpoint[0], is_checkpoint=True)
    with pytest.raises(DomainValidationError) as exc_chk:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=bad_first_checkpoint)
    assert exc_chk.value.code == "CHECKPOINT_IN_HISTORY"

    bad_first_ts = list(base_history)
    bad_first_ts[0] = replace(bad_first_ts[0], occurred_at=_ts(-5))
    with pytest.raises(DomainValidationError) as exc_prestart:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=bad_first_ts)
    assert exc_prestart.value.code == "HISTORY_TIMESTAMP_PRECEDES_START"

    # 4. Broken from_status -> to_status chain rejected.
    broken_chain = list(base_history)
    broken_chain[3] = replace(broken_chain[3], from_status=RunLifecycleStatus.VALIDATING)
    with pytest.raises(DomainValidationError) as exc_chain:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=broken_chain)
    assert exc_chain.value.code == "BROKEN_TRANSITION_CHAIN"

    # 5. Illegal intermediate lifecycle transition rejected (both general and plan-restricted).
    illegal_skip = [
        base_history[0],
        TransitionRecord(
            sequence=2,
            from_status=RunLifecycleStatus.CREATED,
            to_status=RunLifecycleStatus.UPGRADING,
            occurred_at=_ts(10),
        ),
    ]
    illegal_run = _make_run_in_state(RunLifecycleStatus.UPGRADING)
    with pytest.raises(DomainValidationError) as exc_illegal:
        RunStateMachine.from_persisted(illegal_run, history=illegal_skip)
    assert exc_illegal.value.code == "ILLEGAL_HISTORY_TRANSITION"

    # Plan without SEED_FIXTURES rejects SEEDING_FIXTURES in history.
    min_plan = _load_plan("fixtures/valid/minimal-three-steps.json", run_id="run_01JMINHIST")
    min_run = TestRun(
        id="run_01JMINHIST",
        project_id=min_plan.project_id,
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        status=RunLifecycleStatus.SEEDING_FIXTURES,
        verdict=None,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    min_seed_history = [
        TransitionRecord(1, None, RunLifecycleStatus.CREATED, _ts(0)),
        TransitionRecord(2, RunLifecycleStatus.CREATED, RunLifecycleStatus.VALIDATING, _ts(10)),
        TransitionRecord(3, RunLifecycleStatus.VALIDATING, RunLifecycleStatus.STAGING, _ts(20)),
        TransitionRecord(4, RunLifecycleStatus.STAGING, RunLifecycleStatus.STARTING_SANDBOX, _ts(30)),
        TransitionRecord(5, RunLifecycleStatus.STARTING_SANDBOX, RunLifecycleStatus.GUEST_BOOTSTRAP, _ts(40)),
        TransitionRecord(6, RunLifecycleStatus.GUEST_BOOTSTRAP, RunLifecycleStatus.INSTALLING_BASELINE, _ts(50)),
        TransitionRecord(7, RunLifecycleStatus.INSTALLING_BASELINE, RunLifecycleStatus.SEEDING_FIXTURES, _ts(60)),
    ]
    with pytest.raises(DomainValidationError) as exc_plan_illegal:
        RunStateMachine.from_persisted(min_run, plan=min_plan, history=min_seed_history)
    assert exc_plan_illegal.value.code == "ILLEGAL_HISTORY_TRANSITION"

    # Transition after terminal state rejected.
    after_terminal = [
        *base_history,
        TransitionRecord(
            sequence=len(base_history) + 1,
            from_status=RunLifecycleStatus.PASSED,
            to_status=RunLifecycleStatus.FAILED,
            occurred_at=_ts(next_sec + 10),
            verdict=TestVerdict.FAIL,
        ),
    ]
    with pytest.raises(DomainValidationError) as exc_after_term:
        RunStateMachine.from_persisted(
            replace(sm.run, status=RunLifecycleStatus.FAILED, verdict=TestVerdict.FAIL, finished_at=_ts(next_sec + 10)),
            plan=plan,
            history=after_terminal,
        )
    assert exc_after_term.value.code == "TRANSITION_AFTER_TERMINAL"

    # 6. Backwards timestamps rejected.
    backwards_ts = list(base_history)
    backwards_ts[4] = replace(backwards_ts[4], occurred_at=_ts(15))
    with pytest.raises(DomainValidationError) as exc_backwards:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=backwards_ts)
    assert exc_backwards.value.code == "NON_MONOTONIC_TIMESTAMP"

    # 7. History whose final status differs from TestRun.status rejected.
    with pytest.raises(DomainValidationError) as exc_status_mismatch:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history[:-1])
    assert exc_status_mismatch.value.code == "HISTORY_STATUS_MISMATCH"

    # 8. Inconsistent terminal verdict or finished_at rejected.
    with pytest.raises(DomainValidationError) as exc_finished_mismatch:
        RunStateMachine.from_persisted(
            replace(sm.run, finished_at=_ts(next_sec + 30)),
            plan=plan,
            history=base_history,
        )
    assert exc_finished_mismatch.value.code == "HISTORY_TIMESTAMP_MISMATCH"

    bad_verdict_history = list(base_history)
    bad_verdict_history[-1] = replace(bad_verdict_history[-1], verdict=TestVerdict.FAIL)
    with pytest.raises(DomainValidationError):
        RunStateMachine.from_persisted(sm.run, plan=plan, history=bad_verdict_history)

    # Original caller snapshot list was never mutated by rejected validations.
    assert base_history == list(sm.history)


def test_event_validation_rejects_foreign_duplicate_reordered_missing_and_mismatched_events() -> None:
    run_id = "run_01JBADEVT"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    results = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=True)
        for a in plan.assertions
    ]
    sm.complete_with_assertions(results, occurred_at=_ts(next_sec))
    base_history = list(sm.history)
    base_events = list(sm.events)

    # Valid round-trip succeeds and defensively copies caller lists.
    valid_sm = RunStateMachine.from_persisted(
        sm.run,
        plan=plan,
        history=base_history,
        events=base_events,
    )
    assert valid_sm.events == sm.events
    assert valid_sm.history == sm.history

    # 1. Event belonging to another run rejected.
    foreign_events = list(base_events)
    foreign_events[0] = replace(foreign_events[0], run_id="run_OTHER")
    with pytest.raises(DomainValidationError) as exc_foreign:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=foreign_events)
    assert exc_foreign.value.code == "EVENT_RUN_ID_MISMATCH"

    # 2. Duplicate event id rejected.
    dup_id_events = list(base_events)
    dup_id_events[1] = replace(dup_id_events[1], id=dup_id_events[0].id)
    with pytest.raises(DomainValidationError) as exc_dup_id:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=dup_id_events)
    assert exc_dup_id.value.code == "DUPLICATE_EVENT_ID"

    # 3. Duplicate event sequence rejected.
    dup_seq_events = list(base_events)
    dup_seq_events[1] = replace(dup_seq_events[1], sequence=1)
    with pytest.raises(DomainValidationError) as exc_dup_seq:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=dup_seq_events)
    assert exc_dup_seq.value.code == "DUPLICATE_EVENT_SEQUENCE"

    # 4. Reordered events rejected.
    reordered_events = list(base_events)
    reordered_events[0], reordered_events[1] = reordered_events[1], reordered_events[0]
    with pytest.raises(DomainValidationError) as exc_reordered:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=reordered_events)
    assert exc_reordered.value.code == "EVENT_SEQUENCE_MISMATCH"

    # 5. Missing or extra events rejected.
    with pytest.raises(DomainValidationError) as exc_missing:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=base_events[:-1])
    assert exc_missing.value.code == "EVENT_HISTORY_COUNT_MISMATCH"

    with pytest.raises(DomainValidationError) as exc_extra:
        RunStateMachine.from_persisted(
            sm.run,
            plan=plan,
            history=base_history,
            events=[*base_events, base_events[-1]],
        )
    assert exc_extra.value.code == "EVENT_HISTORY_COUNT_MISMATCH"

    # 6. Timestamp and event_type mismatches rejected.
    bad_ts_events = list(base_events)
    bad_ts_events[2] = replace(bad_ts_events[2], occurred_at=_ts(next_sec + 5))
    with pytest.raises(DomainValidationError) as exc_ts:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=bad_ts_events)
    assert exc_ts.value.code == "EVENT_TIMESTAMP_MISMATCH"

    bad_type_events = list(base_events)
    bad_type_events[-1] = replace(bad_type_events[-1], event_type="run.phase_changed")
    with pytest.raises(DomainValidationError) as exc_type:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=bad_type_events)
    assert exc_type.value.code == "EVENT_TYPE_MISMATCH"

    # 7. Event payload mismatches (status, execution_mode, from_status, verdict, metadata) rejected.
    for mutated_payload in (
        {**dict(base_events[-1].payload), "status": "FAILED"},
        {**dict(base_events[-1].payload), "execution_mode": "simulated"},
        {**dict(base_events[-1].payload), "from_status": "VERIFYING"},
        {**dict(base_events[-1].payload), "verdict": "FAIL"},
        {**dict(base_events[-1].payload), "reason": "tampered reason"},
        {**dict(base_events[-1].payload), "metadata": {"tampered": True}},
        {**dict(base_events[-1].payload), "checkpoint": True},
    ):
        tampered_events = list(base_events)
        tampered_events[-1] = replace(tampered_events[-1], payload=mutated_payload)
        with pytest.raises(DomainValidationError) as exc_payload:
            RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=tampered_events)
        assert exc_payload.value.code == "EVENT_PAYLOAD_MISMATCH"

    # 8. Supplying events without history is rejected.
    with pytest.raises(DomainValidationError) as exc_no_hist:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=None, events=base_events)
    assert exc_no_hist.value.code == "EVENTS_WITHOUT_HISTORY"


def test_snapshot_reconstruction_without_history_uses_explicit_checkpoint_without_false_completion_event() -> None:
    # Terminal runs reconstructed from snapshot alone must NOT emit run.completed / run.failed.
    for terminal_status in TERMINAL_RUN_STATUSES:
        mode = (
            ExecutionMode.SIMULATED
            if terminal_status is RunLifecycleStatus.SIMULATED
            else ExecutionMode.SANDBOX
        )
        persisted = _make_run_in_state(terminal_status, execution_mode=mode)
        sm = RunStateMachine.from_persisted(persisted)

        assert sm.reconstruction_mode is ReconstructionMode.SNAPSHOT_CHECKPOINT
        assert sm.has_complete_history is False
        assert sm.is_terminal is True
        assert len(sm.history) == 1
        assert sm.history[0].is_checkpoint is True
        assert sm.history[0].from_status is None
        assert sm.history[0].to_status is terminal_status
        assert sm.history[0].metadata["checkpoint_only"] is True
        assert sm.history[0].metadata["audit_trail_complete"] is False

        assert len(sm.events) == 1
        evt = sm.events[0]
        assert evt.event_type == "run.checkpoint_reconstructed"
        assert evt.event_type not in {"run.completed", "run.failed", "run.blocked", "run.cancelled"}
        assert evt.payload["checkpoint"] is True
        assert evt.payload["status"] == terminal_status.value
        assert evt.payload["metadata"]["audit_trail_complete"] is False

    # Active non-CREATED snapshot also starts as SNAPSHOT_CHECKPOINT and stays incomplete after interrupt.
    active_run = _make_run_in_state(RunLifecycleStatus.UPGRADING)
    active_sm = RunStateMachine.from_persisted(active_run)
    assert active_sm.reconstruction_mode is ReconstructionMode.SNAPSHOT_CHECKPOINT
    assert active_sm.has_complete_history is False
    assert active_sm.events[0].event_type == "run.checkpoint_reconstructed"

    active_sm.interrupt(occurred_at=_ts(90))
    assert active_sm.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert active_sm.has_complete_history is False
    assert len(active_sm.history) == 2
    assert len(active_sm.events) == 2
    assert active_sm.events[1].event_type == "run.failed"

    # Normal new-run creation preserves CREATED mode and run.created event.
    fresh_sm = RunStateMachine.create(
        run_id="run_01JFRESH",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    assert fresh_sm.reconstruction_mode is ReconstructionMode.CREATED
    assert fresh_sm.has_complete_history is True
    assert fresh_sm.history[0].is_checkpoint is False
    assert fresh_sm.events[0].event_type == "run.created"


def test_failed_operations_on_reconstructed_machine_leave_state_unchanged() -> None:
    run_id = "run_01JRECONATOMIC"
    plan = _load_plan("examples/sample-notes.v1.contract.json", run_id=run_id)
    live_sm = RunStateMachine.create(
        run_id=run_id,
        project_id=plan.project_id,
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        plan=plan,
    )
    sec = _advance_plan_to_collecting(live_sm, plan)

    reconstructed = RunStateMachine.from_persisted(
        live_sm.run,
        plan=plan,
        history=live_sm.history,
        events=live_sm.events,
    )
    snapshot = (
        reconstructed.run,
        reconstructed.status,
        reconstructed.verdict,
        reconstructed.history,
        reconstructed.events,
        reconstructed.summary,
        reconstructed.assertion_results,
        reconstructed.reconstruction_mode,
        reconstructed.has_complete_history,
    )

    with pytest.raises(IllegalStateTransitionError):
        reconstructed.transition(RunLifecycleStatus.VERIFYING, occurred_at=_ts(sec))
    with pytest.raises(DomainValidationError):
        reconstructed.complete_with_assertions(
            [_result_for(run_id, "unknown-id")],
            occurred_at=_ts(sec),
        )

    assert (
        reconstructed.run,
        reconstructed.status,
        reconstructed.verdict,
        reconstructed.history,
        reconstructed.events,
        reconstructed.summary,
        reconstructed.assertion_results,
        reconstructed.reconstruction_mode,
        reconstructed.has_complete_history,
    ) == snapshot


def test_up015c_strict_event_payload_integrity_checks_complete_canonical_payloads() -> None:
    run_id = "run_01JUP015C"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    results = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=True)
        for a in plan.assertions
    ]
    sm.complete_with_assertions(results, occurred_at=_ts(next_sec), manifest_sha256="d" * 64)
    base_history = list(sm.history)
    base_events = [RunEvent.from_json(evt.to_json()) for evt in sm.events]

    # 1. Complete canonical payloads (including JSON round-trip) are accepted intact.
    reconstructed = RunStateMachine.from_persisted(
        sm.run,
        plan=plan,
        history=base_history,
        events=base_events,
    )
    assert reconstructed.events == sm.events

    # 2. Missing reason rejected when source record contains a reason.
    missing_reason_payload = dict(base_events[0].payload)
    del missing_reason_payload["reason"]
    missing_reason_events = list(base_events)
    missing_reason_events[0] = replace(missing_reason_events[0], payload=missing_reason_payload)
    with pytest.raises(DomainValidationError) as exc_missing_reason:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=missing_reason_events)
    assert exc_missing_reason.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_missing_reason.value.field == "events[0].payload.reason"

    # 3. Missing metadata rejected when source record contains metadata.
    missing_meta_payload = dict(base_events[0].payload)
    del missing_meta_payload["metadata"]
    missing_meta_events = list(base_events)
    missing_meta_events[0] = replace(missing_meta_events[0], payload=missing_meta_payload)
    with pytest.raises(DomainValidationError) as exc_missing_meta:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=missing_meta_events)
    assert exc_missing_meta.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_missing_meta.value.field == "events[0].payload.metadata"

    # 4. Incomplete nested metadata rejected (missing nested mapping key and truncated sequence).
    incomplete_summary_meta = {
        k: v for k, v in base_events[-1].payload["metadata"].items()
    }
    summary_dict = dict(incomplete_summary_meta["summary"])
    del summary_dict["required_passed"]
    incomplete_summary_meta["summary"] = summary_dict
    incomplete_nested_events = list(base_events)
    incomplete_nested_events[-1] = replace(
        incomplete_nested_events[-1],
        payload={**dict(base_events[-1].payload), "metadata": incomplete_summary_meta},
    )
    with pytest.raises(DomainValidationError) as exc_incomplete_nested:
        RunStateMachine.from_persisted(
            sm.run,
            plan=plan,
            history=base_history,
            events=incomplete_nested_events,
        )
    assert exc_incomplete_nested.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_incomplete_nested.value.field == "events[11].payload.metadata.summary.required_passed"

    short_seq_meta = {
        **dict(base_events[-1].payload["metadata"]),
        "assertion_ids": list(base_events[-1].payload["metadata"]["assertion_ids"])[:-1],
    }
    short_seq_events = list(base_events)
    short_seq_events[-1] = replace(
        short_seq_events[-1],
        payload={**dict(base_events[-1].payload), "metadata": short_seq_meta},
    )
    with pytest.raises(DomainValidationError) as exc_short_seq:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=short_seq_events)
    assert exc_short_seq.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_short_seq.value.field == "events[11].payload.metadata.assertion_ids"

    # 5. Incorrect reason rejected.
    wrong_reason_events = list(base_events)
    wrong_reason_events[0] = replace(
        wrong_reason_events[0],
        payload={**dict(base_events[0].payload), "reason": "different reason"},
    )
    with pytest.raises(DomainValidationError) as exc_wrong_reason:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=wrong_reason_events)
    assert exc_wrong_reason.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_wrong_reason.value.field == "events[0].payload.reason"

    # 6. Incorrect metadata rejected (nested value change and bool vs int confusion).
    wrong_meta_summary = {**dict(base_events[-1].payload["metadata"]["summary"]), "required_passed": 3}
    wrong_meta_events = list(base_events)
    wrong_meta_events[-1] = replace(
        wrong_meta_events[-1],
        payload={
            **dict(base_events[-1].payload),
            "metadata": {**dict(base_events[-1].payload["metadata"]), "summary": wrong_meta_summary},
        },
    )
    with pytest.raises(DomainValidationError) as exc_wrong_meta:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=wrong_meta_events)
    assert exc_wrong_meta.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_wrong_meta.value.field == "events[11].payload.metadata.summary.required_passed"

    bool_confusion_summary = {
        **dict(base_events[-1].payload["metadata"]["summary"]),
        "total_assertions": True,
    }
    bool_confusion_events = list(base_events)
    bool_confusion_events[-1] = replace(
        bool_confusion_events[-1],
        payload={
            **dict(base_events[-1].payload),
            "metadata": {**dict(base_events[-1].payload["metadata"]), "summary": bool_confusion_summary},
        },
    )
    with pytest.raises(DomainValidationError) as exc_bool_meta:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=bool_confusion_events)
    assert exc_bool_meta.value.code == "EVENT_PAYLOAD_MISMATCH"

    # 7. Unexpected payload fields (including explicit None / empty metadata on optional fields) rejected.
    unexpected_cases = [
        (0, {**dict(base_events[0].payload), "unexpected_field": "extra"}, "events[0].payload.unexpected_field"),
        (0, {**dict(base_events[0].payload), "from_status": None}, "events[0].payload.from_status"),
        (1, {**dict(base_events[1].payload), "verdict": None}, "events[1].payload.verdict"),
        (1, {**dict(base_events[1].payload), "error_code": None}, "events[1].payload.error_code"),
        (1, {**dict(base_events[1].payload), "metadata": {}}, "events[1].payload.metadata"),
        (1, {**dict(base_events[1].payload), "checkpoint": False}, "events[1].payload.checkpoint"),
        (1, {**dict(base_events[1].payload), "checkpoint": None}, "events[1].payload.checkpoint"),
        (
            11,
            {
                **dict(base_events[11].payload),
                "metadata": {**dict(base_events[11].payload["metadata"]), "extra_nested": True},
            },
            "events[11].payload.metadata.extra_nested",
        ),
    ]
    for evt_idx, bad_payload, expected_field in unexpected_cases:
        tampered_events = list(base_events)
        tampered_events[evt_idx] = replace(tampered_events[evt_idx], payload=bad_payload)
        with pytest.raises(DomainValidationError) as exc_unexpected:
            RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=tampered_events)
        assert exc_unexpected.value.code == "EVENT_PAYLOAD_MISMATCH"
        assert exc_unexpected.value.field == expected_field

    # 8. Missing error_code rejected when required by history.
    err_run_id = "run_01JERRPAYLOAD"
    sm_err, err_plan, err_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=err_run_id,
    )
    sm_err.fail_infrastructure(
        occurred_at=_ts(err_sec),
        reason="Guest artifact hash mismatch",
        error_code="ARTIFACT_REJECTED",
    )
    err_history = list(sm_err.history)
    err_events = list(sm_err.events)
    assert RunStateMachine.from_persisted(sm_err.run, plan=err_plan, history=err_history, events=err_events).events == tuple(err_events)

    missing_err_payload = dict(err_events[-1].payload)
    del missing_err_payload["error_code"]
    missing_err_events = list(err_events)
    missing_err_events[-1] = replace(missing_err_events[-1], payload=missing_err_payload)
    with pytest.raises(DomainValidationError) as exc_missing_err:
        RunStateMachine.from_persisted(
            sm_err.run,
            plan=err_plan,
            history=err_history,
            events=missing_err_events,
        )
    assert exc_missing_err.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_missing_err.value.field == f"events[{len(err_events) - 1}].payload.error_code"

    # Caller inputs remain untouched after rejections.
    assert base_history == list(sm.history)
    assert base_events == list(sm.events)


def test_up015c_deterministic_event_id_enforced_without_rewriting() -> None:
    run_id = "run_01JDETID"
    sm, plan, next_sec = _make_planned_machine(
        "examples/sample-notes.v1.contract.json",
        run_id=run_id,
    )
    results = [
        _result_for(run_id, a.id, status=AssertionStatus.PASS, required=True)
        for a in plan.assertions
    ]
    sm.complete_with_assertions(results, occurred_at=_ts(next_sec))
    base_history = list(sm.history)
    base_events = list(sm.events)

    # Wrong custom ID rejected.
    bad_custom_id = list(base_events)
    bad_custom_id[0] = replace(bad_custom_id[0], id="evt_custom_0001")
    with pytest.raises(DomainValidationError) as exc_custom:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=bad_custom_id)
    assert exc_custom.value.code == "EVENT_ID_MISMATCH"
    assert exc_custom.value.field == "events[0].id"
    assert bad_custom_id[0].id == "evt_custom_0001"

    # Unpadded ID rejected.
    bad_padding_id = list(base_events)
    bad_padding_id[0] = replace(bad_padding_id[0], id=f"evt_{run_id}_1")
    with pytest.raises(DomainValidationError) as exc_pad:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=bad_padding_id)
    assert exc_pad.value.code == "EVENT_ID_MISMATCH"
    assert exc_pad.value.field == "events[0].id"

    # Swapped deterministic IDs across sequences rejected.
    swapped_ids = list(base_events)
    swapped_ids[0] = replace(swapped_ids[0], id=base_events[1].id)
    swapped_ids[1] = replace(swapped_ids[1], id=base_events[0].id)
    with pytest.raises(DomainValidationError) as exc_swapped:
        RunStateMachine.from_persisted(sm.run, plan=plan, history=base_history, events=swapped_ids)
    assert exc_swapped.value.code == "EVENT_ID_MISMATCH"
    assert exc_swapped.value.field == "events[0].id"


def test_up015c_initial_created_timestamp_and_error_code_consistency() -> None:
    run = TestRun(
        id="run_01JCON",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        status=RunLifecycleStatus.INFRASTRUCTURE_ERROR,
        verdict=TestVerdict.ERROR,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
        finished_at=_ts(20),
        error_code="SANDBOX_CRASHED",
        error_summary="Sandbox terminated unexpectedly",
    )
    valid_history = [
        TransitionRecord(
            sequence=1,
            from_status=None,
            to_status=RunLifecycleStatus.CREATED,
            occurred_at=T0,
            reason="run created",
            metadata={"execution_mode": ExecutionMode.SANDBOX.value},
        ),
        TransitionRecord(
            sequence=2,
            from_status=RunLifecycleStatus.CREATED,
            to_status=RunLifecycleStatus.INFRASTRUCTURE_ERROR,
            occurred_at=_ts(20),
            verdict=TestVerdict.ERROR,
            reason="Sandbox terminated unexpectedly",
            error_code="SANDBOX_CRASHED",
        ),
    ]
    valid_events = [
        RunEvent(
            id="evt_run_01JCON_0001",
            run_id=run.id,
            sequence=1,
            occurred_at=T0,
            event_type="run.created",
            payload={
                "status": "CREATED",
                "execution_mode": ExecutionMode.SANDBOX.value,
                "reason": "run created",
                "metadata": {"execution_mode": ExecutionMode.SANDBOX.value},
            },
        ),
        RunEvent(
            id="evt_run_01JCON_0002",
            run_id=run.id,
            sequence=2,
            occurred_at=_ts(20),
            event_type="run.failed",
            payload={
                "status": "INFRASTRUCTURE_ERROR",
                "execution_mode": ExecutionMode.SANDBOX.value,
                "from_status": "CREATED",
                "verdict": "ERROR",
                "reason": "Sandbox terminated unexpectedly",
                "error_code": "SANDBOX_CRASHED",
            },
        ),
    ]

    reconstructed = RunStateMachine.from_persisted(run, history=valid_history, events=valid_events)
    assert reconstructed.history == tuple(valid_history)
    assert reconstructed.events == tuple(valid_events)

    # Initial CREATED timestamp after started_at rejected (not merely < started_at).
    late_created_history = [
        replace(valid_history[0], occurred_at=_ts(5)),
        valid_history[1],
    ]
    with pytest.raises(DomainValidationError) as exc_late_created:
        RunStateMachine.from_persisted(run, history=late_created_history)
    assert exc_late_created.value.code == "HISTORY_TIMESTAMP_MISMATCH"
    assert exc_late_created.value.field == "history[0].occurred_at"

    # Initial CREATED timestamp before started_at still rejected.
    early_created_history = [
        replace(valid_history[0], occurred_at=_ts(-5)),
        valid_history[1],
    ]
    with pytest.raises(DomainValidationError) as exc_early_created:
        RunStateMachine.from_persisted(run, history=early_created_history)
    assert exc_early_created.value.code == "HISTORY_TIMESTAMP_PRECEDES_START"
    assert exc_early_created.value.field == "history[0].occurred_at"

    # Run has error_code, final history record missing error_code -> rejected.
    history_missing_err = [
        valid_history[0],
        replace(valid_history[1], error_code=None),
    ]
    with pytest.raises(DomainValidationError) as exc_hist_missing_err:
        RunStateMachine.from_persisted(run, history=history_missing_err)
    assert exc_hist_missing_err.value.code == "HISTORY_ERROR_CODE_MISMATCH"

    # History has error_code, TestRun missing error_code -> rejected.
    run_missing_err = replace(run, error_code=None)
    with pytest.raises(DomainValidationError) as exc_run_missing_err:
        RunStateMachine.from_persisted(run_missing_err, history=valid_history)
    assert exc_run_missing_err.value.code == "HISTORY_ERROR_CODE_MISMATCH"

    # Distinct error_codes -> rejected.
    history_wrong_err = [
        valid_history[0],
        replace(valid_history[1], error_code="DIFFERENT_CODE"),
    ]
    with pytest.raises(DomainValidationError) as exc_diff_err:
        RunStateMachine.from_persisted(run, history=history_wrong_err)
    assert exc_diff_err.value.code == "HISTORY_ERROR_CODE_MISMATCH"


def test_up015c_nested_json_metadata_sequences_and_explicit_absence_validated() -> None:
    run = TestRun(
        id="run_01JNEST",
        project_id="proj_sample",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_v1",
        to_release_id="rel_v2",
        status=RunLifecycleStatus.VALIDATING,
        verdict=None,
        execution_mode=ExecutionMode.SANDBOX,
        started_at=T0,
    )
    nested_meta = {
        "checks": [
            {"id": "chk-1", "required": True, "retries": 0},
            {"id": "chk-2", "required": False, "tags": ["smoke", "pre"]},
        ],
        "thresholds": {"timeout_ms": 1500, "note": None},
    }
    history = [
        TransitionRecord(
            sequence=1,
            from_status=None,
            to_status=RunLifecycleStatus.CREATED,
            occurred_at=T0,
        ),
        TransitionRecord(
            sequence=2,
            from_status=RunLifecycleStatus.CREATED,
            to_status=RunLifecycleStatus.VALIDATING,
            occurred_at=_ts(10),
            metadata=nested_meta,
        ),
    ]
    events = [
        RunEvent(
            id="evt_run_01JNEST_0001",
            run_id=run.id,
            sequence=1,
            occurred_at=T0,
            event_type="run.created",
            payload={"status": "CREATED", "execution_mode": ExecutionMode.SANDBOX.value},
        ),
        RunEvent(
            id="evt_run_01JNEST_0002",
            run_id=run.id,
            sequence=2,
            occurred_at=_ts(10),
            event_type="run.phase_changed",
            payload={
                "status": "VALIDATING",
                "execution_mode": ExecutionMode.SANDBOX.value,
                "from_status": "CREATED",
                "metadata": copy.deepcopy(nested_meta),
            },
        ),
    ]

    sm = RunStateMachine.from_persisted(run, history=history, events=events)
    assert sm.events == tuple(events)

    # Missing reason on event 1 is accepted ONLY because history[0].reason is None.
    # Supplying explicit reason=None on event 1 must be rejected.
    bad_opt_none = [
        replace(events[0], payload={**dict(events[0].payload), "reason": None}),
        events[1],
    ]
    with pytest.raises(DomainValidationError) as exc_opt_none:
        RunStateMachine.from_persisted(run, history=history, events=bad_opt_none)
    assert exc_opt_none.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_opt_none.value.field == "events[0].payload.reason"

    # Nested bool vs int confusion inside sequence-of-dicts rejected (1 vs True, False vs 0).
    bad_bool_meta = copy.deepcopy(nested_meta)
    bad_bool_meta["checks"][0]["required"] = 1
    bad_events = [
        events[0],
        replace(events[1], payload={**dict(events[1].payload), "metadata": bad_bool_meta}),
    ]
    with pytest.raises(DomainValidationError) as exc_nested_bool:
        RunStateMachine.from_persisted(run, history=history, events=bad_events)
    assert exc_nested_bool.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_nested_bool.value.field == "events[1].payload.metadata.checks[0].required"

    # Missing nested key inside mapping inside list rejected.
    bad_missing_nested = copy.deepcopy(nested_meta)
    del bad_missing_nested["thresholds"]["note"]
    bad_missing_events = [
        events[0],
        replace(events[1], payload={**dict(events[1].payload), "metadata": bad_missing_nested}),
    ]
    with pytest.raises(DomainValidationError) as exc_nested_missing:
        RunStateMachine.from_persisted(run, history=history, events=bad_missing_events)
    assert exc_nested_missing.value.code == "EVENT_PAYLOAD_MISMATCH"
    assert exc_nested_missing.value.field == "events[1].payload.metadata.thresholds.note"
