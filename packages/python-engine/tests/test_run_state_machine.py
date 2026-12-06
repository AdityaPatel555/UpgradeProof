"""Exhaustive transition, cancellation, interruption, and verdict tests for RunStateMachine (UP-015 / UP-015A)."""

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
    RunLifecycleStatus,
    TestRun,
    TestVerdict,
)
from upgradeproof.planning import (
    ExecutionPlan,
    IllegalStateTransitionError,
    PlanPhaseName,
    RunStateMachine,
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
