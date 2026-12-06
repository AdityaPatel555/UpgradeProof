"""Exhaustive transition, cancellation, interruption, and verdict tests for RunStateMachine (UP-015)."""

from __future__ import annotations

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
    IllegalStateTransitionError,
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
