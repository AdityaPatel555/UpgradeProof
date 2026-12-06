"""Deterministic fake execution adapter for UpgradeProof development and testing (UP-021).

A simulated run exercises the UpgradeProof lifecycle state machine and reporting
pipeline without executing installers, guest processes, scripts, target files,
network operations, or Windows Sandbox. A simulated run is never proof that an
application upgrade works.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from upgradeproof.assertions.base import make_assertion_result
from upgradeproof.domain.models import (
    ArtifactRecord,
    AssertionResult,
    RunEvent,
    RunSummary,
    TestRun,
    parse_utc_timestamp,
)
from upgradeproof.domain.statuses import (
    AssertionStatus,
    ExecutionMode,
    RunLifecycleStatus,
    TestVerdict,
)
from upgradeproof.planning.planner import ExecutionPlan, PlannedAssertion, PlanPhaseName
from upgradeproof.planning.run_state import RunStateMachine, TransitionRecord

SimulatedClock = Callable[[], datetime | str]

SIMULATED_ADAPTER_ID: str = ExecutionMode.SIMULATED.value
DEFAULT_SIMULATED_LIMITATIONS: tuple[str, ...] = (
    "Executed with simulated adapter (FakeSandboxAdapter); no Windows Sandbox, "
    "installer, guest script, or application behaviour was executed.",
)

_PRE_OPTIONAL_PHASE_STEPS: tuple[tuple[RunLifecycleStatus, PlanPhaseName], ...] = (
    (RunLifecycleStatus.VALIDATING, PlanPhaseName.VALIDATE_INPUTS),
    (RunLifecycleStatus.STAGING, PlanPhaseName.STAGE_INPUTS),
    (RunLifecycleStatus.STARTING_SANDBOX, PlanPhaseName.START_SANDBOX),
    (RunLifecycleStatus.GUEST_BOOTSTRAP, PlanPhaseName.GUEST_BOOTSTRAP),
    (RunLifecycleStatus.INSTALLING_BASELINE, PlanPhaseName.INSTALL_PREVIOUS),
)
_OPTIONAL_PHASE_STEPS: tuple[tuple[RunLifecycleStatus, PlanPhaseName], ...] = (
    (RunLifecycleStatus.SEEDING_FIXTURES, PlanPhaseName.SEED_FIXTURES),
    (RunLifecycleStatus.CAPTURING_BASELINE, PlanPhaseName.CAPTURE_BASELINE),
)
_POST_OPTIONAL_PHASE_STEPS: tuple[tuple[RunLifecycleStatus, PlanPhaseName], ...] = (
    (RunLifecycleStatus.UPGRADING, PlanPhaseName.INSTALL_TARGET),
    (RunLifecycleStatus.VERIFYING, PlanPhaseName.VERIFY_POST_UPGRADE),
    (RunLifecycleStatus.COLLECTING_EVIDENCE, PlanPhaseName.COLLECT_EVIDENCE),
)


def _default_utc_clock() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True, slots=True)
class FakeAdapterIssue:
    """Single actionable precondition failure detected before simulated execution."""

    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


class FakeAdapterValidationError(ValueError):
    """Raised when preconditions for `FakeSandboxAdapter` fail before mutating state."""

    def __init__(
        self,
        code: str,
        message: str,
        issues: tuple[FakeAdapterIssue, ...] | list[FakeAdapterIssue] = (),
    ) -> None:
        self.code = code
        self.message = message
        self.issues = tuple(issues)
        detail = "; ".join(f"{issue.path}: {issue.reason}" for issue in self.issues)
        super().__init__(f"{message} ({detail})" if detail else message)

    def to_error_dict(self) -> dict[str, Any]:
        """Serializes the precondition failure into the IPC error envelope shape."""
        return {
            "code": self.code,
            "message": self.message,
            "details": [issue.to_dict() for issue in self.issues],
        }


@dataclass(frozen=True, slots=True)
class SimulatedRunResult:
    """Immutable outcome of a deterministic simulated run, ready for UP-020 export."""

    run: TestRun
    plan: ExecutionPlan
    assertion_results: tuple[AssertionResult, ...]
    summary: RunSummary
    history: tuple[TransitionRecord, ...]
    events: tuple[RunEvent, ...]
    artifacts: tuple[ArtifactRecord, ...] = ()
    limitations: tuple[str, ...] = DEFAULT_SIMULATED_LIMITATIONS
    adapter_id: str = SIMULATED_ADAPTER_ID
    execution_performed: bool = False


def _validate_clock_arg(clock: Any) -> SimulatedClock:
    if clock is None:
        return _default_utc_clock
    if not callable(clock):
        raise FakeAdapterValidationError(
            "SIMULATION_INVALID_CLOCK",
            "Simulated adapter clock must be callable or None.",
            [
                FakeAdapterIssue(
                    path="$.clock",
                    reason=f"expected callable returning UTC datetime/ISO timestamp, got {type(clock).__name__}",
                )
            ],
        )
    return clock


def _validate_simulation_preconditions(
    state_machine: Any,
    *,
    clock: Any,
) -> tuple[TestRun, ExecutionPlan, SimulatedClock]:
    """Validates all simulation preconditions atomically before mutating `RunStateMachine`."""
    if not isinstance(state_machine, RunStateMachine):
        raise FakeAdapterValidationError(
            "SIMULATION_INVALID_INPUT",
            "FakeSandboxAdapter requires a RunStateMachine instance.",
            [
                FakeAdapterIssue(
                    path="$",
                    reason=f"expected RunStateMachine, got {type(state_machine).__name__}",
                )
            ],
        )

    issues: list[FakeAdapterIssue] = []
    codes: list[str] = []

    if clock is not None and not callable(clock):
        codes.append("SIMULATION_INVALID_CLOCK")
        issues.append(
            FakeAdapterIssue(
                path="$.clock",
                reason=f"expected callable returning UTC datetime/ISO timestamp, got {type(clock).__name__}",
            )
        )

    run = state_machine.run
    if run.execution_mode is not ExecutionMode.SIMULATED:
        codes.append("SIMULATION_MODE_REQUIRED")
        issues.append(
            FakeAdapterIssue(
                path="$.run.execution_mode",
                reason=(
                    f"simulated adapter requires ExecutionMode.SIMULATED, got '{run.execution_mode.value}'; "
                    "real Sandbox runs must never be routed to FakeSandboxAdapter"
                ),
            )
        )

    if run.status is not RunLifecycleStatus.CREATED:
        codes.append("SIMULATION_INVALID_STATE")
        issues.append(
            FakeAdapterIssue(
                path="$.run.status",
                reason=f"state machine must be in initial CREATED state, got '{run.status.value}'",
            )
        )

    raw_adapter = run.environment.get("sandbox_adapter")
    if raw_adapter is not None and raw_adapter != SIMULATED_ADAPTER_ID:
        codes.append("SIMULATION_INVALID_ADAPTER")
        if isinstance(raw_adapter, str) and raw_adapter.strip().lower() == ExecutionMode.SANDBOX.value:
            reason = "simulated run environment must not claim 'windows-sandbox' as sandbox_adapter"
        else:
            reason = (
                f"simulated run sandbox_adapter must be '{SIMULATED_ADAPTER_ID}' or unset, "
                f"got {raw_adapter!r}"
            )
        issues.append(FakeAdapterIssue(path="$.run.environment.sandbox_adapter", reason=reason))

    plan = state_machine.plan
    if plan is None:
        codes.append("SIMULATION_PLAN_REQUIRED")
        issues.append(
            FakeAdapterIssue(
                path="$.plan",
                reason="state machine must have an attached ExecutionPlan before simulated execution",
            )
        )
    elif not isinstance(plan, ExecutionPlan):
        codes.append("SIMULATION_INVALID_INPUT")
        issues.append(
            FakeAdapterIssue(
                path="$.plan",
                reason=f"expected ExecutionPlan, got {type(plan).__name__}",
            )
        )
    else:
        if plan.execution_mode is not ExecutionMode.SIMULATED:
            codes.append("SIMULATION_MODE_REQUIRED")
            issues.append(
                FakeAdapterIssue(
                    path="$.plan.execution_mode",
                    reason=(
                        f"attached execution plan must use ExecutionMode.SIMULATED, "
                        f"got '{plan.execution_mode.value}'"
                    ),
                )
            )
        if plan.run_id != run.id:
            codes.append("SIMULATION_PLAN_MISMATCH")
            issues.append(
                FakeAdapterIssue(
                    path="$.plan.run_id",
                    reason=f"attached plan run_id '{plan.run_id}' does not match run_id '{run.id}'",
                )
            )
        if not plan.assertions:
            codes.append("SIMULATION_EMPTY_ASSERTIONS")
            issues.append(
                FakeAdapterIssue(
                    path="$.plan.assertions",
                    reason=(
                        "execution plan has no planned assertions; empty assertion plans are invalid "
                        "under contract v1 and cannot finalize as SIMULATED"
                    ),
                )
            )
        else:
            seen_ids: set[str] = set()
            for idx, planned in enumerate(plan.assertions):
                if planned.id in seen_ids:
                    codes.append("SIMULATION_INVALID_PLAN")
                    issues.append(
                        FakeAdapterIssue(
                            path=f"$.plan.assertions[{idx}].id",
                            reason=f"duplicate planned assertion id '{planned.id}'",
                        )
                    )
                seen_ids.add(planned.id)

    if issues:
        code = codes[0] if len(set(codes)) == 1 else "SIMULATION_PRECONDITION_FAILED"
        raise FakeAdapterValidationError(
            code,
            "Simulated execution precondition validation failed.",
            issues,
        )

    assert plan is not None
    effective_clock = clock if clock is not None else _default_utc_clock
    return run, plan, effective_clock


def _simulated_phase_steps(plan: ExecutionPlan) -> list[tuple[RunLifecycleStatus, PlanPhaseName]]:
    """Builds the ordered lifecycle transitions matching `plan`'s optional phases."""
    plan_phases = {phase.phase for phase in plan.phases}
    steps: list[tuple[RunLifecycleStatus, PlanPhaseName]] = list(_PRE_OPTIONAL_PHASE_STEPS)
    for status, phase_name in _OPTIONAL_PHASE_STEPS:
        if phase_name in plan_phases:
            steps.append((status, phase_name))
    steps.extend(_POST_OPTIONAL_PHASE_STEPS)
    return steps


def _simulation_metadata(phase_label: str) -> dict[str, Any]:
    return {
        "adapter": SIMULATED_ADAPTER_ID,
        "simulated": True,
        "execution_performed": False,
        "phase": phase_label,
    }


def _make_skipped_simulated_assertion(
    run_id: str,
    planned: PlannedAssertion,
) -> AssertionResult:
    """Constructs a `SKIPPED` result confirming no real application behaviour was tested."""
    return make_assertion_result(
        run_id=run_id,
        assertion=planned,
        status=AssertionStatus.SKIPPED,
        expected={
            "assertion_type": planned.type.value,
            "evaluated": False,
            "simulated": True,
        },
        observed=None,
        message=(
            f"Assertion '{planned.id}' ({planned.type.value}) was not evaluated and was "
            "recorded as SKIPPED because this run executed in SIMULATED mode; "
            "no application behaviour was tested."
        ),
        evidence_ids=(),
    )


class FakeSandboxAdapter:
    """Deterministic fake execution adapter for development and integration testing.

    Drives a `CREATED` `RunStateMachine` through the legal UpgradeProof lifecycle
    with an attached `ExecutionPlan` in `ExecutionMode.SIMULATED`, recording every
    planned assertion as `SKIPPED` and finalizing strictly to `SIMULATED`.
    """

    def __init__(self, *, clock: SimulatedClock | None = None) -> None:
        self._clock = _validate_clock_arg(clock) if clock is not None else None

    @property
    def adapter_id(self) -> str:
        """Stable adapter identifier recorded on simulated runs (`'simulated'`)."""
        return SIMULATED_ADAPTER_ID

    def execute(
        self,
        state_machine: RunStateMachine,
        *,
        clock: SimulatedClock | None = None,
    ) -> SimulatedRunResult:
        """Simulates a full run lifecycle in memory without executing target code."""
        chosen_clock = clock if clock is not None else self._clock
        run, plan, effective_clock = _validate_simulation_preconditions(
            state_machine,
            clock=chosen_clock,
        )

        def _next_utc() -> datetime:
            return parse_utc_timestamp(effective_clock(), field="occurred_at")

        simulated_env = dict(run.environment)
        simulated_env["sandbox_adapter"] = SIMULATED_ADAPTER_ID

        steps = _simulated_phase_steps(plan)
        for index, (target_status, phase_name) in enumerate(steps):
            state_machine.transition(
                target_status,
                occurred_at=_next_utc(),
                reason=(
                    f"Simulated phase {phase_name.value} ({target_status.value}); "
                    "no target execution performed"
                ),
                metadata=_simulation_metadata(phase_name.value),
                environment=simulated_env if index == 0 else None,
            )

        assertion_results = tuple(
            _make_skipped_simulated_assertion(run.id, planned)
            for planned in plan.assertions
        )

        final_run = state_machine.complete_with_assertions(
            assertion_results,
            occurred_at=_next_utc(),
            metadata=_simulation_metadata(RunLifecycleStatus.SIMULATED.value),
        )

        if (
            final_run.execution_mode is not ExecutionMode.SIMULATED
            or final_run.status is not RunLifecycleStatus.SIMULATED
            or final_run.verdict is not TestVerdict.SIMULATED
            or final_run.environment.get("sandbox_adapter") != SIMULATED_ADAPTER_ID
            or state_machine.summary is None
        ):
            raise AssertionError("Simulated execution invariant violated")

        return SimulatedRunResult(
            run=final_run,
            plan=plan,
            assertion_results=state_machine.assertion_results,
            summary=state_machine.summary,
            history=state_machine.history,
            events=state_machine.events,
            artifacts=(),
            limitations=DEFAULT_SIMULATED_LIMITATIONS,
            adapter_id=SIMULATED_ADAPTER_ID,
            execution_performed=False,
        )


def run_simulated_execution(
    state_machine: RunStateMachine,
    *,
    clock: SimulatedClock | None = None,
) -> SimulatedRunResult:
    """Convenience entry point to execute a deterministic simulated run."""
    return FakeSandboxAdapter(clock=clock).execute(state_machine)
