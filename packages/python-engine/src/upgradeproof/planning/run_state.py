"""Explicit lifecycle state machine for UpgradeProof test runs (UP-015)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any

from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.models import (
    AssertionResult,
    RunEvent,
    RunSummary,
    TestRun,
    _freeze_json_mapping,
    normalize_sha256,
    parse_utc_timestamp,
    validate_non_empty_text,
)
from upgradeproof.domain.statuses import (
    EXPECTED_VERDICT_BY_TERMINAL_STATUS,
    ExecutionMode,
    RunLifecycleStatus,
    TestVerdict,
    evaluate_assertion_verdict,
)
from upgradeproof.planning.planner import ExecutionPlan, PlanPhaseName

_PHASE_FOR_OPTIONAL_STATUS: MappingProxyType[RunLifecycleStatus, PlanPhaseName] = MappingProxyType(
    {
        RunLifecycleStatus.SEEDING_FIXTURES: PlanPhaseName.SEED_FIXTURES,
        RunLifecycleStatus.CAPTURING_BASELINE: PlanPhaseName.CAPTURE_BASELINE,
    }
)

LEGAL_TRANSITIONS: MappingProxyType[RunLifecycleStatus, frozenset[RunLifecycleStatus]] = (
    MappingProxyType(
        {
            RunLifecycleStatus.CREATED: frozenset(
                {
                    RunLifecycleStatus.VALIDATING,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.VALIDATING: frozenset(
                {
                    RunLifecycleStatus.STAGING,
                    RunLifecycleStatus.BLOCKED,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.STAGING: frozenset(
                {
                    RunLifecycleStatus.STARTING_SANDBOX,
                    RunLifecycleStatus.BLOCKED,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.STARTING_SANDBOX: frozenset(
                {
                    RunLifecycleStatus.GUEST_BOOTSTRAP,
                    RunLifecycleStatus.BLOCKED,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.GUEST_BOOTSTRAP: frozenset(
                {
                    RunLifecycleStatus.INSTALLING_BASELINE,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.INSTALLING_BASELINE: frozenset(
                {
                    RunLifecycleStatus.SEEDING_FIXTURES,
                    RunLifecycleStatus.CAPTURING_BASELINE,
                    RunLifecycleStatus.UPGRADING,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.SEEDING_FIXTURES: frozenset(
                {
                    RunLifecycleStatus.CAPTURING_BASELINE,
                    RunLifecycleStatus.UPGRADING,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.CAPTURING_BASELINE: frozenset(
                {
                    RunLifecycleStatus.UPGRADING,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.UPGRADING: frozenset(
                {
                    RunLifecycleStatus.VERIFYING,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.VERIFYING: frozenset(
                {
                    RunLifecycleStatus.COLLECTING_EVIDENCE,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            RunLifecycleStatus.COLLECTING_EVIDENCE: frozenset(
                {
                    RunLifecycleStatus.PASSED,
                    RunLifecycleStatus.FAILED,
                    RunLifecycleStatus.SIMULATED,
                    RunLifecycleStatus.TIMED_OUT,
                    RunLifecycleStatus.CANCELLED,
                    RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                }
            ),
            # Terminal states permit zero outbound transitions.
            RunLifecycleStatus.PASSED: frozenset(),
            RunLifecycleStatus.FAILED: frozenset(),
            RunLifecycleStatus.BLOCKED: frozenset(),
            RunLifecycleStatus.INFRASTRUCTURE_ERROR: frozenset(),
            RunLifecycleStatus.CANCELLED: frozenset(),
            RunLifecycleStatus.TIMED_OUT: frozenset(),
            RunLifecycleStatus.SIMULATED: frozenset(),
        }
    )
)


class IllegalStateTransitionError(ValueError):
    """Raised when an illegal run lifecycle transition or terminal resume is attempted."""

    def __init__(
        self,
        *,
        from_status: RunLifecycleStatus,
        to_status: RunLifecycleStatus,
        reason: str,
        code: str = "ILLEGAL_STATE_TRANSITION",
    ) -> None:
        self.code = code
        self.from_status = from_status
        self.to_status = to_status
        self.reason = reason
        super().__init__(f"illegal transition {from_status.value} -> {to_status.value}: {reason}")


@dataclass(frozen=True, slots=True)
class TransitionRecord:
    """Immutable audit record of a single run lifecycle state entry or transition."""

    sequence: int
    from_status: RunLifecycleStatus | None
    to_status: RunLifecycleStatus
    occurred_at: datetime
    verdict: TestVerdict | None = None
    reason: str | None = None
    error_code: str | None = None
    metadata: MappingProxyType[str, Any] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class CancellationResult:
    """Outcome of `request_cancellation`, preserving idempotency on already-cancelled runs."""

    run: TestRun
    already_cancelled: bool
    transition: TransitionRecord | None


def allowed_transitions(
    from_status: RunLifecycleStatus,
    *,
    execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
    plan: ExecutionPlan | None = None,
) -> frozenset[RunLifecycleStatus]:
    """Returns the exact set of legal target statuses from `from_status`."""
    candidates = set(LEGAL_TRANSITIONS[from_status])
    if execution_mode is ExecutionMode.SIMULATED:
        candidates.discard(RunLifecycleStatus.PASSED)
    else:
        candidates.discard(RunLifecycleStatus.SIMULATED)

    if plan is not None:
        plan_phases = {p.phase for p in plan.phases}
        has_seed = PlanPhaseName.SEED_FIXTURES in plan_phases
        has_capture = PlanPhaseName.CAPTURE_BASELINE in plan_phases

        for opt_status, phase_name in _PHASE_FOR_OPTIONAL_STATUS.items():
            if phase_name not in plan_phases:
                candidates.discard(opt_status)

        if from_status is RunLifecycleStatus.INSTALLING_BASELINE:
            if has_seed:
                candidates.discard(RunLifecycleStatus.CAPTURING_BASELINE)
                candidates.discard(RunLifecycleStatus.UPGRADING)
            elif has_capture:
                candidates.discard(RunLifecycleStatus.UPGRADING)
        elif from_status is RunLifecycleStatus.SEEDING_FIXTURES and has_capture:
            candidates.discard(RunLifecycleStatus.UPGRADING)

    return frozenset(candidates)


def _event_type_for_transition(
    from_status: RunLifecycleStatus | None,
    to_status: RunLifecycleStatus,
) -> str:
    if from_status is None and to_status is RunLifecycleStatus.CREATED:
        return "run.created"
    if to_status in (RunLifecycleStatus.PASSED, RunLifecycleStatus.SIMULATED):
        return "run.completed"
    if to_status in (
        RunLifecycleStatus.FAILED,
        RunLifecycleStatus.INFRASTRUCTURE_ERROR,
        RunLifecycleStatus.TIMED_OUT,
    ):
        return "run.failed"
    if to_status is RunLifecycleStatus.BLOCKED:
        return "run.blocked"
    if to_status is RunLifecycleStatus.CANCELLED:
        return "run.cancelled"
    return "run.phase_changed"


def _verdict_to_terminal_status(verdict: TestVerdict) -> RunLifecycleStatus:
    mapping = {
        TestVerdict.PASS: RunLifecycleStatus.PASSED,
        TestVerdict.FAIL: RunLifecycleStatus.FAILED,
        TestVerdict.BLOCKED: RunLifecycleStatus.BLOCKED,
        TestVerdict.ERROR: RunLifecycleStatus.INFRASTRUCTURE_ERROR,
        TestVerdict.CANCELLED: RunLifecycleStatus.CANCELLED,
        TestVerdict.SIMULATED: RunLifecycleStatus.SIMULATED,
    }
    return mapping[verdict]


class RunStateMachine:
    """Explicit state machine managing legal lifecycle transitions, timestamps, and history."""

    def __init__(
        self,
        run: TestRun,
        *,
        plan: ExecutionPlan | None = None,
        history: Sequence[TransitionRecord] | None = None,
        events: Sequence[RunEvent] | None = None,
    ) -> None:
        if not isinstance(run, TestRun):
            raise DomainValidationError("run", f"expected TestRun, got {type(run).__name__}")
        if plan is not None:
            if plan.run_id != run.id:
                raise DomainValidationError(
                    "plan.run_id",
                    f"plan run_id '{plan.run_id}' does not match run '{run.id}'",
                )
            if plan.execution_mode is not run.execution_mode:
                raise DomainValidationError(
                    "plan.execution_mode",
                    f"plan execution_mode '{plan.execution_mode.value}' does not match run '{run.execution_mode.value}'",
                )

        self._run = run
        self._plan = plan
        self._summary: RunSummary | None = None

        if history is None:
            initial_record = TransitionRecord(
                sequence=1,
                from_status=None,
                to_status=run.status,
                occurred_at=run.finished_at if run.finished_at is not None else run.started_at,
                verdict=run.verdict,
                reason="run reconstructed" if run.status is not RunLifecycleStatus.CREATED else "run created",
                error_code=run.error_code,
                metadata=MappingProxyType({"execution_mode": run.execution_mode.value}),
            )
            self._history: list[TransitionRecord] = [initial_record]
        else:
            if not history:
                raise DomainValidationError("history", "transition history must not be empty")
            self._history = list(history)
            if self._history[-1].to_status is not run.status:
                raise DomainValidationError(
                    "history",
                    f"last history state '{self._history[-1].to_status.value}' does not match run status '{run.status.value}'",
                )

        if events is None:
            first = self._history[0]
            self._events: list[RunEvent] = [
                RunEvent(
                    id=f"evt_{run.id}_{first.sequence:04d}",
                    run_id=run.id,
                    sequence=first.sequence,
                    occurred_at=first.occurred_at,
                    event_type=_event_type_for_transition(first.from_status, first.to_status),
                    payload=self._build_event_payload(first),
                )
            ]
        else:
            self._events = list(events)

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        project_id: str,
        contract_snapshot_id: str,
        from_release_id: str,
        to_release_id: str,
        execution_mode: ExecutionMode,
        started_at: datetime | str,
        plan: ExecutionPlan | None = None,
        environment: Mapping[str, Any] | None = None,
    ) -> RunStateMachine:
        """Creates a new state machine initialized in `CREATED` with no verdict yet."""
        run = TestRun.create_initial(
            id=run_id,
            project_id=project_id,
            contract_snapshot_id=contract_snapshot_id,
            from_release_id=from_release_id,
            to_release_id=to_release_id,
            execution_mode=execution_mode,
            started_at=started_at,
            environment=environment,
        )
        return cls(run, plan=plan)

    @classmethod
    def from_persisted(
        cls,
        run: TestRun,
        *,
        plan: ExecutionPlan | None = None,
        history: Sequence[TransitionRecord] | None = None,
        events: Sequence[RunEvent] | None = None,
    ) -> RunStateMachine:
        """Reconstructs a state machine from persisted `TestRun` state (prevents terminal resume)."""
        return cls(run, plan=plan, history=history, events=events)

    @property
    def run(self) -> TestRun:
        return self._run

    @property
    def status(self) -> RunLifecycleStatus:
        return self._run.status

    @property
    def verdict(self) -> TestVerdict | None:
        return self._run.verdict

    @property
    def execution_mode(self) -> ExecutionMode:
        return self._run.execution_mode

    @property
    def is_terminal(self) -> bool:
        return self._run.status.is_terminal

    @property
    def history(self) -> tuple[TransitionRecord, ...]:
        return tuple(self._history)

    @property
    def events(self) -> tuple[RunEvent, ...]:
        return tuple(self._events)

    @property
    def summary(self) -> RunSummary | None:
        return self._summary

    def _build_event_payload(self, record: TransitionRecord) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": record.to_status.value,
            "execution_mode": self._run.execution_mode.value,
        }
        if record.from_status is not None:
            payload["from_status"] = record.from_status.value
        if record.verdict is not None:
            payload["verdict"] = record.verdict.value
        if record.reason is not None:
            payload["reason"] = record.reason
        if record.error_code is not None:
            payload["error_code"] = record.error_code
        if record.metadata:
            payload["metadata"] = dict(record.metadata)
        return payload

    def transition(
        self,
        to_status: RunLifecycleStatus,
        *,
        occurred_at: datetime | str,
        reason: str | None = None,
        error_code: str | None = None,
        error_summary: str | None = None,
        manifest_sha256: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> TestRun:
        """Executes a validated lifecycle transition and records timestamped history."""
        if not isinstance(to_status, RunLifecycleStatus):
            raise DomainValidationError(
                "to_status", f"expected RunLifecycleStatus, got {type(to_status).__name__}"
            )

        current = self._run.status
        if current.is_terminal:
            raise IllegalStateTransitionError(
                from_status=current,
                to_status=to_status,
                reason=f"run is already in terminal state '{current.value}' and cannot transition or resume",
                code="TERMINAL_RUN_IMMUTABLE",
            )

        legal = allowed_transitions(
            current,
            execution_mode=self._run.execution_mode,
            plan=self._plan,
        )
        if to_status not in legal:
            raise IllegalStateTransitionError(
                from_status=current,
                to_status=to_status,
                reason=(
                    f"transition from '{current.value}' to '{to_status.value}' is not permitted "
                    f"(execution_mode={self._run.execution_mode.value})"
                ),
            )

        ts = parse_utc_timestamp(occurred_at, field="occurred_at")
        prev_ts = self._history[-1].occurred_at
        if ts < prev_ts:
            raise DomainValidationError(
                "occurred_at",
                f"transition timestamp {ts.isoformat()} precedes previous timestamp {prev_ts.isoformat()}",
            )

        clean_reason = (
            validate_non_empty_text(reason, field="reason", max_length=512)
            if reason is not None
            else None
        )
        clean_error_code = (
            validate_non_empty_text(error_code, field="error_code", max_length=64)
            if error_code is not None
            else self._run.error_code
        )
        clean_error_summary = (
            validate_non_empty_text(error_summary, field="error_summary", max_length=2048)
            if error_summary is not None
            else (clean_reason if to_status in (
                RunLifecycleStatus.BLOCKED,
                RunLifecycleStatus.INFRASTRUCTURE_ERROR,
                RunLifecycleStatus.TIMED_OUT,
                RunLifecycleStatus.CANCELLED,
            ) else self._run.error_summary)
        )
        clean_manifest = (
            normalize_sha256(manifest_sha256, field="manifest_sha256")
            if manifest_sha256 is not None
            else self._run.manifest_sha256
        )

        new_verdict = (
            EXPECTED_VERDICT_BY_TERMINAL_STATUS[to_status] if to_status.is_terminal else None
        )
        new_finished_at = ts if to_status.is_terminal else None

        next_run = TestRun(
            id=self._run.id,
            project_id=self._run.project_id,
            contract_snapshot_id=self._run.contract_snapshot_id,
            from_release_id=self._run.from_release_id,
            to_release_id=self._run.to_release_id,
            status=to_status,
            verdict=new_verdict,
            execution_mode=self._run.execution_mode,
            started_at=self._run.started_at,
            finished_at=new_finished_at,
            environment=self._run.environment,
            manifest_sha256=clean_manifest,
            error_code=clean_error_code,
            error_summary=clean_error_summary,
        )

        next_seq = self._history[-1].sequence + 1
        frozen_meta = _freeze_json_mapping(metadata, field="metadata")
        record = TransitionRecord(
            sequence=next_seq,
            from_status=current,
            to_status=to_status,
            occurred_at=ts,
            verdict=new_verdict,
            reason=clean_reason,
            error_code=clean_error_code,
            metadata=frozen_meta,
        )
        event = RunEvent(
            id=f"evt_{self._run.id}_{next_seq:04d}",
            run_id=self._run.id,
            sequence=next_seq,
            occurred_at=ts,
            event_type=_event_type_for_transition(current, to_status),
            payload=self._build_event_payload(record),
        )

        self._run = next_run
        self._history.append(record)
        self._events.append(event)
        return next_run

    def block(
        self,
        *,
        occurred_at: datetime | str,
        reason: str,
        error_code: str = "PREREQUISITE_MISSING",
    ) -> TestRun:
        """Blocks the run during validation, staging, or sandbox startup."""
        return self.transition(
            RunLifecycleStatus.BLOCKED,
            occurred_at=occurred_at,
            reason=reason,
            error_code=error_code,
            error_summary=reason,
        )

    def fail_infrastructure(
        self,
        *,
        occurred_at: datetime | str,
        reason: str,
        error_code: str = "INFRASTRUCTURE_ERROR",
    ) -> TestRun:
        """Marks the run as `INFRASTRUCTURE_ERROR` with verdict `ERROR`."""
        return self.transition(
            RunLifecycleStatus.INFRASTRUCTURE_ERROR,
            occurred_at=occurred_at,
            reason=reason,
            error_code=error_code,
            error_summary=reason,
        )

    def interrupt(
        self,
        *,
        occurred_at: datetime | str,
        reason: str = "Run interrupted before reaching a terminal state",
        error_code: str = "RUN_INTERRUPTED",
    ) -> TestRun:
        """Transitions an interrupted active run to terminal `INFRASTRUCTURE_ERROR` (`ERROR`)."""
        return self.transition(
            RunLifecycleStatus.INFRASTRUCTURE_ERROR,
            occurred_at=occurred_at,
            reason=reason,
            error_code=error_code,
            error_summary=reason,
            metadata={"interrupted": True},
        )

    def timeout(
        self,
        *,
        occurred_at: datetime | str,
        reason: str = "Run or step exceeded configured timeout",
        error_code: str = "STEP_TIMED_OUT",
    ) -> TestRun:
        """Marks an active staging/guest run as `TIMED_OUT` with verdict `ERROR`."""
        return self.transition(
            RunLifecycleStatus.TIMED_OUT,
            occurred_at=occurred_at,
            reason=reason,
            error_code=error_code,
            error_summary=reason,
        )

    def request_cancellation(
        self,
        *,
        occurred_at: datetime | str,
        reason: str = "Cancellation requested by user",
        error_code: str = "RUN_CANCELLED",
    ) -> CancellationResult:
        """Cancels an active run or returns idempotently if already `CANCELLED`."""
        if self._run.status is RunLifecycleStatus.CANCELLED:
            return CancellationResult(run=self._run, already_cancelled=True, transition=None)
        updated = self.transition(
            RunLifecycleStatus.CANCELLED,
            occurred_at=occurred_at,
            reason=reason,
            error_code=error_code,
            error_summary=reason,
        )
        return CancellationResult(
            run=updated,
            already_cancelled=False,
            transition=self._history[-1],
        )

    def complete_with_assertions(
        self,
        results: Sequence[AssertionResult],
        *,
        occurred_at: datetime | str,
        manifest_sha256: str | None = None,
    ) -> TestRun:
        """Finalizes a `COLLECTING_EVIDENCE` run using central R-07-safe verdict rules."""
        for item in results:
            if item.run_id != self._run.id:
                raise DomainValidationError(
                    "results",
                    f"assertion result '{item.id}' belongs to run '{item.run_id}', expected '{self._run.id}'",
                )

        if self._run.status is not RunLifecycleStatus.COLLECTING_EVIDENCE:
            raise IllegalStateTransitionError(
                from_status=self._run.status,
                to_status=RunLifecycleStatus.FAILED,
                reason="cannot finalize run assertions outside COLLECTING_EVIDENCE",
            )

        verdict = evaluate_assertion_verdict(results, execution_mode=self._run.execution_mode)
        target_status = _verdict_to_terminal_status(verdict)
        summary = RunSummary.from_assertion_results(results)

        error_code: str | None = None
        error_summary: str | None = None
        if target_status is RunLifecycleStatus.INFRASTRUCTURE_ERROR:
            error_code = "ASSERTION_EVALUATION_ERROR"
            error_summary = "Required assertion errored, was skipped, or no assertions were evaluated."
        elif target_status is RunLifecycleStatus.BLOCKED:
            error_code = "ASSERTION_BLOCKED"
            error_summary = "One or more required assertions were blocked."
        elif target_status is RunLifecycleStatus.FAILED:
            error_code = "CONTINUITY_ASSERTION_FAILED"
            error_summary = f"{summary.required_failed} required assertion(s) failed."

        updated = self.transition(
            target_status,
            occurred_at=occurred_at,
            reason=f"completed with verdict {verdict.value}",
            error_code=error_code,
            error_summary=error_summary,
            manifest_sha256=manifest_sha256,
            metadata={"summary": summary.to_dict()},
        )
        self._summary = summary
        return updated
