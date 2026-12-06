"""Explicit lifecycle state machine for UpgradeProof test runs (UP-015)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import hashlib
import math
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
    validate_identifier,
    validate_non_empty_text,
    validate_strict_bool,
    validate_strict_int,
)
from upgradeproof.domain.statuses import (
    EXPECTED_VERDICT_BY_TERMINAL_STATUS,
    AssertionStatus,
    ExecutionMode,
    RunLifecycleStatus,
    TestVerdict,
    evaluate_assertion_verdict,
    validate_status_and_verdict,
)
from upgradeproof.planning.planner import ExecutionPlan, PlannedAssertion, PlanPhaseName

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
                    RunLifecycleStatus.BLOCKED,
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


class ReconstructionMode(StrEnum):
    """Indicates whether a state machine holds a verified lifecycle audit trail or a snapshot checkpoint."""

    CREATED = "created"
    VERIFIED_HISTORY = "verified_history"
    SNAPSHOT_CHECKPOINT = "snapshot_checkpoint"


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
    is_checkpoint: bool = False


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


def _expected_event_id(run_id: str, sequence: int) -> str:
    """Returns the deterministic event identifier for a run and 1-based sequence."""
    return f"evt_{run_id}_{sequence:04d}"


def _validate_json_payload_equal(actual: Any, expected: Any, *, field: str) -> None:
    """Recursively compares two JSON-compatible values with strict key, sequence, and type checks."""
    if isinstance(expected, Mapping):
        if not isinstance(actual, Mapping):
            raise DomainValidationError(
                field,
                f"expected JSON object mapping, got {type(actual).__name__}",
                code="EVENT_PAYLOAD_MISMATCH",
            )
        for key in expected:
            if key not in actual:
                raise DomainValidationError(
                    f"{field}.{key}",
                    f"missing expected payload field '{key}'",
                    code="EVENT_PAYLOAD_MISMATCH",
                )
        for key in sorted(actual, key=str):
            if key not in expected:
                raise DomainValidationError(
                    f"{field}.{key}",
                    f"unexpected payload field '{key}'",
                    code="EVENT_PAYLOAD_MISMATCH",
                )
        for key in expected:
            _validate_json_payload_equal(actual[key], expected[key], field=f"{field}.{key}")
        return

    if isinstance(expected, Sequence) and not isinstance(expected, (str, bytes, bytearray)):
        if not isinstance(actual, Sequence) or isinstance(actual, (str, bytes, bytearray)):
            raise DomainValidationError(
                field,
                f"expected JSON array sequence, got {type(actual).__name__}",
                code="EVENT_PAYLOAD_MISMATCH",
            )
        if len(actual) != len(expected):
            raise DomainValidationError(
                field,
                f"expected sequence length {len(expected)}, got {len(actual)}",
                code="EVENT_PAYLOAD_MISMATCH",
            )
        for index, (actual_item, expected_item) in enumerate(zip(actual, expected, strict=True)):
            _validate_json_payload_equal(actual_item, expected_item, field=f"{field}[{index}]")
        return

    if expected is None:
        if actual is not None:
            raise DomainValidationError(
                field,
                f"expected null payload value, got {actual!r}",
                code="EVENT_PAYLOAD_MISMATCH",
            )
        return

    if isinstance(expected, bool):
        if not isinstance(actual, bool) or actual is not expected:
            raise DomainValidationError(
                field,
                f"expected boolean payload value {expected!r}, got {actual!r}",
                code="EVENT_PAYLOAD_MISMATCH",
            )
        return

    if isinstance(expected, (int, float)):
        if (
            isinstance(actual, bool)
            or not isinstance(actual, (int, float))
            or not math.isfinite(actual)
            or not math.isfinite(expected)
            or actual != expected
        ):
            raise DomainValidationError(
                field,
                f"expected numeric payload value {expected!r}, got {actual!r}",
                code="EVENT_PAYLOAD_MISMATCH",
            )
        return

    if isinstance(expected, str):
        if not isinstance(actual, str) or actual != expected:
            raise DomainValidationError(
                field,
                f"expected string payload value {expected!r}, got {actual!r}",
                code="EVENT_PAYLOAD_MISMATCH",
            )
        return

    if type(actual) is not type(expected) or actual != expected:
        raise DomainValidationError(
            field,
            f"payload value {actual!r} does not match expected {expected!r}",
            code="EVENT_PAYLOAD_MISMATCH",
        )


def _event_type_for_transition(
    from_status: RunLifecycleStatus | None,
    to_status: RunLifecycleStatus,
) -> str:
    if from_status is None:
        if to_status is RunLifecycleStatus.CREATED:
            return "run.created"
        raise DomainValidationError(
            "event_type",
            f"cannot derive transition event type for non-CREATED entry '{to_status.value}' without from_status",
            code="INVALID_TRANSITION_EVENT",
        )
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


def _event_type_for_record(record: TransitionRecord) -> str:
    if record.is_checkpoint:
        return "run.checkpoint_reconstructed"
    return _event_type_for_transition(record.from_status, record.to_status)


def _build_record_event_payload(
    record: TransitionRecord,
    *,
    execution_mode: ExecutionMode,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "status": record.to_status.value,
        "execution_mode": execution_mode.value,
    }
    if record.from_status is not None:
        payload["from_status"] = record.from_status.value
    if record.verdict is not None:
        payload["verdict"] = record.verdict.value
    if record.reason is not None:
        payload["reason"] = record.reason
    if record.error_code is not None:
        payload["error_code"] = record.error_code
    if record.is_checkpoint:
        payload["checkpoint"] = True
    if record.metadata:
        payload["metadata"] = dict(record.metadata)
    return payload


def _normalize_transition_record(
    record: TransitionRecord,
    *,
    index: int,
    execution_mode: ExecutionMode,
) -> TransitionRecord:
    prefix = f"history[{index}]"
    if not isinstance(record, TransitionRecord):
        raise DomainValidationError(
            prefix,
            f"expected TransitionRecord, got {type(record).__name__}",
            code="INVALID_TRANSITION_RECORD",
        )
    seq = validate_strict_int(record.sequence, field=f"{prefix}.sequence", minimum=1)
    if record.from_status is not None and not isinstance(record.from_status, RunLifecycleStatus):
        raise DomainValidationError(
            f"{prefix}.from_status",
            f"expected RunLifecycleStatus or None, got {type(record.from_status).__name__}",
            code="INVALID_TRANSITION_RECORD",
        )
    if not isinstance(record.to_status, RunLifecycleStatus):
        raise DomainValidationError(
            f"{prefix}.to_status",
            f"expected RunLifecycleStatus, got {type(record.to_status).__name__}",
            code="INVALID_TRANSITION_RECORD",
        )
    if record.verdict is not None and not isinstance(record.verdict, TestVerdict):
        raise DomainValidationError(
            f"{prefix}.verdict",
            f"expected TestVerdict or None, got {type(record.verdict).__name__}",
            code="INVALID_TRANSITION_RECORD",
        )
    is_checkpoint = validate_strict_bool(record.is_checkpoint, field=f"{prefix}.is_checkpoint")
    if is_checkpoint:
        raise DomainValidationError(
            f"{prefix}.is_checkpoint",
            "checkpoint records cannot be supplied as verified transition history",
            code="CHECKPOINT_IN_HISTORY",
        )
    ts = parse_utc_timestamp(record.occurred_at, field=f"{prefix}.occurred_at")
    clean_reason = (
        validate_non_empty_text(record.reason, field=f"{prefix}.reason", max_length=512)
        if record.reason is not None
        else None
    )
    clean_error_code = (
        validate_non_empty_text(record.error_code, field=f"{prefix}.error_code", max_length=64)
        if record.error_code is not None
        else None
    )
    frozen_meta = _freeze_json_mapping(record.metadata, field=f"{prefix}.metadata")
    if "execution_mode" in frozen_meta and frozen_meta["execution_mode"] != execution_mode.value:
        raise DomainValidationError(
            f"{prefix}.metadata.execution_mode",
            (
                f"history metadata execution_mode {frozen_meta['execution_mode']!r} "
                f"does not match run execution_mode '{execution_mode.value}'"
            ),
            code="HISTORY_EXECUTION_MODE_MISMATCH",
        )
    validate_status_and_verdict(record.to_status, record.verdict, execution_mode)
    return TransitionRecord(
        sequence=seq,
        from_status=record.from_status,
        to_status=record.to_status,
        occurred_at=ts,
        verdict=record.verdict,
        reason=clean_reason,
        error_code=clean_error_code,
        metadata=frozen_meta,
        is_checkpoint=False,
    )


def _validate_transition_history(
    history: Sequence[TransitionRecord],
    *,
    run: TestRun,
    plan: ExecutionPlan | None,
) -> list[TransitionRecord]:
    """Validates every record and transition in a supplied lifecycle history against run and plan."""
    if isinstance(history, (str, bytes, bytearray, Mapping)) or not isinstance(history, Sequence):
        raise DomainValidationError(
            "history",
            f"expected sequence of TransitionRecord, got {type(history).__name__}",
            code="INVALID_TRANSITION_HISTORY",
        )
    if not history:
        raise DomainValidationError(
            "history",
            "transition history must not be empty",
            code="EMPTY_TRANSITION_HISTORY",
        )

    normalized: list[TransitionRecord] = []
    for idx, raw_record in enumerate(history):
        rec = _normalize_transition_record(
            raw_record,
            index=idx,
            execution_mode=run.execution_mode,
        )
        expected_seq = idx + 1
        if rec.sequence != expected_seq:
            raise DomainValidationError(
                f"history[{idx}].sequence",
                f"expected contiguous sequence {expected_seq}, got {rec.sequence}",
                code="NON_CONTIGUOUS_SEQUENCE",
            )

        if idx == 0:
            if rec.from_status is not None or rec.to_status is not RunLifecycleStatus.CREATED:
                raise DomainValidationError(
                    "history[0]",
                    (
                        "initial history record must represent CREATED entry "
                        "(from_status=None, to_status=CREATED), got "
                        f"from_status={rec.from_status.value if rec.from_status is not None else None!r}, "
                        f"to_status={rec.to_status.value!r}"
                    ),
                    code="INVALID_INITIAL_HISTORY_RECORD",
                )
            if rec.occurred_at < run.started_at:
                raise DomainValidationError(
                    "history[0].occurred_at",
                    (
                        f"initial history timestamp {rec.occurred_at.isoformat()} precedes "
                        f"run started_at {run.started_at.isoformat()}"
                    ),
                    code="HISTORY_TIMESTAMP_PRECEDES_START",
                )
            if rec.occurred_at != run.started_at:
                raise DomainValidationError(
                    "history[0].occurred_at",
                    (
                        f"initial history timestamp {rec.occurred_at.isoformat()} does not match "
                        f"run started_at {run.started_at.isoformat()}"
                    ),
                    code="HISTORY_TIMESTAMP_MISMATCH",
                )
        else:
            prev = normalized[-1]
            if prev.to_status.is_terminal:
                raise DomainValidationError(
                    f"history[{idx}]",
                    f"transition recorded after terminal state '{prev.to_status.value}'",
                    code="TRANSITION_AFTER_TERMINAL",
                )
            if rec.from_status is not prev.to_status:
                raise DomainValidationError(
                    f"history[{idx}].from_status",
                    (
                        f"broken transition chain: expected from_status '{prev.to_status.value}', "
                        f"got '{rec.from_status.value if rec.from_status is not None else None}'"
                    ),
                    code="BROKEN_TRANSITION_CHAIN",
                )
            legal = allowed_transitions(
                prev.to_status,
                execution_mode=run.execution_mode,
                plan=plan,
            )
            if rec.to_status not in legal:
                raise DomainValidationError(
                    f"history[{idx}]",
                    (
                        f"illegal lifecycle transition '{prev.to_status.value}' -> "
                        f"'{rec.to_status.value}' (execution_mode={run.execution_mode.value})"
                    ),
                    code="ILLEGAL_HISTORY_TRANSITION",
                )
            if rec.occurred_at < prev.occurred_at:
                raise DomainValidationError(
                    f"history[{idx}].occurred_at",
                    (
                        f"transition timestamp {rec.occurred_at.isoformat()} precedes "
                        f"previous timestamp {prev.occurred_at.isoformat()}"
                    ),
                    code="NON_MONOTONIC_TIMESTAMP",
                )

        normalized.append(rec)

    last = normalized[-1]
    if last.to_status is not run.status:
        raise DomainValidationError(
            "history",
            f"last history state '{last.to_status.value}' does not match run status '{run.status.value}'",
            code="HISTORY_STATUS_MISMATCH",
        )
    if last.verdict is not run.verdict:
        raise DomainValidationError(
            "history",
            (
                f"last history verdict '{last.verdict.value if last.verdict is not None else None}' "
                f"does not match run verdict '{run.verdict.value if run.verdict is not None else None}'"
            ),
            code="HISTORY_VERDICT_MISMATCH",
        )
    if last.error_code != run.error_code:
        raise DomainValidationError(
            "history",
            (
                f"last history error_code {last.error_code!r} does not match "
                f"run error_code {run.error_code!r}"
            ),
            code="HISTORY_ERROR_CODE_MISMATCH",
        )
    if run.status.is_terminal and last.occurred_at != run.finished_at:
        assert run.finished_at is not None
        raise DomainValidationError(
            "history",
            (
                f"final history timestamp {last.occurred_at.isoformat()} does not match "
                f"run finished_at {run.finished_at.isoformat()}"
            ),
            code="HISTORY_TIMESTAMP_MISMATCH",
        )
    return normalized


def _validate_events(
    events: Sequence[RunEvent],
    *,
    run: TestRun,
    history: Sequence[TransitionRecord],
) -> list[RunEvent]:
    """Validates supplied events one-to-one against validated transition history and run."""
    if isinstance(events, (str, bytes, bytearray, Mapping)) or not isinstance(events, Sequence):
        raise DomainValidationError(
            "events",
            f"expected sequence of RunEvent, got {type(events).__name__}",
            code="INVALID_RUN_EVENTS",
        )
    if len(events) != len(history):
        raise DomainValidationError(
            "events",
            f"event count ({len(events)}) does not match transition history count ({len(history)})",
            code="EVENT_HISTORY_COUNT_MISMATCH",
        )

    seen_ids: set[str] = set()
    seen_sequences: set[int] = set()
    validated: list[RunEvent] = []

    for idx, (evt, record) in enumerate(zip(events, history, strict=True)):
        prefix = f"events[{idx}]"
        if not isinstance(evt, RunEvent):
            raise DomainValidationError(
                prefix,
                f"expected RunEvent, got {type(evt).__name__}",
                code="INVALID_RUN_EVENT",
            )
        if evt.run_id != run.id:
            raise DomainValidationError(
                f"{prefix}.run_id",
                f"event '{evt.id}' belongs to run '{evt.run_id}', expected '{run.id}'",
                code="EVENT_RUN_ID_MISMATCH",
            )
        if evt.id in seen_ids:
            raise DomainValidationError(
                f"{prefix}.id",
                f"duplicate event id '{evt.id}'",
                code="DUPLICATE_EVENT_ID",
            )
        seen_ids.add(evt.id)

        if evt.sequence in seen_sequences:
            raise DomainValidationError(
                f"{prefix}.sequence",
                f"duplicate event sequence {evt.sequence}",
                code="DUPLICATE_EVENT_SEQUENCE",
            )
        if evt.sequence != record.sequence:
            raise DomainValidationError(
                f"{prefix}.sequence",
                (
                    f"event sequence {evt.sequence} does not match expected contiguous "
                    f"history sequence {record.sequence}"
                ),
                code="EVENT_SEQUENCE_MISMATCH",
            )
        seen_sequences.add(evt.sequence)

        expected_id = _expected_event_id(run.id, record.sequence)
        if evt.id != expected_id:
            raise DomainValidationError(
                f"{prefix}.id",
                f"expected deterministic event id '{expected_id}', got '{evt.id}'",
                code="EVENT_ID_MISMATCH",
            )

        if evt.occurred_at != record.occurred_at:
            raise DomainValidationError(
                f"{prefix}.occurred_at",
                (
                    f"event timestamp {evt.occurred_at.isoformat()} does not match "
                    f"history timestamp {record.occurred_at.isoformat()}"
                ),
                code="EVENT_TIMESTAMP_MISMATCH",
            )

        expected_type = _event_type_for_record(record)
        if evt.event_type != expected_type:
            raise DomainValidationError(
                f"{prefix}.event_type",
                f"expected event_type '{expected_type}', got '{evt.event_type}'",
                code="EVENT_TYPE_MISMATCH",
            )

        expected_payload = _build_record_event_payload(
            record,
            execution_mode=run.execution_mode,
        )
        _validate_json_payload_equal(
            evt.payload,
            expected_payload,
            field=f"{prefix}.payload",
        )

        validated.append(evt)

    return validated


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


@dataclass(frozen=True, slots=True)
class _NormalizedAssertions:
    """Validated and plan-reconciled assertion results for a finalizing run."""

    results: tuple[AssertionResult, ...]
    missing_required_ids: tuple[str, ...]
    missing_optional_ids: tuple[str, ...]


def _make_synthetic_result_id(assertion_id: str, used_ids: set[str]) -> str:
    """Builds a deterministic, <=64-char unique AssertionResult id for a missing assertion."""
    candidate = f"asr_missing_{assertion_id}"
    if len(candidate) <= 64 and ".." not in candidate and candidate not in used_ids:
        try:
            validate_identifier(candidate, field="id")
            used_ids.add(candidate)
            return candidate
        except DomainValidationError:
            pass

    digest = hashlib.sha256(assertion_id.encode("utf-8")).hexdigest()[:16]
    base = f"asr_missing_{digest}"
    if base not in used_ids:
        used_ids.add(base)
        return base

    counter = 2
    while True:
        numbered = f"asr_missing_{digest[:12]}_{counter}"
        if numbered not in used_ids:
            used_ids.add(numbered)
            return numbered
        counter += 1


def _synthesize_missing_assertion_result(
    *,
    run_id: str,
    planned: PlannedAssertion,
    used_ids: set[str],
) -> AssertionResult:
    """Materializes an explicit ERROR (required) or SKIPPED (optional) result for an unevaluated planned assertion."""
    result_id = _make_synthetic_result_id(planned.id, used_ids)
    if planned.required:
        status = AssertionStatus.ERROR
        message = (
            f"Required planned assertion '{planned.id}' ({planned.type.value}) "
            "was not evaluated; missing result treated as ERROR."
        )
    else:
        status = AssertionStatus.SKIPPED
        message = (
            f"Optional planned assertion '{planned.id}' ({planned.type.value}) "
            "produced no result; recorded as SKIPPED."
        )
    return AssertionResult(
        id=result_id,
        run_id=run_id,
        assertion_id=planned.id,
        status=status,
        required=planned.required,
        expected={"evaluated": True, "assertion_type": planned.type.value},
        observed=None,
        message=message,
    )


def _validate_and_normalize_assertions(
    results: Sequence[AssertionResult],
    *,
    run_id: str,
    plan: ExecutionPlan | None,
) -> _NormalizedAssertions:
    """Validates supplied results and reconciles them against planned assertions when a plan exists."""
    if isinstance(results, (str, bytes, bytearray, Mapping)) or not isinstance(results, Sequence):
        raise DomainValidationError(
            "results",
            f"expected sequence of AssertionResult, got {type(results).__name__}",
            code="INVALID_ASSERTION_RESULTS",
        )

    planned_by_id: dict[str, PlannedAssertion] = (
        {planned.id: planned for planned in plan.assertions} if plan is not None else {}
    )

    seen_result_ids: set[str] = set()
    by_assertion_id: dict[str, AssertionResult] = {}

    for idx, item in enumerate(results):
        if not isinstance(item, AssertionResult):
            raise DomainValidationError(
                f"results[{idx}]",
                f"expected AssertionResult, got {type(item).__name__}",
                code="INVALID_ASSERTION_RESULT_ITEM",
            )
        if item.run_id != run_id:
            raise DomainValidationError(
                f"results[{idx}].run_id",
                f"assertion result '{item.id}' belongs to run '{item.run_id}', expected '{run_id}'",
                code="ASSERTION_RUN_ID_MISMATCH",
            )
        if item.id in seen_result_ids:
            raise DomainValidationError(
                f"results[{idx}].id",
                f"duplicate assertion result id '{item.id}'",
                code="DUPLICATE_ASSERTION_RESULT_ID",
            )
        seen_result_ids.add(item.id)

        if item.assertion_id in by_assertion_id:
            raise DomainValidationError(
                f"results[{idx}].assertion_id",
                f"duplicate assertion result for assertion_id '{item.assertion_id}'",
                code="DUPLICATE_ASSERTION_RESULT",
            )

        if plan is not None:
            planned = planned_by_id.get(item.assertion_id)
            if planned is None:
                raise DomainValidationError(
                    f"results[{idx}].assertion_id",
                    f"assertion_id '{item.assertion_id}' does not exist in execution plan",
                    code="UNKNOWN_ASSERTION_ID",
                )
            if item.required is not planned.required:
                raise DomainValidationError(
                    f"results[{idx}].required",
                    (
                        f"assertion '{item.assertion_id}' has required={item.required}, "
                        f"expected required={planned.required} from execution plan"
                    ),
                    code="ASSERTION_REQUIRED_MISMATCH",
                )

        by_assertion_id[item.assertion_id] = item

    if plan is None:
        return _NormalizedAssertions(
            results=tuple(results),
            missing_required_ids=(),
            missing_optional_ids=(),
        )

    normalized: list[AssertionResult] = []
    missing_required: list[str] = []
    missing_optional: list[str] = []
    used_ids = set(seen_result_ids)

    for planned in plan.assertions:
        existing = by_assertion_id.get(planned.id)
        if existing is not None:
            normalized.append(existing)
            continue
        synthetic = _synthesize_missing_assertion_result(
            run_id=run_id,
            planned=planned,
            used_ids=used_ids,
        )
        normalized.append(synthetic)
        if planned.required:
            missing_required.append(planned.id)
        else:
            missing_optional.append(planned.id)

    return _NormalizedAssertions(
        results=tuple(normalized),
        missing_required_ids=tuple(missing_required),
        missing_optional_ids=tuple(missing_optional),
    )


def _format_missing_assertions_summary(missing_ids: tuple[str, ...]) -> str:
    """Formats a bounded explanation listing missing required planned assertions."""
    prefix = "Incomplete assertion evaluation; missing required planned assertion(s): "
    full = f"{prefix}{', '.join(missing_ids)}."
    if len(full) <= 2048:
        return full
    budget = 2048 - len(prefix) - 32
    shown: list[str] = []
    used = 0
    for assertion_id in missing_ids:
        sep = 2 if shown else 0
        if used + sep + len(assertion_id) > budget:
            break
        shown.append(assertion_id)
        used += sep + len(assertion_id)
    if not shown:
        return f"{prefix}{len(missing_ids)} assertion(s)."
    remaining = len(missing_ids) - len(shown)
    return f"{prefix}{', '.join(shown)} (+{remaining} more)."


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
            if not isinstance(plan, ExecutionPlan):
                raise DomainValidationError("plan", f"expected ExecutionPlan, got {type(plan).__name__}")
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
            seen_planned_ids: set[str] = set()
            for idx, planned in enumerate(plan.assertions):
                if planned.id in seen_planned_ids:
                    raise DomainValidationError(
                        f"plan.assertions[{idx}].id",
                        f"duplicate planned assertion id '{planned.id}'",
                        code="DUPLICATE_PLANNED_ASSERTION_ID",
                    )
                seen_planned_ids.add(planned.id)

        if history is None:
            if events is not None:
                raise DomainValidationError(
                    "events",
                    "cannot validate or attach events without transition history",
                    code="EVENTS_WITHOUT_HISTORY",
                )
            if run.status is RunLifecycleStatus.CREATED:
                reconstruction_mode = ReconstructionMode.CREATED
                validated_history = [
                    TransitionRecord(
                        sequence=1,
                        from_status=None,
                        to_status=RunLifecycleStatus.CREATED,
                        occurred_at=run.started_at,
                        verdict=None,
                        reason="run created",
                        error_code=run.error_code,
                        metadata=MappingProxyType({"execution_mode": run.execution_mode.value}),
                        is_checkpoint=False,
                    )
                ]
            else:
                reconstruction_mode = ReconstructionMode.SNAPSHOT_CHECKPOINT
                validated_history = [
                    TransitionRecord(
                        sequence=1,
                        from_status=None,
                        to_status=run.status,
                        occurred_at=run.finished_at if run.finished_at is not None else run.started_at,
                        verdict=run.verdict,
                        reason="reconstructed from persisted snapshot without transition history",
                        error_code=run.error_code,
                        metadata=MappingProxyType(
                            {
                                "execution_mode": run.execution_mode.value,
                                "reconstruction_mode": ReconstructionMode.SNAPSHOT_CHECKPOINT.value,
                                "checkpoint_only": True,
                                "audit_trail_complete": False,
                            }
                        ),
                        is_checkpoint=True,
                    )
                ]
        else:
            reconstruction_mode = ReconstructionMode.VERIFIED_HISTORY
            validated_history = _validate_transition_history(history, run=run, plan=plan)

        if events is None:
            validated_events = [
                RunEvent(
                    id=_expected_event_id(run.id, record.sequence),
                    run_id=run.id,
                    sequence=record.sequence,
                    occurred_at=record.occurred_at,
                    event_type=_event_type_for_record(record),
                    payload=_build_record_event_payload(record, execution_mode=run.execution_mode),
                )
                for record in validated_history
            ]
        else:
            validated_events = _validate_events(events, run=run, history=validated_history)

        self._run = run
        self._plan = plan
        self._reconstruction_mode = reconstruction_mode
        self._summary: RunSummary | None = None
        self._assertion_results: tuple[AssertionResult, ...] = ()
        self._history: list[TransitionRecord] = validated_history
        self._events: list[RunEvent] = validated_events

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
    def plan(self) -> ExecutionPlan | None:
        return self._plan

    @property
    def summary(self) -> RunSummary | None:
        return self._summary

    @property
    def assertion_results(self) -> tuple[AssertionResult, ...]:
        return self._assertion_results

    @property
    def reconstruction_mode(self) -> ReconstructionMode:
        return self._reconstruction_mode

    @property
    def has_complete_history(self) -> bool:
        return self._reconstruction_mode is not ReconstructionMode.SNAPSHOT_CHECKPOINT

    def _build_event_payload(self, record: TransitionRecord) -> dict[str, Any]:
        return _build_record_event_payload(record, execution_mode=self._run.execution_mode)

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
        environment: Mapping[str, Any] | None = None,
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
        if environment is not None:
            next_env = _freeze_json_mapping(environment, field="environment")
            adapter_val = next_env.get("sandbox_adapter")
            if (
                self._run.execution_mode is ExecutionMode.SIMULATED
                and adapter_val == ExecutionMode.SANDBOX.value
            ):
                raise DomainValidationError(
                    "environment.sandbox_adapter",
                    "simulated execution mode must not declare 'windows-sandbox' as sandbox_adapter",
                )
            if (
                self._run.execution_mode is ExecutionMode.SANDBOX
                and adapter_val == ExecutionMode.SIMULATED.value
            ):
                raise DomainValidationError(
                    "environment.sandbox_adapter",
                    "windows-sandbox execution mode must not declare 'simulated' as sandbox_adapter",
                )
        else:
            next_env = self._run.environment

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
            environment=next_env,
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
            id=_expected_event_id(self._run.id, next_seq),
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
        metadata: Mapping[str, Any] | None = None,
    ) -> TestRun:
        """Finalizes a `COLLECTING_EVIDENCE` run against plan completeness and R-07 rules."""
        normalized = _validate_and_normalize_assertions(
            results,
            run_id=self._run.id,
            plan=self._plan,
        )
        extra_metadata = (
            _freeze_json_mapping(metadata, field="metadata")
            if metadata is not None
            else MappingProxyType({})
        )
        reserved_keys = {
            "summary",
            "assertion_ids",
            "plan_sha256",
            "missing_required_assertion_ids",
            "missing_optional_assertion_ids",
        }
        conflicting = sorted(set(extra_metadata) & reserved_keys)
        if conflicting:
            raise DomainValidationError(
                f"metadata.{conflicting[0]}",
                f"reserved finalization metadata key '{conflicting[0]}' cannot be overridden",
                code="RESERVED_FINALIZATION_METADATA",
            )

        if self._run.status is not RunLifecycleStatus.COLLECTING_EVIDENCE:
            raise IllegalStateTransitionError(
                from_status=self._run.status,
                to_status=RunLifecycleStatus.FAILED,
                reason="cannot finalize run assertions outside COLLECTING_EVIDENCE",
            )

        if normalized.missing_required_ids or (self._plan is not None and not normalized.results):
            verdict = TestVerdict.ERROR
        else:
            verdict = evaluate_assertion_verdict(
                normalized.results,
                execution_mode=self._run.execution_mode,
            )

        target_status = _verdict_to_terminal_status(verdict)
        summary = RunSummary.from_assertion_results(normalized.results)

        error_code: str | None = None
        error_summary: str | None = None
        reason = f"completed with verdict {verdict.value}"
        if target_status is RunLifecycleStatus.INFRASTRUCTURE_ERROR:
            if normalized.missing_required_ids:
                error_code = "INCOMPLETE_ASSERTION_EVALUATION"
                error_summary = _format_missing_assertions_summary(normalized.missing_required_ids)
                reason = (
                    f"incomplete assertion evaluation: {len(normalized.missing_required_ids)} "
                    "required planned assertion(s) missing"
                )
            else:
                error_code = "ASSERTION_EVALUATION_ERROR"
                error_summary = "Required assertion errored, was skipped, or no assertions were evaluated."
        elif target_status is RunLifecycleStatus.BLOCKED:
            error_code = "ASSERTION_BLOCKED"
            error_summary = "One or more required assertions were blocked."
        elif target_status is RunLifecycleStatus.FAILED:
            error_code = "CONTINUITY_ASSERTION_FAILED"
            error_summary = f"{summary.required_failed} required assertion(s) failed."

        combined_metadata: dict[str, Any] = dict(extra_metadata)
        combined_metadata.update(
            {
                "summary": summary.to_dict(),
                "assertion_ids": [item.assertion_id for item in normalized.results],
            }
        )
        if self._plan is not None:
            combined_metadata["plan_sha256"] = self._plan.plan_sha256
            combined_metadata["missing_required_assertion_ids"] = list(normalized.missing_required_ids)
            combined_metadata["missing_optional_assertion_ids"] = list(normalized.missing_optional_ids)

        updated = self.transition(
            target_status,
            occurred_at=occurred_at,
            reason=reason,
            error_code=error_code,
            error_summary=error_summary,
            manifest_sha256=manifest_sha256,
            metadata=combined_metadata,
        )
        self._summary = summary
        self._assertion_results = normalized.results
        return updated
