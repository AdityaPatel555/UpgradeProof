"""Run lifecycle statuses, final test verdicts, assertion statuses, and artifact trust types."""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, ClassVar

from upgradeproof.domain.errors import DomainValidationError

if TYPE_CHECKING:
    from upgradeproof.domain.models import AssertionResult


class RunLifecycleStatus(StrEnum):
    """Execution phase or terminal state of an UpgradeProof run (`ARCHITECTURE.md`)."""

    # Active (non-terminal) lifecycle states
    CREATED = "CREATED"
    VALIDATING = "VALIDATING"
    STAGING = "STAGING"
    STARTING_SANDBOX = "STARTING_SANDBOX"
    GUEST_BOOTSTRAP = "GUEST_BOOTSTRAP"
    INSTALLING_BASELINE = "INSTALLING_BASELINE"
    SEEDING_FIXTURES = "SEEDING_FIXTURES"
    CAPTURING_BASELINE = "CAPTURING_BASELINE"
    UPGRADING = "UPGRADING"
    VERIFYING = "VERIFYING"
    COLLECTING_EVIDENCE = "COLLECTING_EVIDENCE"

    # Terminal lifecycle states
    PASSED = "PASSED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    INFRASTRUCTURE_ERROR = "INFRASTRUCTURE_ERROR"
    CANCELLED = "CANCELLED"
    TIMED_OUT = "TIMED_OUT"
    SIMULATED = "SIMULATED"

    @property
    def is_terminal(self) -> bool:
        """Returns True if the run has permanently finished and cannot transition further."""
        return self in TERMINAL_RUN_STATUSES

    @property
    def is_active(self) -> bool:
        """Returns True if the run is still in progress."""
        return self in ACTIVE_RUN_STATUSES


ACTIVE_RUN_STATUSES: frozenset[RunLifecycleStatus] = frozenset(
    {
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
    }
)

TERMINAL_RUN_STATUSES: frozenset[RunLifecycleStatus] = frozenset(
    {
        RunLifecycleStatus.PASSED,
        RunLifecycleStatus.FAILED,
        RunLifecycleStatus.BLOCKED,
        RunLifecycleStatus.INFRASTRUCTURE_ERROR,
        RunLifecycleStatus.CANCELLED,
        RunLifecycleStatus.TIMED_OUT,
        RunLifecycleStatus.SIMULATED,
    }
)


class TestVerdict(StrEnum):
    """Final application continuity test verdict, strictly distinct from lifecycle phase."""

    __test__: ClassVar[bool] = False

    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"
    CANCELLED = "CANCELLED"
    SIMULATED = "SIMULATED"


class ExecutionMode(StrEnum):
    """Distinguishes real isolated Windows Sandbox runs from fake-adapter simulations."""

    SANDBOX = "windows-sandbox"
    SIMULATED = "simulated"


class AssertionStatus(StrEnum):
    """Per-assertion evaluation outcome (`CONTRACT_SPEC.md` & `REPORT_SCHEMA.md`)."""

    PASS = "PASS"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"


class ArtifactTrustStatus(StrEnum):
    """Host-side validation status for staged or guest-collected artifacts."""

    UNTRUSTED = "untrusted"
    VALIDATED = "validated"
    REJECTED = "rejected"


class ArtifactKind(StrEnum):
    """Categorized evidence and release artifact types (`DATA_MODEL.md`)."""

    INSTALLER = "installer"
    STATE_SNAPSHOT = "state_snapshot"
    LOG = "log"
    MANIFEST = "manifest"
    REPORT = "report"
    SCREENSHOT = "screenshot"
    DATABASE = "database"
    OTHER = "other"


EXPECTED_VERDICT_BY_TERMINAL_STATUS: MappingProxyType[RunLifecycleStatus, TestVerdict] = (
    MappingProxyType(
        {
            RunLifecycleStatus.PASSED: TestVerdict.PASS,
            RunLifecycleStatus.FAILED: TestVerdict.FAIL,
            RunLifecycleStatus.BLOCKED: TestVerdict.BLOCKED,
            RunLifecycleStatus.INFRASTRUCTURE_ERROR: TestVerdict.ERROR,
            RunLifecycleStatus.TIMED_OUT: TestVerdict.ERROR,
            RunLifecycleStatus.CANCELLED: TestVerdict.CANCELLED,
            RunLifecycleStatus.SIMULATED: TestVerdict.SIMULATED,
        }
    )
)


def validate_status_and_verdict(
    status: RunLifecycleStatus,
    verdict: TestVerdict | None,
    execution_mode: ExecutionMode,
) -> None:
    """Enforces strict separation and consistency between lifecycle status, verdict, and mode."""
    if execution_mode is ExecutionMode.SIMULATED:
        if status is RunLifecycleStatus.PASSED:
            raise DomainValidationError(
                "status",
                "simulated execution mode must never reach terminal status PASSED",
            )
        if verdict is TestVerdict.PASS:
            raise DomainValidationError(
                "verdict",
                "simulated execution mode must never yield verdict PASS",
            )
    elif execution_mode is ExecutionMode.SANDBOX:
        if status is RunLifecycleStatus.SIMULATED:
            raise DomainValidationError(
                "status",
                "real sandbox execution mode cannot use terminal status SIMULATED",
            )
        if verdict is TestVerdict.SIMULATED:
            raise DomainValidationError(
                "verdict",
                "real sandbox execution mode cannot yield verdict SIMULATED",
            )

    if status.is_active:
        if verdict is not None:
            raise DomainValidationError(
                "verdict",
                f"active lifecycle status '{status.value}' cannot carry a final verdict '{verdict.value}'",
            )
        return

    if verdict is None:
        raise DomainValidationError(
            "verdict",
            f"terminal lifecycle status '{status.value}' requires a final verdict",
        )

    expected = EXPECTED_VERDICT_BY_TERMINAL_STATUS[status]
    if verdict is not expected:
        raise DomainValidationError(
            "verdict",
            f"terminal status '{status.value}' requires verdict '{expected.value}', got '{verdict.value}'",
        )


def evaluate_assertion_verdict(
    results: Sequence[AssertionResult],
    *,
    execution_mode: ExecutionMode,
) -> TestVerdict:
    """Computes the final application verdict from assertion outcomes (`R-07` safe).

    - Simulated runs ALWAYS yield `TestVerdict.SIMULATED` (never `PASS`).
    - Empty assertion sets yield `TestVerdict.ERROR` (never `PASS`).
    - Any required `SKIPPED`, `ERROR`, or `BLOCKED` assertion prevents `PASS`.
    - Optional assertion failures (`required=False`) do not fail the application verdict.
    """
    if execution_mode is ExecutionMode.SIMULATED:
        return TestVerdict.SIMULATED

    if not results:
        return TestVerdict.ERROR

    required_results = [item for item in results if item.required]
    if not required_results:
        return TestVerdict.ERROR

    required_statuses = {item.status for item in required_results}
    if AssertionStatus.ERROR in required_statuses or AssertionStatus.SKIPPED in required_statuses:
        return TestVerdict.ERROR
    if AssertionStatus.BLOCKED in required_statuses:
        return TestVerdict.BLOCKED
    if AssertionStatus.FAIL in required_statuses:
        return TestVerdict.FAIL
    if required_statuses == {AssertionStatus.PASS}:
        return TestVerdict.PASS

    return TestVerdict.ERROR
