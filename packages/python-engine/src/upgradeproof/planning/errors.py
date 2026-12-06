"""Structured planning errors for deterministic UpgradeProof run planning."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class PlanningIssue:
    """Single actionable planning or prerequisite validation failure."""

    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


class PlanningError(ValueError):
    """Raised when deterministic plan generation or prerequisite validation fails."""

    def __init__(
        self,
        code: str,
        message: str,
        issues: tuple[PlanningIssue, ...] | list[PlanningIssue],
    ) -> None:
        self.code = code
        self.message = message
        self.issues = tuple(issues)
        detail = "; ".join(f"{issue.path}: {issue.reason}" for issue in self.issues)
        super().__init__(f"{message} ({detail})" if detail else message)

    def to_error_dict(self) -> dict[str, Any]:
        """Serializes error into the IPC error envelope shape."""
        return {
            "code": self.code,
            "message": self.message,
            "details": [issue.to_dict() for issue in self.issues],
        }
