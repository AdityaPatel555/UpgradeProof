"""Structured validation errors for UpgradeProof contracts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ContractIssue:
    """Single structured validation error tied to a JSONPath-style field location."""

    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


class ContractValidationError(ValueError):
    """Raised when loading or validating an UpgradeProof contract fails."""

    def __init__(
        self,
        code: str,
        message: str,
        issues: tuple[ContractIssue, ...] | list[ContractIssue],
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
