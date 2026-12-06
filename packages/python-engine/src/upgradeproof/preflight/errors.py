"""Structured validation errors for UpgradeProof host preflight models (UP-022)."""

from __future__ import annotations

from typing import Any

from upgradeproof.domain.errors import DomainValidationError


class PreflightValidationError(DomainValidationError):
    """Raised when preflight capability records, aggregation rules, or payloads fail validation."""

    def __init__(
        self,
        field: str,
        reason: str,
        *,
        code: str = "PREFLIGHT_VALIDATION_ERROR",
    ) -> None:
        super().__init__(field, reason, code=code)

    def to_error_dict(self) -> dict[str, Any]:
        """Serializes the preflight validation error into the IPC error detail envelope."""
        return {
            "code": self.code,
            "message": f"Preflight validation failed for '{self.field}'.",
            "details": [{"path": self.field, "reason": self.reason}],
        }
