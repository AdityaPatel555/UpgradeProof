"""Structured validation errors for UpgradeProof domain entities and invariants."""

from __future__ import annotations

from typing import Any


class DomainValidationError(ValueError):
    """Raised when a domain entity, identifier, status, or relationship invariant fails."""

    def __init__(
        self,
        field: str,
        reason: str,
        *,
        code: str = "DOMAIN_VALIDATION_ERROR",
    ) -> None:
        self.code = code
        self.field = field
        self.reason = reason
        super().__init__(f"{field}: {reason}")

    def to_error_dict(self) -> dict[str, Any]:
        """Serializes the domain error into the IPC error detail envelope."""
        return {
            "code": self.code,
            "message": f"Domain validation failed for '{self.field}'.",
            "details": [{"path": self.field, "reason": self.reason}],
        }
