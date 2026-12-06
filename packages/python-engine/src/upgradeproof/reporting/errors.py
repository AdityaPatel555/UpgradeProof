"""Structured error hierarchy for UpgradeProof canonical JSON report export (UP-020)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


def sanitize_report_error_text(text: str, *, max_length: int = 256) -> str:
    """Strips control characters and bounds error text without altering safe identifiers."""
    cleaned_chars = [
        " " if (ord(ch) < 32 or ord(ch) == 127) else ch
        for ch in text
    ]
    normalized = " ".join("".join(cleaned_chars).split())
    if not normalized:
        return "Unspecified reporting error."
    if len(normalized) <= max_length:
        return normalized
    if max_length <= 3:
        return normalized[:max_length]
    truncated = normalized[: max_length - 3].rstrip()
    return f"{truncated}..." if truncated else normalized[:max_length]


@dataclass(frozen=True, slots=True)
class ReportExportIssue:
    """Single actionable report export issue tied to a JSONPath-style location."""

    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


class ReportExportError(ValueError):
    """Base exception for canonical JSON report export failures."""

    def __init__(
        self,
        code: str,
        message: str,
        issues: tuple[ReportExportIssue, ...] | list[ReportExportIssue] = (),
    ) -> None:
        self.code = code
        self.message = sanitize_report_error_text(message, max_length=512)
        self.issues = tuple(issues)
        detail = "; ".join(f"{issue.path}: {issue.reason}" for issue in self.issues)
        super().__init__(f"{self.message} ({detail})" if detail else self.message)

    def to_error_dict(self) -> dict[str, Any]:
        """Serializes the export failure into the IPC error detail envelope."""
        return {
            "code": self.code,
            "message": self.message,
            "details": [issue.to_dict() for issue in self.issues],
        }


class ReportConfigurationError(ReportExportError):
    """Raised when exporter configuration, engine version, or schema settings are invalid."""


class ReportSchemaError(ReportExportError):
    """Raised when loading, parsing, or validating the report JSON Schema fails."""


class ReportRelationshipError(ReportExportError):
    """Raised when domain models or evidence references do not belong to the same coherent run."""


class ReportValidationError(ReportExportError):
    """Raised when report content violates domain, safety, or consistency invariants."""


class ReportSchemaValidationError(ReportValidationError):
    """Raised when the generated report document fails JSON Schema v1 conformance."""


class ReportSerializationError(ReportExportError):
    """Raised when deterministic JSON serialization rejects non-JSON or non-finite values."""
