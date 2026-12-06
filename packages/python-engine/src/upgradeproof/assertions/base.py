"""Shared assertion adapter primitives, result builders, and confined staging helpers (UP-016).

This module provides a focused, minimal foundation shared by the UP-016 file
assertion adapter and upcoming UP-017 JSON assertion adapters without
introducing a premature plugin framework.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from upgradeproof.contracts.models import AssertionType
from upgradeproof.domain.models import (
    AssertionResult,
    validate_identifier,
    validate_strict_bool,
)
from upgradeproof.domain.statuses import AssertionStatus
from upgradeproof.planning.planner import PlannedAssertion
from upgradeproof.security.paths import (
    PathValidationError,
    SafeRelativePath,
    is_reparse_or_symlink,
    resolve_confined_path,
    validate_relative_path,
)

MAX_ASSERTION_MESSAGE_LENGTH: int = 2048


class UnsupportedAssertionTypeError(ValueError):
    """Raised explicitly when an adapter receives an unsupported assertion type."""

    def __init__(
        self,
        assertion_type: Any,
        *,
        supported_types: Iterable[AssertionType] = (),
    ) -> None:
        self.assertion_type = assertion_type
        self.supported_types = tuple(
            sorted(supported_types, key=lambda item: item.value)
        )
        type_label = (
            assertion_type.value
            if isinstance(assertion_type, AssertionType)
            else repr(assertion_type)
        )
        supported_label = ", ".join(item.value for item in self.supported_types)
        message = f"unsupported assertion type {type_label!r}"
        if supported_label:
            message += f"; supported types: {supported_label}"
        super().__init__(message)


class BlockedPathError(ValueError):
    """Raised when path safety checks or filesystem policy prevent safe evaluation."""

    def __init__(
        self,
        reason: str,
        *,
        reason_code: str = "UNSAFE_PATH",
    ) -> None:
        self.reason = sanitize_assertion_message(reason, max_length=512)
        self.reason_code = reason_code
        super().__init__(self.reason)


class StagingEvaluationError(Exception):
    """Raised when staging root or OS-level evaluation prerequisites fail unexpectedly."""

    def __init__(self, reason: str, *, error_type: str = "EvaluationError") -> None:
        self.reason = sanitize_assertion_message(reason, max_length=512)
        self.error_type = error_type
        super().__init__(self.reason)


@runtime_checkable
class AssertionAdapter(Protocol):
    """Structural interface shared by file (UP-016) and JSON (UP-017) assertion adapters."""

    @property
    def supported_types(self) -> frozenset[AssertionType]:
        """Returns the exact set of assertion types handled by this adapter."""
        ...

    def supports(self, assertion_type: AssertionType) -> bool:
        """Returns True if this adapter evaluates `assertion_type`."""
        ...

    def evaluate(
        self,
        assertion: PlannedAssertion,
        staging_root: Path | str,
        run_id: str,
    ) -> AssertionResult:
        """Evaluates `assertion` against `staging_root` and returns an `AssertionResult`."""
        ...


def sanitize_assertion_message(
    text: str,
    *,
    max_length: int = MAX_ASSERTION_MESSAGE_LENGTH,
) -> str:
    """Strips control characters and bounds message length to satisfy `AssertionResult` invariants."""
    cleaned_chars = [
        " " if (ord(ch) < 32 or ord(ch) == 127) else ch
        for ch in text
    ]
    normalized = " ".join("".join(cleaned_chars).split())
    if not normalized:
        normalized = "Assertion evaluation completed."
    if len(normalized) <= max_length:
        return normalized
    if max_length <= 3:
        return normalized[:max_length]
    truncated = normalized[: max_length - 3].rstrip()
    if not truncated:
        return normalized[:max_length]
    return f"{truncated}..."


def format_safe_os_error(exc: OSError) -> str:
    """Formats an `OSError` concisely without leaking `exc.filename` or host paths."""
    exc_name = type(exc).__name__
    strerror = exc.strerror
    if isinstance(strerror, str):
        cleaned = sanitize_assertion_message(strerror, max_length=256)
        # Guard against OS/locale messages containing path separators or drive markers.
        if cleaned and "/" not in cleaned and "\\" not in cleaned and ":" not in cleaned:
            return f"{exc_name}: {cleaned}"
    if exc.errno is not None:
        return f"{exc_name} (errno {exc.errno})"
    return exc_name


def build_assertion_result_id(run_id: str, assertion_id: str) -> str:
    """Builds a deterministic, <=64-char `AssertionResult` ID scoped to `(run_id, assertion_id)`."""
    clean_run_id = validate_identifier(run_id, field="run_id")
    clean_assertion_id = validate_identifier(assertion_id, field="assertion_id")
    digest = hashlib.sha256(
        json.dumps([clean_run_id, clean_assertion_id]).encode("utf-8")
    ).hexdigest()[:16]
    slug = re.sub(r"[^A-Za-z0-9_-]+", "_", clean_assertion_id).strip("_-")[:32]
    candidate = f"asr_{slug}_{digest}" if slug else f"asr_{digest}"
    return validate_identifier(candidate, field="id")


def make_assertion_result(
    *,
    run_id: str,
    assertion: PlannedAssertion,
    status: AssertionStatus,
    expected: Any,
    observed: Any,
    message: str,
    evidence_ids: Sequence[str] = (),
) -> AssertionResult:
    """Constructs a validated domain `AssertionResult` with deterministic ID and bounded message."""
    clean_run_id = validate_identifier(run_id, field="run_id")
    clean_assertion_id = validate_identifier(assertion.id, field="assertion_id")
    required = validate_strict_bool(assertion.required, field="required")
    result_id = build_assertion_result_id(clean_run_id, clean_assertion_id)
    bounded_message = sanitize_assertion_message(message)
    return AssertionResult(
        id=result_id,
        run_id=clean_run_id,
        assertion_id=clean_assertion_id,
        status=status,
        required=required,
        expected=expected,
        observed=observed,
        message=bounded_message,
        evidence_ids=tuple(evidence_ids),
    )


def _classify_path_validation_error(exc: PathValidationError) -> str:
    lowered = exc.reason.lower()
    if "symlink" in lowered or "reparse" in lowered:
        return "SYMLINK_OR_REPARSE_POINT"
    if "escapes" in lowered or "different drive" in lowered or "strictly inside" in lowered:
        return "ROOT_CONFINEMENT_VIOLATION"
    return "UNSAFE_PATH"


def _safe_path_validation_reason(exc: PathValidationError) -> str:
    reason = sanitize_assertion_message(exc.reason, max_length=256)
    if reason.lower().startswith("permitted root is inaccessible"):
        return "permitted staging root is inaccessible"
    return reason


def validate_staging_root(staging_root: Path | str) -> Path:
    """Validates that `staging_root` is an existing, non-symlink/non-reparse directory."""
    if isinstance(staging_root, bool) or not isinstance(staging_root, (str, os.PathLike)):
        raise StagingEvaluationError(
            "Staging root must be a filesystem path.",
            error_type="InvalidStagingRoot",
        )
    raw_fs = os.fspath(staging_root)
    if isinstance(raw_fs, bytes):
        raise StagingEvaluationError(
            "Staging root must be a string or PathLike[str].",
            error_type="InvalidStagingRoot",
        )
    if not raw_fs.strip() or "\x00" in raw_fs:
        raise StagingEvaluationError(
            "Staging root path must not be empty or contain null bytes.",
            error_type="InvalidStagingRoot",
        )

    root_path = Path(raw_fs)
    try:
        root_lstat = os.lstat(root_path)
    except FileNotFoundError as exc:
        raise StagingEvaluationError(
            "Staging root directory does not exist.",
            error_type="StagingRootNotFound",
        ) from exc
    except (OSError, ValueError) as exc:
        reason = (
            format_safe_os_error(exc)
            if isinstance(exc, OSError)
            else type(exc).__name__
        )
        raise StagingEvaluationError(
            f"Staging root is inaccessible ({reason}).",
            error_type=type(exc).__name__,
        ) from exc

    if is_reparse_or_symlink(root_path):
        raise BlockedPathError(
            "permitted staging root must not be a symlink or reparse point",
            reason_code="SYMLINK_OR_REPARSE_POINT",
        )
    if not stat.S_ISDIR(root_lstat.st_mode):
        raise StagingEvaluationError(
            "Staging root must be a directory.",
            error_type="NotADirectoryError",
        )

    return root_path


def resolve_confined_assertion_path(
    staging_root: Path | str,
    raw_path: str,
) -> tuple[SafeRelativePath, Path]:
    """Validates `raw_path` and resolves it safely inside a quiescent `staging_root`.

    Architectural note:
    `resolve_confined_path()` checks path components before returning a `Path` and does not
    guarantee race-free, handle-based immunity against concurrent path replacement. This
    helper assumes `staging_root` is host-controlled and quiescent (guest writes completed).
    """
    try:
        safe = validate_relative_path(raw_path)
    except PathValidationError as exc:
        raise BlockedPathError(
            _safe_path_validation_reason(exc),
            reason_code=_classify_path_validation_error(exc),
        ) from exc

    root_path = validate_staging_root(staging_root)

    try:
        resolved = resolve_confined_path(
            root_path,
            safe.normalized_posix,
            require_exists=False,
        )
        return safe, resolved
    except PathValidationError as exc:
        if exc.reason.lower().startswith("permitted root is inaccessible"):
            raise StagingEvaluationError(
                "Staging root became inaccessible during path resolution.",
                error_type="StagingRootInaccessible",
            ) from exc
        raise BlockedPathError(
            _safe_path_validation_reason(exc),
            reason_code=_classify_path_validation_error(exc),
        ) from exc
    except NotADirectoryError:
        # On POSIX, descending through an existing regular file raises ENOTDIR rather than
        # FileNotFoundError; prior segments were already lstat-checked for symlinks.
        try:
            root_real = Path(os.path.realpath(root_path, strict=True))
        except OSError as exc:
            raise StagingEvaluationError(
                f"Staging root became inaccessible ({format_safe_os_error(exc)}).",
                error_type=type(exc).__name__,
            ) from exc
        return safe, safe.join_under(root_real)
    except OSError as exc:
        raise StagingEvaluationError(
            f"Filesystem error during path resolution ({format_safe_os_error(exc)}).",
            error_type=type(exc).__name__,
        ) from exc
