"""File assertion adapter evaluating confined staging evidence (UP-016).

Evaluates the four v1 file assertion types:
- `file_exists`
- `file_not_exists`
- `file_sha256_equals`
- `file_size_within`

Important architectural limitation:
Path resolution via `resolve_confined_path()` performs filesystem checks before opening or
stat'ing a target and does NOT establish a race-free, handle-based guarantee against concurrent
path replacement (TOCTOU). This adapter must ONLY run against a host-controlled, quiescent
staging root after guest execution and writes have stopped. Future live guest-output
collection (UP-024 staging manager / UP-028 artifact collector) must enforce quiescence and
handle-based safety where required.
"""

from __future__ import annotations

import hashlib
import io
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from upgradeproof.assertions.base import (
    BlockedPathError,
    StagingEvaluationError,
    UnsupportedAssertionTypeError,
    format_safe_os_error,
    make_assertion_result,
    resolve_confined_assertion_path,
    sanitize_assertion_message,
)
from upgradeproof.contracts.models import AssertionType
from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.models import (
    AssertionResult,
    normalize_sha256,
    validate_identifier,
    validate_strict_bool,
    validate_strict_int,
)
from upgradeproof.domain.statuses import AssertionStatus
from upgradeproof.planning.planner import PlannedAssertion
from upgradeproof.security.paths import (
    PathValidationError,
    is_reparse_or_symlink,
    validate_relative_path,
)

DEFAULT_HASH_CHUNK_SIZE: int = 65_536  # 64 KiB bounded streaming buffer

FILE_ASSERTION_TYPES: frozenset[AssertionType] = frozenset(
    {
        AssertionType.FILE_EXISTS,
        AssertionType.FILE_NOT_EXISTS,
        AssertionType.FILE_SHA256_EQUALS,
        AssertionType.FILE_SIZE_WITHIN,
    }
)


class FileObjectKind(StrEnum):
    """Observed filesystem object category for a confined target path."""

    MISSING = "missing"
    REGULAR_FILE = "file"
    DIRECTORY = "directory"
    SPECIAL = "special"


class FileInspectionError(Exception):
    """Raised when an unexpected I/O or stat failure prevents safe file inspection."""

    def __init__(self, reason: str, *, error_type: str = "OSError") -> None:
        self.reason = reason
        self.error_type = error_type
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class FileInspection:
    """Host-path-free filesystem inspection snapshot for a confined relative target."""

    relative_path: str
    kind: FileObjectKind
    size_bytes: int | None = None
    sha256: str | None = None
    detail: str | None = None


def _classify_special_mode(mode: int) -> str:
    if stat.S_ISFIFO(mode):
        return "fifo"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISCHR(mode):
        return "character_device"
    if stat.S_ISBLK(mode):
        return "block_device"
    return "special"


def _stream_file_sha256(
    resolved: Path,
    lstat_result: os.stat_result,
    *,
    chunk_size: int,
) -> tuple[str, int]:
    """Reads `resolved` in fixed-size binary chunks and computes `sha256:<lowercase-hex>`."""
    hasher = hashlib.sha256()
    bytes_read = 0
    with resolved.open("rb") as handle:
        try:
            fd = handle.fileno()
        except (AttributeError, io.UnsupportedOperation):
            fd = None

        if fd is not None:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise FileInspectionError(
                    "target ceased to be a regular file during evaluation",
                    error_type="UnexpectedFileTypeChange",
                )
            st_ino = getattr(lstat_result, "st_ino", 0)
            st_dev = getattr(lstat_result, "st_dev", 0)
            if st_ino and fst.st_ino and (fst.st_dev, fst.st_ino) != (st_dev, st_ino):
                raise FileInspectionError(
                    "target file identity changed during evaluation",
                    error_type="ConcurrentPathModification",
                )

        while chunk := handle.read(chunk_size):
            bytes_read += len(chunk)
            hasher.update(chunk)

    return f"sha256:{hasher.hexdigest()}", bytes_read


def inspect_confined_file(
    staging_root: Path | str,
    raw_path: str,
    *,
    compute_sha256: bool = False,
    chunk_size: int = DEFAULT_HASH_CHUNK_SIZE,
) -> FileInspection:
    """Inspects a confined relative target under a quiescent `staging_root` without modifying it.

    Never follows symlinks, NTFS junctions, or reparse points, and never returns host paths.
    """
    validate_strict_bool(compute_sha256, field="compute_sha256")
    validate_strict_int(chunk_size, field="chunk_size", minimum=1)

    safe, resolved = resolve_confined_assertion_path(staging_root, raw_path)

    try:
        st = os.lstat(resolved)
    except (FileNotFoundError, NotADirectoryError):
        return FileInspection(
            relative_path=safe.normalized_posix,
            kind=FileObjectKind.MISSING,
        )
    except OSError as exc:
        raise FileInspectionError(
            format_safe_os_error(exc),
            error_type=type(exc).__name__,
        ) from exc

    if is_reparse_or_symlink(resolved):
        raise BlockedPathError(
            "symlink or reparse point detected at target path",
            reason_code="SYMLINK_OR_REPARSE_POINT",
        )

    if stat.S_ISDIR(st.st_mode):
        return FileInspection(
            relative_path=safe.normalized_posix,
            kind=FileObjectKind.DIRECTORY,
        )

    if not stat.S_ISREG(st.st_mode):
        return FileInspection(
            relative_path=safe.normalized_posix,
            kind=FileObjectKind.SPECIAL,
            detail=_classify_special_mode(st.st_mode),
        )

    size_bytes = int(st.st_size)
    if not compute_sha256:
        return FileInspection(
            relative_path=safe.normalized_posix,
            kind=FileObjectKind.REGULAR_FILE,
            size_bytes=size_bytes,
        )

    try:
        digest, streamed_size = _stream_file_sha256(resolved, st, chunk_size=chunk_size)
    except FileInspectionError:
        raise
    except OSError as exc:
        raise FileInspectionError(
            format_safe_os_error(exc),
            error_type=type(exc).__name__,
        ) from exc

    return FileInspection(
        relative_path=safe.normalized_posix,
        kind=FileObjectKind.REGULAR_FILE,
        size_bytes=streamed_size,
        sha256=digest,
    )


def _error_expected_placeholder(assertion_type: AssertionType, rel_path: str | None) -> dict[str, Any]:
    if assertion_type is AssertionType.FILE_EXISTS:
        return {"path": rel_path, "exists": True, "object_type": "file"}
    if assertion_type is AssertionType.FILE_NOT_EXISTS:
        return {"path": rel_path, "exists": False}
    if assertion_type is AssertionType.FILE_SHA256_EQUALS:
        return {"path": rel_path, "sha256": None}
    return {"path": rel_path, "min_bytes": None, "max_bytes": None}


def _blocked_expected_payload(assertion: PlannedAssertion) -> dict[str, Any]:
    # Never echo an unvalidated path string that could mirror a host path.
    payload: dict[str, Any] = {
        "path": "<rejected-unsafe-path>",
        "assertion_type": assertion.type.value,
    }
    if assertion.type is AssertionType.FILE_EXISTS:
        payload["exists"] = True
        payload["object_type"] = "file"
    elif assertion.type is AssertionType.FILE_NOT_EXISTS:
        payload["exists"] = False
    elif assertion.type is AssertionType.FILE_SHA256_EQUALS:
        raw_sha = assertion.params.get("expected_sha256")
        try:
            payload["sha256"] = normalize_sha256(raw_sha, field="expected_sha256")
        except DomainValidationError:
            payload["sha256"] = None
    elif assertion.type is AssertionType.FILE_SIZE_WITHIN:
        try:
            min_b = validate_strict_int(assertion.params.get("min_bytes"), field="min_bytes", minimum=0)
            max_b = validate_strict_int(assertion.params.get("max_bytes"), field="max_bytes", minimum=0)
            if min_b <= max_b:
                payload["min_bytes"] = min_b
                payload["max_bytes"] = max_b
        except DomainValidationError:
            pass
    return payload


def _non_regular_label(inspection: FileInspection) -> str:
    if inspection.kind is FileObjectKind.DIRECTORY:
        return "directory"
    return inspection.detail or "special"


def _make_blocked_result(
    *,
    run_id: str,
    assertion: PlannedAssertion,
    expected: dict[str, Any],
    reason_code: str,
    detail: str,
    message: str,
) -> AssertionResult:
    return make_assertion_result(
        run_id=run_id,
        assertion=assertion,
        status=AssertionStatus.BLOCKED,
        expected=expected,
        observed={
            "blocked": True,
            "reason_code": reason_code,
            "detail": sanitize_assertion_message(detail, max_length=256),
        },
        message=message,
    )


def _make_error_result(
    *,
    run_id: str,
    assertion: PlannedAssertion,
    expected: dict[str, Any],
    error_type: str,
    message: str,
) -> AssertionResult:
    return make_assertion_result(
        run_id=run_id,
        assertion=assertion,
        status=AssertionStatus.ERROR,
        expected=expected,
        observed={"error": True, "error_type": error_type},
        message=message,
    )


class FileAssertionAdapter:
    """Evaluates v1 file assertions against a quiescent staging root."""

    def __init__(self, *, hash_chunk_size: int = DEFAULT_HASH_CHUNK_SIZE) -> None:
        self._hash_chunk_size = validate_strict_int(
            hash_chunk_size,
            field="hash_chunk_size",
            minimum=1,
        )

    @property
    def supported_types(self) -> frozenset[AssertionType]:
        """Returns the file assertion types handled by this adapter."""
        return FILE_ASSERTION_TYPES

    def supports(self, assertion_type: AssertionType) -> bool:
        """Returns True when `assertion_type` is one of the v1 file assertion types."""
        return assertion_type in FILE_ASSERTION_TYPES

    def evaluate(
        self,
        assertion: PlannedAssertion,
        staging_root: Path | str,
        run_id: str,
    ) -> AssertionResult:
        """Evaluates one planned file assertion against `staging_root`."""
        if not isinstance(assertion, PlannedAssertion):
            raise TypeError(f"expected PlannedAssertion, got {type(assertion).__name__}")
        if assertion.type not in FILE_ASSERTION_TYPES:
            raise UnsupportedAssertionTypeError(
                assertion.type,
                supported_types=FILE_ASSERTION_TYPES,
            )

        clean_run_id = validate_identifier(run_id, field="run_id")
        clean_assertion_id = validate_identifier(assertion.id, field="assertion_id")
        validate_strict_bool(assertion.required, field="required")

        if not isinstance(assertion.params, Mapping):
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(assertion.type, None),
                error_type="InvalidParameters",
                message=f"Assertion '{clean_assertion_id}' parameters must be a mapping.",
            )

        raw_path = assertion.params.get("path")
        if "path" not in assertion.params or not isinstance(raw_path, str):
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(assertion.type, None),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' ({assertion.type.value}) "
                    "requires a string 'path' parameter."
                ),
            )

        try:
            safe_path = validate_relative_path(raw_path)
        except PathValidationError as exc:
            return _make_blocked_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_blocked_expected_payload(assertion),
                reason_code="UNSAFE_PATH",
                detail=exc.reason,
                message=(
                    f"Blocked assertion '{clean_assertion_id}' ({assertion.type.value}): "
                    f"target path rejected ({exc.reason})."
                ),
            )

        rel_path = safe_path.normalized_posix
        expected_sha256: str | None = None
        min_bytes: int | None = None
        max_bytes: int | None = None

        if assertion.type is AssertionType.FILE_EXISTS:
            expected: dict[str, Any] = {
                "path": rel_path,
                "exists": True,
                "object_type": "file",
            }
        elif assertion.type is AssertionType.FILE_NOT_EXISTS:
            expected = {"path": rel_path, "exists": False}
        elif assertion.type is AssertionType.FILE_SHA256_EQUALS:
            if "expected_sha256" not in assertion.params:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(assertion.type, rel_path),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' requires 'expected_sha256' parameter."
                    ),
                )
            try:
                expected_sha256 = normalize_sha256(
                    assertion.params["expected_sha256"],
                    field="expected_sha256",
                )
            except DomainValidationError as exc:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(assertion.type, rel_path),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' has invalid 'expected_sha256': "
                        f"{exc.reason}."
                    ),
                )
            expected = {"path": rel_path, "sha256": expected_sha256}
        else:
            if "min_bytes" not in assertion.params or "max_bytes" not in assertion.params:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(assertion.type, rel_path),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' requires 'min_bytes' and 'max_bytes'."
                    ),
                )
            try:
                min_bytes = validate_strict_int(
                    assertion.params["min_bytes"],
                    field="min_bytes",
                    minimum=0,
                )
                max_bytes = validate_strict_int(
                    assertion.params["max_bytes"],
                    field="max_bytes",
                    minimum=0,
                )
                if min_bytes > max_bytes:
                    raise DomainValidationError(
                        "min_bytes",
                        f"min_bytes ({min_bytes}) must be <= max_bytes ({max_bytes})",
                    )
            except DomainValidationError as exc:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(assertion.type, rel_path),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' has invalid size bounds: {exc.reason}."
                    ),
                )
            expected = {
                "path": rel_path,
                "min_bytes": min_bytes,
                "max_bytes": max_bytes,
            }

        try:
            inspection = inspect_confined_file(
                staging_root,
                rel_path,
                compute_sha256=(assertion.type is AssertionType.FILE_SHA256_EQUALS),
                chunk_size=self._hash_chunk_size,
            )
        except BlockedPathError as exc:
            return _make_blocked_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=expected,
                reason_code=exc.reason_code,
                detail=exc.reason,
                message=(
                    f"Blocked assertion '{clean_assertion_id}' for '{rel_path}': "
                    f"{exc.reason}."
                ),
            )
        except (StagingEvaluationError, FileInspectionError) as exc:
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=expected,
                error_type=exc.error_type,
                message=(
                    f"Error evaluating assertion '{clean_assertion_id}' for '{rel_path}': "
                    f"{exc.reason}."
                ),
            )

        return self._build_outcome_result(
            run_id=clean_run_id,
            assertion=assertion,
            expected=expected,
            inspection=inspection,
            expected_sha256=expected_sha256,
            min_bytes=min_bytes,
            max_bytes=max_bytes,
        )

    def _build_outcome_result(
        self,
        *,
        run_id: str,
        assertion: PlannedAssertion,
        expected: dict[str, Any],
        inspection: FileInspection,
        expected_sha256: str | None,
        min_bytes: int | None,
        max_bytes: int | None,
    ) -> AssertionResult:
        rel_path = inspection.relative_path

        if assertion.type is AssertionType.FILE_EXISTS:
            if inspection.kind is FileObjectKind.REGULAR_FILE:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.PASS,
                    expected=expected,
                    observed={
                        "path": rel_path,
                        "exists": True,
                        "object_type": "file",
                        "size_bytes": inspection.size_bytes,
                    },
                    message=f"Regular file '{rel_path}' exists ({inspection.size_bytes} bytes).",
                )
            if inspection.kind is FileObjectKind.MISSING:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.FAIL,
                    expected=expected,
                    observed={"path": rel_path, "exists": False, "object_type": None},
                    message=f"Expected regular file '{rel_path}' does not exist.",
                )
            obj_label = _non_regular_label(inspection)
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={"path": rel_path, "exists": True, "object_type": obj_label},
                message=f"Expected regular file '{rel_path}', but found {obj_label}.",
            )

        if assertion.type is AssertionType.FILE_NOT_EXISTS:
            if inspection.kind is FileObjectKind.MISSING:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.PASS,
                    expected=expected,
                    observed={"path": rel_path, "exists": False, "object_type": None},
                    message=f"Path '{rel_path}' is absent as expected.",
                )
            if inspection.kind is FileObjectKind.REGULAR_FILE:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.FAIL,
                    expected=expected,
                    observed={
                        "path": rel_path,
                        "exists": True,
                        "object_type": "file",
                        "size_bytes": inspection.size_bytes,
                    },
                    message=f"Expected path '{rel_path}' to be absent, but found regular file.",
                )
            obj_label = _non_regular_label(inspection)
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={"path": rel_path, "exists": True, "object_type": obj_label},
                message=f"Expected path '{rel_path}' to be absent, but found {obj_label}.",
            )

        if assertion.type is AssertionType.FILE_SHA256_EQUALS:
            assert expected_sha256 is not None
            if inspection.kind is FileObjectKind.MISSING:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.FAIL,
                    expected=expected,
                    observed={
                        "path": rel_path,
                        "exists": False,
                        "object_type": None,
                        "sha256": None,
                    },
                    message=f"Expected file '{rel_path}' for SHA-256 check does not exist.",
                )
            if inspection.kind is not FileObjectKind.REGULAR_FILE:
                obj_label = _non_regular_label(inspection)
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.FAIL,
                    expected=expected,
                    observed={
                        "path": rel_path,
                        "exists": True,
                        "object_type": obj_label,
                        "sha256": None,
                    },
                    message=f"Expected regular file '{rel_path}' for SHA-256 check, but found {obj_label}.",
                )
            observed_sha = inspection.sha256
            if observed_sha is None:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.ERROR,
                    expected=expected,
                    observed={"error": True, "error_type": "MissingDigest"},
                    message=f"Evaluator failed to compute SHA-256 digest for '{rel_path}'.",
                )
            observed_payload = {
                "path": rel_path,
                "exists": True,
                "object_type": "file",
                "sha256": observed_sha,
                "size_bytes": inspection.size_bytes,
            }
            if observed_sha == expected_sha256:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.PASS,
                    expected=expected,
                    observed=observed_payload,
                    message=f"File '{rel_path}' SHA-256 matches {expected_sha256}.",
                )
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed=observed_payload,
                message=(
                    f"File '{rel_path}' SHA-256 mismatch: expected {expected_sha256}, "
                    f"observed {observed_sha}."
                ),
            )

        assert assertion.type is AssertionType.FILE_SIZE_WITHIN
        assert min_bytes is not None and max_bytes is not None
        if inspection.kind is FileObjectKind.MISSING:
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "path": rel_path,
                    "exists": False,
                    "object_type": None,
                    "size_bytes": None,
                },
                message=f"Expected file '{rel_path}' for size check does not exist.",
            )
        if inspection.kind is not FileObjectKind.REGULAR_FILE:
            obj_label = _non_regular_label(inspection)
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "path": rel_path,
                    "exists": True,
                    "object_type": obj_label,
                    "size_bytes": None,
                },
                message=f"Expected regular file '{rel_path}' for size check, but found {obj_label}.",
            )
        observed_size = inspection.size_bytes
        if observed_size is None:
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.ERROR,
                expected=expected,
                observed={"error": True, "error_type": "MissingSize"},
                message=f"Evaluator failed to determine byte size for '{rel_path}'.",
            )
        observed_size_payload = {
            "path": rel_path,
            "exists": True,
            "object_type": "file",
            "size_bytes": observed_size,
        }
        if min_bytes <= observed_size <= max_bytes:
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.PASS,
                expected=expected,
                observed=observed_size_payload,
                message=(
                    f"File '{rel_path}' size {observed_size} bytes is within "
                    f"[{min_bytes}, {max_bytes}]."
                ),
            )
        return make_assertion_result(
            run_id=run_id,
            assertion=assertion,
            status=AssertionStatus.FAIL,
            expected=expected,
            observed=observed_size_payload,
            message=(
                f"File '{rel_path}' size {observed_size} bytes is outside "
                f"[{min_bytes}, {max_bytes}]."
            ),
        )


_DEFAULT_FILE_ADAPTER = FileAssertionAdapter()


def evaluate_file_assertion(
    assertion: PlannedAssertion,
    staging_root: Path | str,
    run_id: str,
) -> AssertionResult:
    """Evaluates a planned file assertion against a quiescent staging root."""
    return _DEFAULT_FILE_ADAPTER.evaluate(assertion, staging_root, run_id)
