"""Assertion evaluation adapters and shared result/confinement primitives."""

from upgradeproof.assertions.base import (
    MAX_ASSERTION_MESSAGE_LENGTH,
    AssertionAdapter,
    BlockedPathError,
    StagingEvaluationError,
    UnsupportedAssertionTypeError,
    build_assertion_result_id,
    format_safe_os_error,
    make_assertion_result,
    resolve_confined_assertion_path,
    sanitize_assertion_message,
    validate_staging_root,
)
from upgradeproof.assertions.files import (
    DEFAULT_HASH_CHUNK_SIZE,
    FILE_ASSERTION_TYPES,
    FileAssertionAdapter,
    FileInspection,
    FileInspectionError,
    FileObjectKind,
    evaluate_file_assertion,
    inspect_confined_file,
)

__all__ = [
    "AssertionAdapter",
    "BlockedPathError",
    "DEFAULT_HASH_CHUNK_SIZE",
    "FILE_ASSERTION_TYPES",
    "FileAssertionAdapter",
    "FileInspection",
    "FileInspectionError",
    "FileObjectKind",
    "MAX_ASSERTION_MESSAGE_LENGTH",
    "StagingEvaluationError",
    "UnsupportedAssertionTypeError",
    "build_assertion_result_id",
    "evaluate_file_assertion",
    "format_safe_os_error",
    "inspect_confined_file",
    "make_assertion_result",
    "resolve_confined_assertion_path",
    "sanitize_assertion_message",
    "validate_staging_root",
]
