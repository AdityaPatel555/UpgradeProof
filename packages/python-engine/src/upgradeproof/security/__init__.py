"""Security boundary helpers for path confinement and validation."""

from upgradeproof.security.paths import (
    MAX_RELATIVE_PATH_LENGTH,
    PathValidationError,
    SafeRelativePath,
    is_reparse_or_symlink,
    resolve_confined_path,
    validate_relative_path,
)

__all__ = [
    "MAX_RELATIVE_PATH_LENGTH",
    "PathValidationError",
    "SafeRelativePath",
    "is_reparse_or_symlink",
    "resolve_confined_path",
    "validate_relative_path",
]
