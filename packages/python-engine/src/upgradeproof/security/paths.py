"""Safe relative-path validation and root-confinement enforcement (UP-012)."""

from __future__ import annotations

import os
import stat
from pathlib import Path, PurePosixPath
from dataclasses import dataclass

MAX_RELATIVE_PATH_LENGTH: int = 260

_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_WINDOWS_INVALID_CHARS: frozenset[str] = frozenset('<>"|?*')
_FILE_ATTRIBUTE_REPARSE_POINT: int = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


class PathValidationError(ValueError):
    """Raised when a relative path fails lexical safety or root-confinement checks."""

    code: str = "UNSAFE_PATH"

    def __init__(self, path: str, reason: str) -> None:
        self.path = path
        self.reason = reason
        super().__init__(f"unsafe path {path!r}: {reason}")


@dataclass(frozen=True, slots=True)
class SafeRelativePath:
    """Validated canonical POSIX-normalized relative path inside a staging/project root."""

    normalized_posix: str
    segments: tuple[str, ...]

    def as_pure_posix(self) -> PurePosixPath:
        return PurePosixPath(self.normalized_posix)

    def join_under(self, root: Path) -> Path:
        return root.joinpath(*self.segments)


def _check_reserved_windows_device(segment: str, raw: str) -> None:
    stem = segment.split(".", 1)[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise PathValidationError(
            raw,
            f"segment {segment!r} uses reserved Windows device name {stem!r}",
        )


def validate_relative_path(
    raw: str,
    *,
    max_length: int = MAX_RELATIVE_PATH_LENGTH,
) -> SafeRelativePath:
    """Validates a relative path lexically against traversal, UNC, NT device, ADS, and OS hazards.

    Note: Lexical validation is necessary but NOT sufficient on disk. Any path resolved against
    a filesystem root MUST also pass `resolve_confined_path(...)` to detect symlinks, NTFS
    junctions, and reparse-point escapes.
    """
    if not isinstance(raw, str):
        raise PathValidationError(repr(raw), "path must be a string")
    if not raw or not raw.strip():
        raise PathValidationError(raw, "path must not be empty or whitespace-only")
    if len(raw) > max_length:
        raise PathValidationError(
            raw, f"path length {len(raw)} exceeds maximum {max_length}"
        )
    if raw != raw.strip():
        raise PathValidationError(raw, "path must not have leading or trailing whitespace")

    for ch in raw:
        code = ord(ch)
        if code < 32 or code == 127:
            raise PathValidationError(raw, f"path contains control character (0x{code:02x})")
        if ch in _WINDOWS_INVALID_CHARS:
            raise PathValidationError(raw, f"path contains disallowed character {ch!r}")

    if raw.startswith(("/", "\\")):
        raise PathValidationError(
            raw, "absolute, root-relative, UNC, and NT device paths are forbidden"
        )
    if ":" in raw:
        raise PathValidationError(
            raw, "drive prefixes and NTFS alternate data stream (:) syntax are forbidden"
        )

    parts = raw.replace("\\", "/").split("/")
    cleaned_segments: list[str] = []
    for seg in parts:
        if seg == "":
            raise PathValidationError(raw, "path must not contain empty segments or trailing slashes")
        if seg == "." or seg == "..":
            raise PathValidationError(raw, f"unsafe path segment {seg!r} is forbidden")
        if seg[-1].isspace() or seg.endswith("."):
            raise PathValidationError(
                raw, f"segment {seg!r} must not end with whitespace or a dot"
            )
        _check_reserved_windows_device(seg, raw)
        cleaned_segments.append(seg)

    return SafeRelativePath(
        normalized_posix="/".join(cleaned_segments),
        segments=tuple(cleaned_segments),
    )


def is_reparse_or_symlink(path: Path) -> bool:
    """Returns True if `path` is a symlink, Windows NTFS junction, or reparse point."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False

    if stat.S_ISLNK(st.st_mode):
        return True

    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction) and is_junction():
        return True

    if os.name == "nt":
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
            return True

    return False


def _ensure_confined(root_real: Path, candidate_real: Path, raw_rel_path: str) -> None:
    norm_root = os.path.normcase(str(root_real))
    norm_cand = os.path.normcase(str(candidate_real))
    if norm_cand == norm_root:
        raise PathValidationError(raw_rel_path, "resolved path must be strictly inside root")
    try:
        common = os.path.commonpath([norm_root, norm_cand])
    except ValueError as exc:
        raise PathValidationError(raw_rel_path, "resolved path resides on a different drive") from exc

    if common != norm_root or not candidate_real.is_relative_to(root_real):
        raise PathValidationError(raw_rel_path, "resolved path escapes permitted root")


def resolve_confined_path(
    root: Path | str,
    raw_rel_path: str,
    *,
    require_exists: bool = False,
    allow_root_symlink: bool = False,
) -> Path:
    """Validates `raw_rel_path`, checks every segment for symlinks/reparse points, and confines to `root`.

    Raises `PathValidationError` if lexical checks fail, if any existing component along the path
    (including `root` itself unless `allow_root_symlink=True`) is a symlink/junction/reparse point,
    or if canonical resolution escapes `root`.
    """
    safe = validate_relative_path(raw_rel_path)

    root_path = Path(root)
    try:
        root_lstat = os.lstat(root_path)
    except OSError as exc:
        raise PathValidationError(raw_rel_path, f"permitted root is inaccessible: {exc}") from exc

    if not allow_root_symlink and is_reparse_or_symlink(root_path):
        raise PathValidationError(raw_rel_path, "permitted root must not be a symlink or reparse point")
    if not stat.S_ISDIR(root_lstat.st_mode) and not root_path.is_dir():
        raise PathValidationError(raw_rel_path, "permitted root must be a directory")

    root_real = Path(os.path.realpath(root_path, strict=True))

    current = root_path
    missing_from_idx: int | None = None
    for idx, segment in enumerate(safe.segments):
        current = current / segment
        try:
            os.lstat(current)
        except FileNotFoundError:
            if require_exists:
                raise PathValidationError(
                    raw_rel_path, f"target path component {segment!r} does not exist"
                ) from None
            missing_from_idx = idx
            break

        if is_reparse_or_symlink(current):
            raise PathValidationError(
                raw_rel_path,
                f"symlink or reparse point detected at component {segment!r}",
            )

    if missing_from_idx is None:
        candidate_real = Path(os.path.realpath(current, strict=True))
    else:
        existing_parent = root_path.joinpath(*safe.segments[:missing_from_idx])
        existing_parent_real = Path(os.path.realpath(existing_parent, strict=True))
        if existing_parent_real != root_real:
            _ensure_confined(root_real, existing_parent_real, raw_rel_path)
        candidate_real = existing_parent_real.joinpath(*safe.segments[missing_from_idx:])

    _ensure_confined(root_real, candidate_real, raw_rel_path)
    return candidate_real
