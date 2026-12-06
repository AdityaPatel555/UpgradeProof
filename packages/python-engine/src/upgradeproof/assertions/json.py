"""JSON assertion adapter evaluating confined staging JSON evidence (UP-017, UP-018).

Evaluates the four v1 JSON assertion types:
- `json_path_exists`
- `json_path_equals`
- `json_array_count_equals`
- `json_record_set_preserved`

Design & security boundaries:
- Reuses UP-016 path-confinement and result primitives (`resolve_confined_assertion_path`,
  `BlockedPathError`, `StagingEvaluationError`, `make_assertion_result`,
  `sanitize_assertion_message`, `format_safe_os_error`).
- Enforces `DEFAULT_MAX_JSON_BYTES` (4 MiB = 4,194,304 bytes) via `lstat` / `fstat` checks
  and bounded chunked binary reads before UTF-8 decoding or JSON parsing so oversized files
  are rejected as `BLOCKED` without unbounded memory allocation.
- Parses UTF-8 JSON strictly using Python's standard `json` module, rejecting invalid UTF-8,
  malformed JSON, non-standard constants (`NaN`, `Infinity`, `-Infinity`), non-finite float
  overflow (`1e1000`), excessive nesting, and duplicate object keys as `ERROR`.
- Evaluates only the restricted v1 JSONPath grammar (`$`, `.property`, `[integer]`, `[*]`)
  with a deterministic parser/evaluator (no `eval`, filters, or arbitrary expressions).

Important architectural limitation:
Path resolution via `resolve_confined_assertion_path()` performs filesystem checks before
opening a target and does NOT establish a race-free, handle-based guarantee against concurrent
path replacement (TOCTOU). This adapter must ONLY run against a host-controlled, quiescent
staging root after guest execution and writes have stopped.
"""

from __future__ import annotations

import io
import json
import math
import os
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from upgradeproof.assertions.base import (
    BlockedPathError,
    StagingEvaluationError,
    UnsupportedAssertionTypeError,
    format_safe_os_error,
    make_assertion_result,
    resolve_confined_assertion_path,
    sanitize_assertion_message,
)
from upgradeproof.assertions.files import FileObjectKind
from upgradeproof.contracts.models import AssertionType
from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.models import (
    AssertionResult,
    validate_identifier,
    validate_non_empty_text,
    validate_strict_bool,
    validate_strict_int,
)
from upgradeproof.domain.statuses import AssertionStatus
from upgradeproof.planning.planner import PlannedAssertion
from upgradeproof.security.paths import PathValidationError, is_reparse_or_symlink, validate_relative_path

DEFAULT_MAX_JSON_BYTES: int = 4_194_304  # 4 MiB conservative default input size cap
DEFAULT_JSON_READ_CHUNK_SIZE: int = 65_536  # 64 KiB bounded read buffer
MAX_JSON_PATH_LENGTH: int = 256  # Aligned with upgradeproof.contract.v1.schema.json
MAX_IDENTITY_KEY_LENGTH: int = 256  # Aligned with upgradeproof.contract.v1.schema.json
MAX_PRESERVE_FIELD_LENGTH: int = 256  # Aligned with upgradeproof.contract.v1.schema.json
MAX_RECORD_DIAGNOSTIC_EXAMPLES: int = 5
MAX_OBSERVED_PREVIEWS: int = 5
MAX_OBSERVED_COUNTS: int = 16
MAX_PREVIEW_CHARS: int = 160
MAX_PREVIEW_DEPTH: int = 2
MAX_PREVIEW_ITEMS: int = 4
MAX_PREVIEW_STRING_CHARS: int = 64

JSON_ASSERTION_TYPES: frozenset[AssertionType] = frozenset(
    {
        AssertionType.JSON_PATH_EXISTS,
        AssertionType.JSON_PATH_EQUALS,
        AssertionType.JSON_ARRAY_COUNT_EQUALS,
        AssertionType.JSON_RECORD_SET_PRESERVED,
    }
)

_PROPERTY_NAME_RE = re.compile(r"[A-Za-z0-9_-]+")
_INDEX_SEGMENT_RE = re.compile(r"\[([0-9]+)\]")

_SPECIAL_MODE_LABELS: tuple[tuple[Any, str], ...] = (
    (stat.S_ISFIFO, "fifo"),
    (stat.S_ISSOCK, "socket"),
    (stat.S_ISCHR, "character_device"),
    (stat.S_ISBLK, "block_device"),
)


class JsonPathError(ValueError):
    """Raised when a JSONPath expression violates the v1 contract grammar or bounds."""

    def __init__(self, reason: str, *, error_type: str = "InvalidJsonPath") -> None:
        self.reason = sanitize_assertion_message(reason, max_length=256)
        self.error_type = error_type
        super().__init__(self.reason)


class JsonInputError(Exception):
    """Raised when reading, decoding, or parsing a confined JSON input fails unexpectedly."""

    def __init__(self, reason: str, *, error_type: str = "OSError") -> None:
        self.reason = sanitize_assertion_message(reason, max_length=512)
        self.error_type = error_type
        super().__init__(self.reason)


class JsonParseError(JsonInputError):
    """Raised when a JSON payload fails strict UTF-8 decoding or strict JSON parsing."""


class JsonSizeLimitError(Exception):
    """Raised when a JSON input exceeds the configured maximum byte limit."""

    def __init__(self, *, observed_bytes: int, max_bytes: int) -> None:
        self.observed_bytes = observed_bytes
        self.max_bytes = max_bytes
        self.reason_code = "JSON_SIZE_LIMIT_EXCEEDED"
        self.reason = (
            f"JSON input size ({observed_bytes} bytes) exceeds configured limit "
            f"of {max_bytes} bytes"
        )
        super().__init__(self.reason)


@dataclass(frozen=True, slots=True)
class PropertySegment:
    """Object property access segment (`.property`)."""

    name: str


@dataclass(frozen=True, slots=True)
class IndexSegment:
    """Zero-based array index access segment (`[integer]`)."""

    index: int


@dataclass(frozen=True, slots=True)
class WildcardSegment:
    """Array wildcard selection segment (`[*]`)."""


JsonPathSegment = PropertySegment | IndexSegment | WildcardSegment


@dataclass(frozen=True, slots=True)
class ParsedJsonPath:
    """Validated, parsed v1 JSONPath AST."""

    raw: str
    segments: tuple[JsonPathSegment, ...]


@dataclass(frozen=True, slots=True)
class JsonPathMatch:
    """Single resolved JSONPath match paired with its concrete resolved path."""

    path: str
    value: Any


@dataclass(frozen=True, slots=True)
class JsonFileLoadResult:
    """Host-path-free outcome of reading and strictly parsing a confined JSON input."""

    relative_path: str
    kind: FileObjectKind
    size_bytes: int | None = None
    document: Any = None
    detail: str | None = None


def _classify_special_mode(mode: int) -> str:
    for predicate, label in _SPECIAL_MODE_LABELS:
        if predicate(mode):
            return label
    return "special"


def json_type_label(value: Any) -> str:
    """Returns the JSON type label (`null`, `boolean`, `integer`, `number`, `string`, `array`, `object`)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "array"
    if isinstance(value, Mapping):
        return "object"
    return type(value).__name__


def parse_json_path(raw_path: str) -> ParsedJsonPath:
    """Parses the restricted v1 JSONPath grammar (`$`, `.property`, `[integer]`, `[*]`).

    Raises `JsonPathError` if `raw_path` is not a string, exceeds `MAX_JSON_PATH_LENGTH`,
    or contains any syntax outside `^\\$(?:\\.[A-Za-z0-9_-]+|\\[[0-9]+\\]|\\[\\*\\])*$`.
    """
    if not isinstance(raw_path, str):
        raise JsonPathError(
            f"json_path must be a string, got {type(raw_path).__name__}."
        )
    if not raw_path:
        raise JsonPathError("json_path must not be empty.")
    if len(raw_path) > MAX_JSON_PATH_LENGTH:
        raise JsonPathError(
            f"json_path length {len(raw_path)} exceeds maximum {MAX_JSON_PATH_LENGTH}."
        )
    if not raw_path.startswith("$"):
        raise JsonPathError("json_path must start with root '$'.")

    segments: list[JsonPathSegment] = []
    pos = 1
    total = len(raw_path)
    while pos < total:
        ch = raw_path[pos]
        if ch == ".":
            prop_match = _PROPERTY_NAME_RE.match(raw_path, pos + 1)
            if prop_match is None:
                raise JsonPathError(
                    f"invalid property segment at offset {pos} in json_path."
                )
            segments.append(PropertySegment(prop_match.group(0)))
            pos = prop_match.end()
        elif ch == "[":
            if raw_path.startswith("[*]", pos):
                segments.append(WildcardSegment())
                pos += 3
            else:
                idx_match = _INDEX_SEGMENT_RE.match(raw_path, pos)
                if idx_match is None:
                    raise JsonPathError(
                        f"invalid bracket segment at offset {pos} in json_path."
                    )
                segments.append(IndexSegment(int(idx_match.group(1))))
                pos = idx_match.end()
        else:
            raise JsonPathError(
                f"unexpected character at offset {pos} in json_path."
            )

    return ParsedJsonPath(raw=raw_path, segments=tuple(segments))


def evaluate_json_path(
    document: Any,
    path: str | ParsedJsonPath,
) -> tuple[JsonPathMatch, ...]:
    """Evaluates a v1 JSONPath expression deterministically against a decoded JSON document.

    v1 evaluation semantics:
    - `$` selects the root document (`object`, `array`, scalar, or `null`).
    - `.property` selects that key when the current node is a JSON object.
    - `[integer]` selects the zero-based element when the current node is a JSON array.
    - `[*]` selects all elements in index order when the current node is a JSON array.
    - Missing properties, out-of-bounds indexes, empty arrays, and incompatible container
      traversals (including `.property` on arrays/scalars or `[index]`/`[*]` on objects/scalars)
      produce no match rather than raising.
    - A resolved JSON `null` still counts as an existing match.
    """
    parsed = parse_json_path(path) if isinstance(path, str) else path
    if not isinstance(parsed, ParsedJsonPath):
        raise TypeError(f"expected str or ParsedJsonPath, got {type(path).__name__}")

    current: list[JsonPathMatch] = [JsonPathMatch("$", document)]
    for segment in parsed.segments:
        next_matches: list[JsonPathMatch] = []
        if isinstance(segment, PropertySegment):
            prop_name = segment.name
            for match in current:
                if isinstance(match.value, Mapping) and prop_name in match.value:
                    next_matches.append(
                        JsonPathMatch(
                            path=f"{match.path}.{prop_name}",
                            value=match.value[prop_name],
                        )
                    )
        elif isinstance(segment, IndexSegment):
            index = segment.index
            for match in current:
                if isinstance(match.value, (list, tuple)) and 0 <= index < len(match.value):
                    next_matches.append(
                        JsonPathMatch(
                            path=f"{match.path}[{index}]",
                            value=match.value[index],
                        )
                    )
        else:
            for match in current:
                if isinstance(match.value, (list, tuple)):
                    for idx, item in enumerate(match.value):
                        next_matches.append(
                            JsonPathMatch(
                                path=f"{match.path}[{idx}]",
                                value=item,
                            )
                        )
        current = next_matches
        if not current:
            break

    return tuple(current)


def _reject_json_constant(token: str) -> Any:
    raise JsonParseError(
        f"Non-standard JSON constant {token!r} is not allowed.",
        error_type="InvalidJsonConstant",
    )


def _parse_finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise JsonParseError(
            "Non-finite JSON number overflowed float range.",
            error_type="NonFiniteJsonNumber",
        )
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            safe_key = sanitize_assertion_message(repr(key), max_length=64)
            raise JsonParseError(
                f"Duplicate JSON object key detected: {safe_key}.",
                error_type="DuplicateJsonKey",
            )
        obj[key] = value
    return obj


def parse_strict_json_text(text: str) -> Any:
    """Parses UTF-8 JSON text strictly, rejecting malformed syntax, NaN/Infinity, and duplicate keys."""
    if not isinstance(text, str):
        raise JsonParseError(
            f"JSON input must be text, got {type(text).__name__}.",
            error_type="InvalidJsonText",
        )
    try:
        return json.loads(
            text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except JsonParseError:
        raise
    except json.JSONDecodeError as exc:
        safe_msg = sanitize_assertion_message(exc.msg, max_length=128)
        raise JsonParseError(
            f"Malformed JSON at line {exc.lineno}, column {exc.colno}: {safe_msg}.",
            error_type="JsonDecodeError",
        ) from exc
    except RecursionError as exc:
        raise JsonParseError(
            "JSON nesting depth exceeded parser limit.",
            error_type="JsonDepthExceeded",
        ) from exc
    except ValueError as exc:
        raise JsonParseError(
            "JSON value exceeded parser constraints.",
            error_type="JsonValueError",
        ) from exc


def parse_strict_json_bytes(raw_bytes: bytes | bytearray) -> Any:
    """Decodes strict UTF-8 bytes and parses JSON strictly without allowing non-standard constants or duplicate keys."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise JsonParseError(
            f"JSON input must be bytes, got {type(raw_bytes).__name__}.",
            error_type="InvalidUtf8",
        )
    try:
        text = bytes(raw_bytes).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JsonParseError(
            f"JSON input is not valid UTF-8 (decode error at byte {exc.start}).",
            error_type="InvalidUtf8",
        ) from exc
    return parse_strict_json_text(text)


def json_values_equal(left: Any, right: Any) -> bool:
    """Compares two JSON values using UpgradeProof v1 deep JSON equality.

    Policy:
    - Object key ordering does not affect equality; keys and values must match recursively.
    - Array ordering and element count matter strictly.
    - Strings and JSON `null` compare strictly by type and value.
    - Booleans never equal integers or floats (`true != 1`, `false != 0`).
    - JSON integers and finite floats compare by exact mathematical value
      (`1 == 1.0`, `0 == -0.0`, while `9007199254740993 != 9007199254740992.0`).
    """
    stack: list[tuple[Any, Any]] = [(left, right)]
    while stack:
        a, b = stack.pop()
        if a is None or b is None:
            if a is not b:
                return False
            continue
        if isinstance(a, bool) or isinstance(b, bool):
            if type(a) is not bool or type(b) is not bool or a is not b:
                return False
            continue
        if isinstance(a, str) or isinstance(b, str):
            if not isinstance(a, str) or not isinstance(b, str) or a != b:
                return False
            continue
        if isinstance(a, (int, float)) or isinstance(b, (int, float)):
            if (
                not isinstance(a, (int, float))
                or not isinstance(b, (int, float))
                or (isinstance(a, float) and not math.isfinite(a))
                or (isinstance(b, float) and not math.isfinite(b))
                or a != b
            ):
                return False
            continue
        if isinstance(a, Mapping) or isinstance(b, Mapping):
            if not isinstance(a, Mapping) or not isinstance(b, Mapping):
                return False
            if len(a) != len(b):
                return False
            for key, val_a in a.items():
                if key not in b:
                    return False
                stack.append((val_a, b[key]))
            continue
        if isinstance(a, (list, tuple)) or isinstance(b, (list, tuple)):
            if not isinstance(a, (list, tuple)) or not isinstance(b, (list, tuple)):
                return False
            if len(a) != len(b):
                return False
            for item_a, item_b in zip(a, b, strict=True):
                stack.append((item_a, item_b))
            continue
        return False
    return True


def _validate_and_thaw_json_param(
    value: Any,
    *,
    field: str,
    _active_ids: set[int] | None = None,
) -> Any:
    """Validates a contract/plan parameter as a finite JSON value and thaws proxies/tuples."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DomainValidationError(field, "JSON numbers must be finite (NaN/Infinity forbidden)")
        return value

    active = _active_ids if _active_ids is not None else set()
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in active:
            raise DomainValidationError(field, "JSON parameter contains cyclic object reference")
        active.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in value.items():
                if not isinstance(k, str):
                    raise DomainValidationError(
                        field,
                        f"JSON object keys must be strings, got {type(k).__name__}",
                    )
                out[k] = _validate_and_thaw_json_param(
                    v,
                    field=f"{field}.{k}",
                    _active_ids=active,
                )
            return out
        finally:
            active.remove(obj_id)

    if isinstance(value, (list, tuple)):
        seq_id = id(value)
        if seq_id in active:
            raise DomainValidationError(field, "JSON parameter contains cyclic array reference")
        active.add(seq_id)
        try:
            return [
                _validate_and_thaw_json_param(
                    item,
                    field=f"{field}[]",
                    _active_ids=active,
                )
                for item in value
            ]
        finally:
            active.remove(seq_id)

    raise DomainValidationError(
        field,
        f"value of type {type(value).__name__} is not JSON-serializable",
    )


def _format_preview_node(value: Any, *, depth: int) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value.bit_length() > 256:
            return f"<int:{value.bit_length()}bits>"
        return str(value)
    if isinstance(value, float):
        return json.dumps(value) if math.isfinite(value) else repr(value)
    if isinstance(value, str):
        if len(value) > MAX_PREVIEW_STRING_CHARS:
            truncated = value[: MAX_PREVIEW_STRING_CHARS - 3] + "..."
            return json.dumps(truncated, ensure_ascii=False)
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        count = len(value)
        if depth <= 0:
            return f"<array({count})>"
        parts = [_format_preview_node(item, depth=depth - 1) for item in value[:MAX_PREVIEW_ITEMS]]
        if count > MAX_PREVIEW_ITEMS:
            parts.append(f"... ({count - MAX_PREVIEW_ITEMS} more)")
        return f"[{', '.join(parts)}]"
    if isinstance(value, Mapping):
        count = len(value)
        if depth <= 0:
            return f"<object({count})>"
        sorted_keys = sorted((str(k), k) for k in value.keys())
        parts = [
            f"{json.dumps(k_str, ensure_ascii=False)}: {_format_preview_node(value[raw_k], depth=depth - 1)}"
            for k_str, raw_k in sorted_keys[:MAX_PREVIEW_ITEMS]
        ]
        if count > MAX_PREVIEW_ITEMS:
            parts.append(f"... ({count - MAX_PREVIEW_ITEMS} more)")
        return "{" + ", ".join(parts) + "}"
    return f"<{type(value).__name__}>"


def format_bounded_json_preview(
    value: Any,
    *,
    max_chars: int = MAX_PREVIEW_CHARS,
) -> str:
    """Formats a bounded, deterministic, single-line JSON preview safe for assertion diagnostics."""
    rendered = _format_preview_node(value, depth=MAX_PREVIEW_DEPTH)
    return sanitize_assertion_message(rendered, max_length=max_chars)


def _build_match_previews(matches: Sequence[JsonPathMatch]) -> list[dict[str, Any]]:
    return [
        {
            "path": match.path,
            "value_type": json_type_label(match.value),
            "preview": format_bounded_json_preview(match.value),
        }
        for match in matches[:MAX_OBSERVED_PREVIEWS]
    ]


def _read_bounded_regular_file(
    resolved: Path,
    lstat_result: os.stat_result,
    *,
    max_bytes: int,
    chunk_size: int,
) -> bytes:
    """Reads up to `max_bytes` from `resolved` in bounded chunks without modifying the file."""
    chunks: list[bytes] = []
    total_read = 0
    with resolved.open("rb") as handle:
        try:
            fd = handle.fileno()
        except (AttributeError, io.UnsupportedOperation):
            fd = None

        if fd is not None:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise JsonInputError(
                    "target ceased to be a regular file during evaluation",
                    error_type="UnexpectedFileTypeChange",
                )
            st_ino = getattr(lstat_result, "st_ino", 0)
            st_dev = getattr(lstat_result, "st_dev", 0)
            if st_ino and fst.st_ino and (fst.st_dev, fst.st_ino) != (st_dev, st_ino):
                raise JsonInputError(
                    "target file identity changed during evaluation",
                    error_type="ConcurrentPathModification",
                )
            if fst.st_size > max_bytes:
                raise JsonSizeLimitError(
                    observed_bytes=int(fst.st_size),
                    max_bytes=max_bytes,
                )

        while True:
            remaining_plus_one = (max_bytes - total_read) + 1
            to_read = min(chunk_size, remaining_plus_one)
            chunk = handle.read(to_read)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > max_bytes:
                raise JsonSizeLimitError(
                    observed_bytes=total_read,
                    max_bytes=max_bytes,
                )
            chunks.append(chunk)

    return b"".join(chunks)


def load_confined_json_file(
    staging_root: Path | str,
    raw_path: str,
    *,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
    chunk_size: int = DEFAULT_JSON_READ_CHUNK_SIZE,
) -> JsonFileLoadResult:
    """Safely loads and strictly parses a confined regular JSON file under `staging_root`.

    Enforces `max_bytes` before UTF-8 decoding or JSON parsing, never follows symlinks,
    junctions, or reparse points, never modifies the file, and never returns host paths.
    """
    validate_strict_int(max_bytes, field="max_bytes", minimum=1)
    validate_strict_int(chunk_size, field="chunk_size", minimum=1)

    safe, resolved = resolve_confined_assertion_path(staging_root, raw_path)

    try:
        st = os.lstat(resolved)
    except (FileNotFoundError, NotADirectoryError):
        return JsonFileLoadResult(
            relative_path=safe.normalized_posix,
            kind=FileObjectKind.MISSING,
        )
    except OSError as exc:
        raise JsonInputError(
            format_safe_os_error(exc),
            error_type=type(exc).__name__,
        ) from exc

    if is_reparse_or_symlink(resolved):
        raise BlockedPathError(
            "symlink or reparse point detected at target path",
            reason_code="SYMLINK_OR_REPARSE_POINT",
        )

    if stat.S_ISDIR(st.st_mode):
        return JsonFileLoadResult(
            relative_path=safe.normalized_posix,
            kind=FileObjectKind.DIRECTORY,
        )

    if not stat.S_ISREG(st.st_mode):
        return JsonFileLoadResult(
            relative_path=safe.normalized_posix,
            kind=FileObjectKind.SPECIAL,
            detail=_classify_special_mode(st.st_mode),
        )

    if st.st_size > max_bytes:
        raise JsonSizeLimitError(
            observed_bytes=int(st.st_size),
            max_bytes=max_bytes,
        )

    try:
        raw_bytes = _read_bounded_regular_file(
            resolved,
            st,
            max_bytes=max_bytes,
            chunk_size=chunk_size,
        )
    except (JsonSizeLimitError, JsonInputError):
        raise
    except OSError as exc:
        raise JsonInputError(
            format_safe_os_error(exc),
            error_type=type(exc).__name__,
        ) from exc

    document = parse_strict_json_bytes(raw_bytes)
    return JsonFileLoadResult(
        relative_path=safe.normalized_posix,
        kind=FileObjectKind.REGULAR_FILE,
        size_bytes=len(raw_bytes),
        document=document,
    )


def _error_expected_placeholder(
    assertion_type: AssertionType,
    rel_path: str | None,
    json_path: str | None = None,
    *,
    baseline_path: str | None = None,
    identity_key: str | None = None,
    preserve_fields: Sequence[str] | None = None,
) -> dict[str, Any]:
    if assertion_type is AssertionType.JSON_PATH_EXISTS:
        return {"input": rel_path, "json_path": json_path, "exists": True}
    if assertion_type is AssertionType.JSON_PATH_EQUALS:
        return {"input": rel_path, "json_path": json_path, "expected": None}
    if assertion_type is AssertionType.JSON_RECORD_SET_PRESERVED:
        return {
            "input": rel_path,
            "baseline": baseline_path,
            "record_collection_path": json_path,
            "identity_key": identity_key,
            "preserve_fields": list(preserve_fields) if preserve_fields is not None else None,
        }
    return {"input": rel_path, "json_path": json_path, "expected_count": None}


def _safe_blocked_rel_path(params: Mapping[str, Any], field_name: str) -> str | None:
    raw = params.get(field_name)
    if field_name not in params or not isinstance(raw, str):
        return None
    try:
        return validate_relative_path(raw).normalized_posix
    except PathValidationError:
        return "<rejected-unsafe-path>"


def _validate_preserve_fields_param(params: Mapping[str, Any]) -> tuple[str, ...]:
    if "preserve_fields" not in params:
        raise DomainValidationError("preserve_fields", "requires 'preserve_fields' parameter")
    raw_fields = params["preserve_fields"]
    if not isinstance(raw_fields, (list, tuple)):
        raise DomainValidationError(
            "preserve_fields",
            f"expected array of property names, got {type(raw_fields).__name__}",
        )
    if not raw_fields:
        raise DomainValidationError("preserve_fields", "must contain at least one field name")

    validated: list[str] = []
    seen: set[str] = set()
    for idx, raw_field in enumerate(raw_fields):
        clean_field = validate_non_empty_text(
            raw_field,
            field=f"preserve_fields[{idx}]",
            max_length=MAX_PRESERVE_FIELD_LENGTH,
        )
        if clean_field in seen:
            safe_dup = sanitize_assertion_message(repr(clean_field), max_length=64)
            raise DomainValidationError(
                f"preserve_fields[{idx}]",
                f"duplicate preserved field {safe_dup}",
            )
        seen.add(clean_field)
        validated.append(clean_field)
    return tuple(validated)


def _blocked_expected_payload(assertion: PlannedAssertion) -> dict[str, Any]:
    # Never echo an unvalidated path string that could mirror a host path.
    if assertion.type is AssertionType.JSON_RECORD_SET_PRESERVED:
        payload: dict[str, Any] = {
            "input": _safe_blocked_rel_path(assertion.params, "input"),
            "baseline": _safe_blocked_rel_path(assertion.params, "baseline"),
            "assertion_type": assertion.type.value,
        }
        raw_collection_path = assertion.params.get("record_collection_path")
        if isinstance(raw_collection_path, str):
            try:
                payload["record_collection_path"] = parse_json_path(raw_collection_path).raw
            except JsonPathError:
                payload["record_collection_path"] = None
        else:
            payload["record_collection_path"] = None

        raw_identity_key = assertion.params.get("identity_key")
        try:
            payload["identity_key"] = (
                validate_non_empty_text(
                    raw_identity_key,
                    field="identity_key",
                    max_length=MAX_IDENTITY_KEY_LENGTH,
                )
                if "identity_key" in assertion.params
                else None
            )
        except DomainValidationError:
            payload["identity_key"] = None

        try:
            payload["preserve_fields"] = list(_validate_preserve_fields_param(assertion.params))
        except DomainValidationError:
            payload["preserve_fields"] = None
        return payload

    payload = {
        "input": "<rejected-unsafe-path>",
        "assertion_type": assertion.type.value,
    }
    raw_json_path = assertion.params.get("json_path")
    if isinstance(raw_json_path, str):
        try:
            payload["json_path"] = parse_json_path(raw_json_path).raw
        except JsonPathError:
            payload["json_path"] = None
    else:
        payload["json_path"] = None

    if assertion.type is AssertionType.JSON_PATH_EXISTS:
        payload["exists"] = True
    elif assertion.type is AssertionType.JSON_PATH_EQUALS:
        if "expected" in assertion.params:
            try:
                payload["expected"] = _validate_and_thaw_json_param(
                    assertion.params["expected"],
                    field="expected",
                )
            except DomainValidationError:
                payload["expected"] = None
        else:
            payload["expected"] = None
    elif assertion.type is AssertionType.JSON_ARRAY_COUNT_EQUALS:
        if "expected_count" in assertion.params:
            try:
                payload["expected_count"] = validate_strict_int(
                    assertion.params["expected_count"],
                    field="expected_count",
                    minimum=0,
                )
            except DomainValidationError:
                payload["expected_count"] = None
        else:
            payload["expected_count"] = None
    return payload


def _non_regular_label(load_result: JsonFileLoadResult) -> str:
    if load_result.kind is FileObjectKind.DIRECTORY:
        return "directory"
    return load_result.detail or "special"


def _file_kind_label(load_result: JsonFileLoadResult) -> str | None:
    if load_result.kind is FileObjectKind.MISSING:
        return None
    if load_result.kind is FileObjectKind.REGULAR_FILE:
        return "file"
    return _non_regular_label(load_result)


def _make_blocked_result(
    *,
    run_id: str,
    assertion: PlannedAssertion,
    expected: dict[str, Any],
    reason_code: str,
    detail: str,
    message: str,
    extra_observed: Mapping[str, Any] | None = None,
) -> AssertionResult:
    observed: dict[str, Any] = {
        "blocked": True,
        "reason_code": reason_code,
        "detail": sanitize_assertion_message(detail, max_length=256),
    }
    if extra_observed:
        observed.update(extra_observed)
    return make_assertion_result(
        run_id=run_id,
        assertion=assertion,
        status=AssertionStatus.BLOCKED,
        expected=expected,
        observed=observed,
        message=message,
    )


def _make_error_result(
    *,
    run_id: str,
    assertion: PlannedAssertion,
    expected: dict[str, Any],
    error_type: str,
    message: str,
    extra_observed: Mapping[str, Any] | None = None,
) -> AssertionResult:
    observed: dict[str, Any] = {"error": True, "error_type": error_type}
    if extra_observed:
        observed.update(extra_observed)
    return make_assertion_result(
        run_id=run_id,
        assertion=assertion,
        status=AssertionStatus.ERROR,
        expected=expected,
        observed=observed,
        message=message,
    )


@dataclass(frozen=True, slots=True)
class _RecordIdentityKey:
    """Type-preserving record identifier key (`integer` vs non-empty `string`)."""

    kind: Literal["integer", "string"]
    value: int | str

    def sort_key(self) -> tuple[int, int, str]:
        if self.kind == "integer":
            return (0, int(self.value), "")
        return (1, 0, str(self.value))


@dataclass(frozen=True, slots=True)
class _CollectionAnalysis:
    """Analyzed record collection preserving duplicate occurrences and structural errors."""

    record_count: int
    records_by_key: dict[_RecordIdentityKey, list[tuple[int, Mapping[str, Any]]]]
    unique_records: dict[_RecordIdentityKey, tuple[int, Mapping[str, Any]]]
    duplicate_keys: tuple[_RecordIdentityKey, ...]
    non_object_records: tuple[dict[str, Any], ...]
    invalid_identities: tuple[dict[str, Any], ...]


def _extract_record_identity(
    record: Mapping[str, Any],
    identity_key: str,
) -> tuple[_RecordIdentityKey | None, dict[str, Any] | None]:
    if identity_key not in record:
        return None, {
            "reason": "missing_identity_key",
            "observed_type": None,
            "preview": None,
        }
    raw_id = record[identity_key]
    if isinstance(raw_id, bool):
        return None, {
            "reason": "invalid_identity_type",
            "observed_type": "boolean",
            "preview": format_bounded_json_preview(raw_id),
        }
    if isinstance(raw_id, int):
        return _RecordIdentityKey("integer", raw_id), None
    if isinstance(raw_id, str):
        if raw_id == "":
            return None, {
                "reason": "empty_identity_string",
                "observed_type": "string",
                "preview": '""',
            }
        return _RecordIdentityKey("string", raw_id), None
    return None, {
        "reason": "invalid_identity_type",
        "observed_type": json_type_label(raw_id),
        "preview": format_bounded_json_preview(raw_id),
    }


def _analyze_record_collection(
    records: Sequence[Any],
    *,
    side: Literal["baseline", "input"],
    identity_key: str,
) -> _CollectionAnalysis:
    records_by_key: dict[_RecordIdentityKey, list[tuple[int, Mapping[str, Any]]]] = {}
    non_object_records: list[dict[str, Any]] = []
    invalid_identities: list[dict[str, Any]] = []

    for idx, item in enumerate(records):
        if not isinstance(item, Mapping):
            non_object_records.append(
                {
                    "side": side,
                    "index": idx,
                    "observed_type": json_type_label(item),
                    "preview": format_bounded_json_preview(item),
                }
            )
            continue
        parsed_key, invalid_info = _extract_record_identity(item, identity_key)
        if parsed_key is None:
            assert invalid_info is not None
            invalid_identities.append({"side": side, "index": idx, **invalid_info})
            continue
        records_by_key.setdefault(parsed_key, []).append((idx, item))

    unique_records = {
        key: entries[0]
        for key, entries in records_by_key.items()
        if len(entries) == 1
    }
    duplicate_keys = tuple(
        sorted(
            (key for key, entries in records_by_key.items() if len(entries) > 1),
            key=lambda key: key.sort_key(),
        )
    )
    return _CollectionAnalysis(
        record_count=len(records),
        records_by_key=records_by_key,
        unique_records=unique_records,
        duplicate_keys=duplicate_keys,
        non_object_records=tuple(non_object_records),
        invalid_identities=tuple(invalid_identities),
    )


def _describe_non_regular_or_missing(role: str, loaded: JsonFileLoadResult) -> str:
    if loaded.kind is FileObjectKind.MISSING:
        return f"JSON {role} file '{loaded.relative_path}' does not exist"
    return f"JSON {role} path '{loaded.relative_path}' is {_non_regular_label(loaded)}, expected regular file"


def _describe_collection_resolution_issue(
    role: str,
    rel_path: str,
    matches: Sequence[JsonPathMatch],
) -> str | None:
    if not matches:
        return f"resolved no values in {role} '{rel_path}'"
    if len(matches) == 1 and not isinstance(matches[0].value, (list, tuple)):
        return f"resolved {json_type_label(matches[0].value)} instead of array in {role} '{rel_path}'"
    return None


def _compare_preserved_fields(
    common_unique_keys: Sequence[_RecordIdentityKey],
    baseline_unique: Mapping[_RecordIdentityKey, tuple[int, Mapping[str, Any]]],
    input_unique: Mapping[_RecordIdentityKey, tuple[int, Mapping[str, Any]]],
    preserve_fields: Sequence[str],
) -> tuple[int, int, list[dict[str, Any]], list[dict[str, Any]]]:
    missing_field_count = 0
    changed_field_count = 0
    missing_field_examples: list[dict[str, Any]] = []
    changed_field_examples: list[dict[str, Any]] = []

    for key in common_unique_keys:
        _, b_rec = baseline_unique[key]
        _, i_rec = input_unique[key]
        id_preview = format_bounded_json_preview(key.value)
        for field_name in preserve_fields:
            in_b = field_name in b_rec
            in_i = field_name in i_rec
            if not in_b or not in_i:
                missing_field_count += 1
                if len(missing_field_examples) < MAX_RECORD_DIAGNOSTIC_EXAMPLES:
                    missing_in = (
                        "both"
                        if (not in_b and not in_i)
                        else ("baseline" if not in_b else "input")
                    )
                    missing_field_examples.append(
                        {
                            "identity_type": key.kind,
                            "identity_preview": id_preview,
                            "field": field_name,
                            "missing_in": missing_in,
                        }
                    )
                continue

            b_val = b_rec[field_name]
            i_val = i_rec[field_name]
            if not json_values_equal(b_val, i_val):
                changed_field_count += 1
                if len(changed_field_examples) < MAX_RECORD_DIAGNOSTIC_EXAMPLES:
                    changed_field_examples.append(
                        {
                            "identity_type": key.kind,
                            "identity_preview": id_preview,
                            "field": field_name,
                            "baseline_preview": format_bounded_json_preview(b_val),
                            "input_preview": format_bounded_json_preview(i_val),
                        }
                    )

    return (
        missing_field_count,
        changed_field_count,
        missing_field_examples,
        changed_field_examples,
    )


class JsonAssertionAdapter:
    """Evaluates v1 JSON path, array count, and record-preservation assertions against quiescent staging."""

    def __init__(
        self,
        *,
        max_json_bytes: int = DEFAULT_MAX_JSON_BYTES,
        read_chunk_size: int = DEFAULT_JSON_READ_CHUNK_SIZE,
    ) -> None:
        self._max_json_bytes = validate_strict_int(
            max_json_bytes,
            field="max_json_bytes",
            minimum=1,
        )
        self._read_chunk_size = validate_strict_int(
            read_chunk_size,
            field="read_chunk_size",
            minimum=1,
        )

    @property
    def max_json_bytes(self) -> int:
        """Returns the configured maximum JSON input size in bytes."""
        return self._max_json_bytes

    @property
    def read_chunk_size(self) -> int:
        """Returns the configured bounded binary chunk size in bytes."""
        return self._read_chunk_size

    @property
    def supported_types(self) -> frozenset[AssertionType]:
        """Returns the JSON assertion types handled by this adapter."""
        return JSON_ASSERTION_TYPES

    def supports(self, assertion_type: AssertionType) -> bool:
        """Returns True when `assertion_type` is one of the supported v1 JSON assertions."""
        return assertion_type in JSON_ASSERTION_TYPES

    def evaluate(
        self,
        assertion: PlannedAssertion,
        staging_root: Path | str,
        run_id: str,
    ) -> AssertionResult:
        """Evaluates one planned JSON assertion against `staging_root`."""
        if not isinstance(assertion, PlannedAssertion):
            raise TypeError(f"expected PlannedAssertion, got {type(assertion).__name__}")
        if assertion.type not in JSON_ASSERTION_TYPES:
            raise UnsupportedAssertionTypeError(
                assertion.type,
                supported_types=JSON_ASSERTION_TYPES,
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

        if assertion.type is AssertionType.JSON_RECORD_SET_PRESERVED:
            return self._evaluate_record_set_preserved(
                assertion=assertion,
                clean_run_id=clean_run_id,
                clean_assertion_id=clean_assertion_id,
                staging_root=staging_root,
            )

        rel_path, input_err = self._validate_confined_param_path(
            assertion=assertion,
            clean_run_id=clean_run_id,
            clean_assertion_id=clean_assertion_id,
            field_name="input",
            include_role_in_blocked=False,
        )
        if input_err is not None:
            return input_err
        assert rel_path is not None

        parsed_path, path_err = self._validate_json_path_param(
            assertion=assertion,
            clean_run_id=clean_run_id,
            clean_assertion_id=clean_assertion_id,
            field_name="json_path",
            rel_input=rel_path,
        )
        if path_err is not None:
            return path_err
        assert parsed_path is not None

        expected_value: Any = None
        expected_count: int | None = None

        if assertion.type is AssertionType.JSON_PATH_EXISTS:
            expected: dict[str, Any] = {
                "input": rel_path,
                "json_path": parsed_path.raw,
                "exists": True,
            }
        elif assertion.type is AssertionType.JSON_PATH_EQUALS:
            if "expected" not in assertion.params:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(
                        assertion.type, rel_path, parsed_path.raw
                    ),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' requires 'expected' parameter."
                    ),
                )
            try:
                expected_value = _validate_and_thaw_json_param(
                    assertion.params["expected"],
                    field="expected",
                )
            except DomainValidationError as exc:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(
                        assertion.type, rel_path, parsed_path.raw
                    ),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' has invalid 'expected' value: "
                        f"{exc.reason}."
                    ),
                )
            expected = {
                "input": rel_path,
                "json_path": parsed_path.raw,
                "expected": expected_value,
            }
        else:
            if "expected_count" not in assertion.params:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(
                        assertion.type, rel_path, parsed_path.raw
                    ),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' requires 'expected_count' parameter."
                    ),
                )
            try:
                expected_count = validate_strict_int(
                    assertion.params["expected_count"],
                    field="expected_count",
                    minimum=0,
                )
            except DomainValidationError as exc:
                return _make_error_result(
                    run_id=clean_run_id,
                    assertion=assertion,
                    expected=_error_expected_placeholder(
                        assertion.type, rel_path, parsed_path.raw
                    ),
                    error_type="InvalidParameter",
                    message=(
                        f"Assertion '{clean_assertion_id}' has invalid 'expected_count': "
                        f"{exc.reason}."
                    ),
                )
            expected = {
                "input": rel_path,
                "json_path": parsed_path.raw,
                "expected_count": expected_count,
            }

        loaded_by_role, load_err = self._load_confined_role_files(
            assertion=assertion,
            clean_run_id=clean_run_id,
            clean_assertion_id=clean_assertion_id,
            staging_root=staging_root,
            expected=expected,
            targets=(("input", rel_path),),
            include_role_in_observed=False,
        )
        if load_err is not None:
            return load_err
        loaded = loaded_by_role["input"]

        return self._build_outcome_result(
            run_id=clean_run_id,
            assertion=assertion,
            expected=expected,
            parsed_path=parsed_path,
            loaded=loaded,
            expected_value=expected_value,
            expected_count=expected_count,
        )

    def _build_outcome_result(
        self,
        *,
        run_id: str,
        assertion: PlannedAssertion,
        expected: dict[str, Any],
        parsed_path: ParsedJsonPath,
        loaded: JsonFileLoadResult,
        expected_value: Any,
        expected_count: int | None,
    ) -> AssertionResult:
        rel_path = loaded.relative_path
        json_path = parsed_path.raw

        if loaded.kind is FileObjectKind.MISSING:
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "input": rel_path,
                    "exists": False,
                    "object_type": None,
                    "json_path": json_path,
                    "match_count": 0,
                },
                message=f"Expected JSON input file '{rel_path}' does not exist.",
            )

        if loaded.kind is not FileObjectKind.REGULAR_FILE:
            obj_label = _non_regular_label(loaded)
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "input": rel_path,
                    "exists": True,
                    "object_type": obj_label,
                    "json_path": json_path,
                    "match_count": 0,
                },
                message=f"Expected regular JSON file '{rel_path}', but found {obj_label}.",
            )

        matches = evaluate_json_path(loaded.document, parsed_path)

        if assertion.type is AssertionType.JSON_PATH_EXISTS:
            if matches:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.PASS,
                    expected=expected,
                    observed={
                        "input": rel_path,
                        "exists": True,
                        "object_type": "file",
                        "json_path": json_path,
                        "match_count": len(matches),
                        "previews": _build_match_previews(matches),
                        "previews_truncated": len(matches) > MAX_OBSERVED_PREVIEWS,
                    },
                    message=(
                        f"JSON path '{json_path}' exists in '{rel_path}' "
                        f"({len(matches)} match{'es' if len(matches) != 1 else ''})."
                    ),
                )
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "input": rel_path,
                    "exists": True,
                    "object_type": "file",
                    "json_path": json_path,
                    "match_count": 0,
                },
                message=f"JSON path '{json_path}' resolved no values in '{rel_path}'.",
            )

        if assertion.type is AssertionType.JSON_PATH_EQUALS:
            if not matches:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.FAIL,
                    expected=expected,
                    observed={
                        "input": rel_path,
                        "exists": True,
                        "object_type": "file",
                        "json_path": json_path,
                        "match_count": 0,
                        "mismatch_count": 0,
                        "all_matched": False,
                        "previews": [],
                        "previews_truncated": False,
                    },
                    message=f"JSON path '{json_path}' resolved no values in '{rel_path}'.",
                )

            mismatches = [
                match
                for match in matches
                if not json_values_equal(match.value, expected_value)
            ]
            if not mismatches:
                return make_assertion_result(
                    run_id=run_id,
                    assertion=assertion,
                    status=AssertionStatus.PASS,
                    expected=expected,
                    observed={
                        "input": rel_path,
                        "exists": True,
                        "object_type": "file",
                        "json_path": json_path,
                        "match_count": len(matches),
                        "mismatch_count": 0,
                        "all_matched": True,
                        "previews": _build_match_previews(matches),
                        "previews_truncated": len(matches) > MAX_OBSERVED_PREVIEWS,
                    },
                    message=(
                        f"JSON value at '{json_path}' in '{rel_path}' matched expected value "
                        f"({len(matches)} match{'es' if len(matches) != 1 else ''})."
                    ),
                )

            expected_preview = format_bounded_json_preview(expected_value)
            if len(matches) == 1:
                observed_preview = format_bounded_json_preview(mismatches[0].value)
                msg = (
                    f"JSON value mismatch for '{rel_path}' at '{json_path}': "
                    f"expected {expected_preview}, observed {observed_preview}."
                )
            else:
                msg = (
                    f"JSON value mismatch for '{rel_path}' at '{json_path}': "
                    f"{len(mismatches)} of {len(matches)} matched values differed from "
                    f"expected {expected_preview}."
                )
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "input": rel_path,
                    "exists": True,
                    "object_type": "file",
                    "json_path": json_path,
                    "match_count": len(matches),
                    "mismatch_count": len(mismatches),
                    "all_matched": False,
                    "previews": _build_match_previews(mismatches),
                    "previews_truncated": len(mismatches) > MAX_OBSERVED_PREVIEWS,
                },
                message=msg,
            )

        assert assertion.type is AssertionType.JSON_ARRAY_COUNT_EQUALS
        assert expected_count is not None
        if not matches:
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "input": rel_path,
                    "exists": True,
                    "object_type": "file",
                    "json_path": json_path,
                    "match_count": 0,
                    "observed_counts": [],
                    "counts_truncated": False,
                    "non_array_count": 0,
                    "mismatch_count": 0,
                    "previews": [],
                    "previews_truncated": False,
                },
                message=f"JSON path '{json_path}' resolved no values in '{rel_path}'.",
            )

        observed_counts: list[int | None] = []
        non_array_count = 0
        mismatches = []
        for idx, match in enumerate(matches):
            if isinstance(match.value, (list, tuple)):
                count = len(match.value)
                if idx < MAX_OBSERVED_COUNTS:
                    observed_counts.append(count)
                if count != expected_count:
                    mismatches.append(match)
            else:
                non_array_count += 1
                if idx < MAX_OBSERVED_COUNTS:
                    observed_counts.append(None)
                mismatches.append(match)

        if not mismatches:
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.PASS,
                expected=expected,
                observed={
                    "input": rel_path,
                    "exists": True,
                    "object_type": "file",
                    "json_path": json_path,
                    "match_count": len(matches),
                    "observed_counts": observed_counts,
                    "counts_truncated": len(matches) > MAX_OBSERVED_COUNTS,
                    "non_array_count": 0,
                    "mismatch_count": 0,
                    "previews": _build_match_previews(matches),
                    "previews_truncated": len(matches) > MAX_OBSERVED_PREVIEWS,
                },
                message=(
                    f"JSON array at '{json_path}' in '{rel_path}' has count {expected_count} "
                    f"({len(matches)} match{'es' if len(matches) != 1 else ''})."
                ),
            )

        if len(matches) == 1:
            single = mismatches[0]
            if isinstance(single.value, (list, tuple)):
                msg = (
                    f"JSON array count mismatch for '{rel_path}' at '{json_path}': "
                    f"expected {expected_count}, observed {len(single.value)}."
                )
            else:
                msg = (
                    f"JSON array count check failed for '{rel_path}' at '{json_path}': "
                    f"expected array of count {expected_count}, "
                    f"observed {json_type_label(single.value)}."
                )
        else:
            msg = (
                f"JSON array count check failed for '{rel_path}' at '{json_path}': "
                f"{len(mismatches)} of {len(matches)} matches failed "
                f"(expected count {expected_count}, non-array matches: {non_array_count})."
            )

        return make_assertion_result(
            run_id=run_id,
            assertion=assertion,
            status=AssertionStatus.FAIL,
            expected=expected,
            observed={
                "input": rel_path,
                "exists": True,
                "object_type": "file",
                "json_path": json_path,
                "match_count": len(matches),
                "observed_counts": observed_counts,
                "counts_truncated": len(matches) > MAX_OBSERVED_COUNTS,
                "non_array_count": non_array_count,
                "mismatch_count": len(mismatches),
                "previews": _build_match_previews(mismatches),
                "previews_truncated": len(mismatches) > MAX_OBSERVED_PREVIEWS,
            },
            message=msg,
        )

    def _validate_confined_param_path(
        self,
        *,
        assertion: PlannedAssertion,
        clean_run_id: str,
        clean_assertion_id: str,
        field_name: str,
        known_input_path: str | None = None,
        include_role_in_blocked: bool = True,
    ) -> tuple[str | None, AssertionResult | None]:
        raw_val = assertion.params.get(field_name)
        if field_name not in assertion.params or not isinstance(raw_val, str):
            return None, _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(
                    assertion.type,
                    known_input_path,
                ),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' ({assertion.type.value}) "
                    f"requires a string '{field_name}' parameter."
                ),
            )
        try:
            safe_path = validate_relative_path(raw_val)
        except PathValidationError as exc:
            return None, _make_blocked_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_blocked_expected_payload(assertion),
                reason_code="UNSAFE_PATH",
                detail=exc.reason,
                message=(
                    f"Blocked assertion '{clean_assertion_id}' ({assertion.type.value}): "
                    f"{field_name} path rejected ({exc.reason})."
                ),
                extra_observed={"role": field_name} if include_role_in_blocked else None,
            )
        return safe_path.normalized_posix, None

    def _validate_json_path_param(
        self,
        *,
        assertion: PlannedAssertion,
        clean_run_id: str,
        clean_assertion_id: str,
        field_name: str,
        rel_input: str,
        baseline_path: str | None = None,
    ) -> tuple[ParsedJsonPath | None, AssertionResult | None]:
        raw_json_path = assertion.params.get(field_name)
        if field_name not in assertion.params or not isinstance(raw_json_path, str):
            return None, _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(
                    assertion.type, rel_input, baseline_path=baseline_path
                ),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' ({assertion.type.value}) "
                    f"requires a string '{field_name}' parameter."
                ),
            )
        try:
            return parse_json_path(raw_json_path), None
        except JsonPathError as exc:
            return None, _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(
                    assertion.type, rel_input, baseline_path=baseline_path
                ),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' has invalid '{field_name}': "
                    f"{exc.reason}"
                ),
            )

    def _load_confined_role_files(
        self,
        *,
        assertion: PlannedAssertion,
        clean_run_id: str,
        clean_assertion_id: str,
        staging_root: Path | str,
        expected: dict[str, Any],
        targets: Sequence[tuple[str, str]],
        include_role_in_observed: bool = True,
    ) -> tuple[dict[str, JsonFileLoadResult], AssertionResult | None]:
        loaded_by_role: dict[str, JsonFileLoadResult] = {}
        first_blocked: tuple[str, str, str, str, dict[str, Any] | None] | None = None
        first_error: tuple[str, str, str, str] | None = None

        for role, target_rel in targets:
            try:
                loaded_by_role[role] = load_confined_json_file(
                    staging_root,
                    target_rel,
                    max_bytes=self._max_json_bytes,
                    chunk_size=self._read_chunk_size,
                )
            except BlockedPathError as exc:
                if first_blocked is None:
                    first_blocked = (role, target_rel, exc.reason_code, exc.reason, None)
            except JsonSizeLimitError as exc:
                if first_blocked is None:
                    first_blocked = (
                        role,
                        target_rel,
                        exc.reason_code,
                        exc.reason,
                        {"max_bytes": exc.max_bytes, "observed_bytes": exc.observed_bytes},
                    )
            except (StagingEvaluationError, JsonInputError) as exc:
                if first_error is None:
                    first_error = (role, target_rel, exc.error_type, exc.reason)

        if first_blocked is not None:
            role, target_rel, reason_code, detail, size_extra = first_blocked
            reason_text = detail if detail.endswith(".") else f"{detail}."
            extra_obs: dict[str, Any] = {}
            if include_role_in_observed:
                extra_obs["role"] = role
                extra_obs["target"] = target_rel
            if size_extra:
                extra_obs.update(size_extra)
            role_prefix = f"{role} " if include_role_in_observed else ""
            return {}, _make_blocked_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=expected,
                reason_code=reason_code,
                detail=detail,
                message=(
                    f"Blocked assertion '{clean_assertion_id}' for {role_prefix}'{target_rel}': "
                    f"{reason_text}"
                ),
                extra_observed=extra_obs or None,
            )

        if first_error is not None:
            role, target_rel, error_type, reason = first_error
            reason_text = reason if reason.endswith(".") else f"{reason}."
            role_prefix = f"{role} " if include_role_in_observed else ""
            return {}, _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=expected,
                error_type=error_type,
                message=(
                    f"Error evaluating assertion '{clean_assertion_id}' for "
                    f"{role_prefix}'{target_rel}': {reason_text}"
                ),
                extra_observed=(
                    {"role": role, "target": target_rel} if include_role_in_observed else None
                ),
            )

        return loaded_by_role, None

    def _evaluate_record_set_preserved(
        self,
        *,
        assertion: PlannedAssertion,
        clean_run_id: str,
        clean_assertion_id: str,
        staging_root: Path | str,
    ) -> AssertionResult:
        rel_input, input_err = self._validate_confined_param_path(
            assertion=assertion,
            clean_run_id=clean_run_id,
            clean_assertion_id=clean_assertion_id,
            field_name="input",
        )
        if input_err is not None:
            return input_err
        assert rel_input is not None

        rel_baseline, baseline_err = self._validate_confined_param_path(
            assertion=assertion,
            clean_run_id=clean_run_id,
            clean_assertion_id=clean_assertion_id,
            field_name="baseline",
            known_input_path=rel_input,
        )
        if baseline_err is not None:
            return baseline_err
        assert rel_baseline is not None

        if rel_input == rel_baseline or (
            os.name == "nt" and rel_input.casefold() == rel_baseline.casefold()
        ):
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(
                    assertion.type,
                    rel_input,
                    baseline_path=rel_baseline,
                ),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' requires distinct 'baseline' and "
                    f"'input' paths ('{rel_baseline}' vs '{rel_input}')."
                ),
            )

        parsed_path, path_err = self._validate_json_path_param(
            assertion=assertion,
            clean_run_id=clean_run_id,
            clean_assertion_id=clean_assertion_id,
            field_name="record_collection_path",
            rel_input=rel_input,
            baseline_path=rel_baseline,
        )
        if path_err is not None:
            return path_err
        assert parsed_path is not None

        if "identity_key" not in assertion.params:
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(
                    assertion.type,
                    rel_input,
                    parsed_path.raw,
                    baseline_path=rel_baseline,
                ),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' ({assertion.type.value}) "
                    "requires 'identity_key' parameter."
                ),
            )
        try:
            identity_key = validate_non_empty_text(
                assertion.params["identity_key"],
                field="identity_key",
                max_length=MAX_IDENTITY_KEY_LENGTH,
            )
        except DomainValidationError as exc:
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(
                    assertion.type,
                    rel_input,
                    parsed_path.raw,
                    baseline_path=rel_baseline,
                ),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' has invalid 'identity_key': "
                    f"{exc.reason}."
                ),
            )

        try:
            preserve_fields = _validate_preserve_fields_param(assertion.params)
        except DomainValidationError as exc:
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(
                    assertion.type,
                    rel_input,
                    parsed_path.raw,
                    baseline_path=rel_baseline,
                    identity_key=identity_key,
                ),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' has invalid 'preserve_fields': "
                    f"{exc.reason}."
                ),
            )

        expected: dict[str, Any] = {
            "input": rel_input,
            "baseline": rel_baseline,
            "record_collection_path": parsed_path.raw,
            "identity_key": identity_key,
            "preserve_fields": list(preserve_fields),
        }

        loaded_by_role, load_err = self._load_confined_role_files(
            assertion=assertion,
            clean_run_id=clean_run_id,
            clean_assertion_id=clean_assertion_id,
            staging_root=staging_root,
            expected=expected,
            targets=(("baseline", rel_baseline), ("input", rel_input)),
        )
        if load_err is not None:
            return load_err

        return self._build_record_set_outcome_result(
            run_id=clean_run_id,
            assertion=assertion,
            expected=expected,
            parsed_path=parsed_path,
            identity_key=identity_key,
            preserve_fields=preserve_fields,
            baseline_loaded=loaded_by_role["baseline"],
            input_loaded=loaded_by_role["input"],
        )

    def _build_record_set_outcome_result(
        self,
        *,
        run_id: str,
        assertion: PlannedAssertion,
        expected: dict[str, Any],
        parsed_path: ParsedJsonPath,
        identity_key: str,
        preserve_fields: tuple[str, ...],
        baseline_loaded: JsonFileLoadResult,
        input_loaded: JsonFileLoadResult,
    ) -> AssertionResult:
        rel_baseline = baseline_loaded.relative_path
        rel_input = input_loaded.relative_path
        collection_path = parsed_path.raw

        if (
            baseline_loaded.kind is not FileObjectKind.REGULAR_FILE
            or input_loaded.kind is not FileObjectKind.REGULAR_FILE
        ):
            parts: list[str] = []
            if baseline_loaded.kind is not FileObjectKind.REGULAR_FILE:
                parts.append(_describe_non_regular_or_missing("baseline", baseline_loaded))
            if input_loaded.kind is not FileObjectKind.REGULAR_FILE:
                parts.append(_describe_non_regular_or_missing("input", input_loaded))
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "input": rel_input,
                    "baseline": rel_baseline,
                    "record_collection_path": collection_path,
                    "baseline_file": {
                        "exists": baseline_loaded.kind is not FileObjectKind.MISSING,
                        "object_type": _file_kind_label(baseline_loaded),
                    },
                    "input_file": {
                        "exists": input_loaded.kind is not FileObjectKind.MISSING,
                        "object_type": _file_kind_label(input_loaded),
                    },
                },
                message=f"Record set preservation failed: {'; '.join(parts)}.",
            )

        baseline_matches = evaluate_json_path(baseline_loaded.document, parsed_path)
        input_matches = evaluate_json_path(input_loaded.document, parsed_path)

        if len(baseline_matches) > 1 or len(input_matches) > 1:
            return _make_error_result(
                run_id=run_id,
                assertion=assertion,
                expected=expected,
                error_type="AmbiguousRecordCollection",
                message=(
                    f"Record collection path '{collection_path}' is ambiguous: resolved "
                    f"{len(baseline_matches)} match{'es' if len(baseline_matches) != 1 else ''} "
                    f"in baseline '{rel_baseline}' and "
                    f"{len(input_matches)} match{'es' if len(input_matches) != 1 else ''} "
                    f"in input '{rel_input}'; expected exactly one array."
                ),
                extra_observed={
                    "baseline": rel_baseline,
                    "input": rel_input,
                    "record_collection_path": collection_path,
                    "baseline_match_count": len(baseline_matches),
                    "input_match_count": len(input_matches),
                },
            )

        b_issue = _describe_collection_resolution_issue("baseline", rel_baseline, baseline_matches)
        i_issue = _describe_collection_resolution_issue("input", rel_input, input_matches)
        if b_issue is not None or i_issue is not None:
            issue_parts = [part for part in (b_issue, i_issue) if part is not None]
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.FAIL,
                expected=expected,
                observed={
                    "input": rel_input,
                    "baseline": rel_baseline,
                    "record_collection_path": collection_path,
                    "baseline_match_count": len(baseline_matches),
                    "input_match_count": len(input_matches),
                    "baseline_collection_type": (
                        json_type_label(baseline_matches[0].value)
                        if len(baseline_matches) == 1
                        else None
                    ),
                    "input_collection_type": (
                        json_type_label(input_matches[0].value)
                        if len(input_matches) == 1
                        else None
                    ),
                },
                message=(
                    f"Record collection path '{collection_path}' failed: "
                    f"{'; '.join(issue_parts)}."
                ),
            )

        baseline_records: Sequence[Any] = baseline_matches[0].value
        input_records: Sequence[Any] = input_matches[0].value
        baseline_analysis = _analyze_record_collection(
            baseline_records,
            side="baseline",
            identity_key=identity_key,
        )
        input_analysis = _analyze_record_collection(
            input_records,
            side="input",
            identity_key=identity_key,
        )

        baseline_keys = set(baseline_analysis.records_by_key.keys())
        input_keys = set(input_analysis.records_by_key.keys())
        missing_keys = sorted(baseline_keys - input_keys, key=lambda key: key.sort_key())
        added_keys = sorted(input_keys - baseline_keys, key=lambda key: key.sort_key())
        common_unique_keys = sorted(
            set(baseline_analysis.unique_records.keys())
            & set(input_analysis.unique_records.keys()),
            key=lambda key: key.sort_key(),
        )

        (
            missing_field_count,
            changed_field_count,
            missing_field_examples,
            changed_field_examples,
        ) = _compare_preserved_fields(
            common_unique_keys,
            baseline_analysis.unique_records,
            input_analysis.unique_records,
            preserve_fields,
        )

        missing_id_examples = [
            {
                "identity_type": key.kind,
                "identity_preview": format_bounded_json_preview(key.value),
                "baseline_indices": [
                    idx
                    for idx, _ in baseline_analysis.records_by_key[key][:MAX_PREVIEW_ITEMS]
                ],
            }
            for key in missing_keys[:MAX_RECORD_DIAGNOSTIC_EXAMPLES]
        ]
        added_id_examples = [
            {
                "identity_type": key.kind,
                "identity_preview": format_bounded_json_preview(key.value),
                "input_indices": [
                    idx
                    for idx, _ in input_analysis.records_by_key[key][:MAX_PREVIEW_ITEMS]
                ],
            }
            for key in added_keys[:MAX_RECORD_DIAGNOSTIC_EXAMPLES]
        ]

        duplicate_entries_all: list[dict[str, Any]] = []
        for side, analysis in (("baseline", baseline_analysis), ("input", input_analysis)):
            for key in analysis.duplicate_keys:
                entries = analysis.records_by_key[key]
                duplicate_entries_all.append(
                    {
                        "side": side,
                        "identity_type": key.kind,
                        "identity_preview": format_bounded_json_preview(key.value),
                        "occurrences": len(entries),
                        "indices": [idx for idx, _ in entries[:MAX_PREVIEW_ITEMS]],
                        "indices_truncated": len(entries) > MAX_PREVIEW_ITEMS,
                    }
                )
        total_duplicate_count = len(duplicate_entries_all)

        non_object_all = baseline_analysis.non_object_records + input_analysis.non_object_records
        invalid_id_all = baseline_analysis.invalid_identities + input_analysis.invalid_identities

        observed: dict[str, Any] = {
            "input": rel_input,
            "baseline": rel_baseline,
            "record_collection_path": collection_path,
            "identity_key": identity_key,
            "baseline_record_count": baseline_analysis.record_count,
            "input_record_count": input_analysis.record_count,
            "baseline_unique_identity_count": len(baseline_analysis.unique_records),
            "input_unique_identity_count": len(input_analysis.unique_records),
            "unique_identity_count": len(common_unique_keys),
            "missing_identity_count": len(missing_keys),
            "added_identity_count": len(added_keys),
            "baseline_duplicate_identity_count": len(baseline_analysis.duplicate_keys),
            "input_duplicate_identity_count": len(input_analysis.duplicate_keys),
            "duplicate_identity_count": total_duplicate_count,
            "non_object_record_count": len(non_object_all),
            "invalid_identity_count": len(invalid_id_all),
            "missing_preserved_field_count": missing_field_count,
            "preserved_field_mismatch_count": changed_field_count,
            "missing_ids": missing_id_examples,
            "missing_ids_truncated": len(missing_keys) > MAX_RECORD_DIAGNOSTIC_EXAMPLES,
            "added_ids": added_id_examples,
            "added_ids_truncated": len(added_keys) > MAX_RECORD_DIAGNOSTIC_EXAMPLES,
            "duplicate_ids": duplicate_entries_all[:MAX_RECORD_DIAGNOSTIC_EXAMPLES],
            "duplicate_ids_truncated": total_duplicate_count > MAX_RECORD_DIAGNOSTIC_EXAMPLES,
            "non_object_records": list(non_object_all[:MAX_RECORD_DIAGNOSTIC_EXAMPLES]),
            "non_object_records_truncated": len(non_object_all) > MAX_RECORD_DIAGNOSTIC_EXAMPLES,
            "invalid_identities": list(invalid_id_all[:MAX_RECORD_DIAGNOSTIC_EXAMPLES]),
            "invalid_identities_truncated": len(invalid_id_all) > MAX_RECORD_DIAGNOSTIC_EXAMPLES,
            "missing_fields": missing_field_examples,
            "missing_fields_truncated": missing_field_count > MAX_RECORD_DIAGNOSTIC_EXAMPLES,
            "changed_fields": changed_field_examples,
            "changed_fields_truncated": changed_field_count > MAX_RECORD_DIAGNOSTIC_EXAMPLES,
        }

        passed = (
            not missing_keys
            and not added_keys
            and total_duplicate_count == 0
            and not non_object_all
            and not invalid_id_all
            and missing_field_count == 0
            and changed_field_count == 0
        )

        if passed:
            unique_count = len(common_unique_keys)
            if unique_count == 0:
                msg = (
                    f"Record set preserved at '{collection_path}' between "
                    f"'{rel_baseline}' and '{rel_input}' (0 records)."
                )
            else:
                msg = (
                    f"Record set preserved at '{collection_path}' between "
                    f"'{rel_baseline}' and '{rel_input}' ({unique_count} "
                    f"record{'s' if unique_count != 1 else ''}, "
                    f"{len(preserve_fields)} preserved "
                    f"field{'s' if len(preserve_fields) != 1 else ''})."
                )
            return make_assertion_result(
                run_id=run_id,
                assertion=assertion,
                status=AssertionStatus.PASS,
                expected=expected,
                observed=observed,
                message=msg,
            )

        summary_parts: list[str] = []
        if missing_keys:
            summary_parts.append(f"{len(missing_keys)} missing")
        if added_keys:
            summary_parts.append(f"{len(added_keys)} added")
        if total_duplicate_count:
            summary_parts.append(f"{total_duplicate_count} duplicate")
        if non_object_all:
            summary_parts.append(f"{len(non_object_all)} non-object")
        if invalid_id_all:
            summary_parts.append(f"{len(invalid_id_all)} invalid-id")
        if missing_field_count:
            summary_parts.append(
                f"{missing_field_count} missing preserved "
                f"field{'s' if missing_field_count != 1 else ''}"
            )
        if changed_field_count:
            summary_parts.append(
                f"{changed_field_count} changed preserved "
                f"field{'s' if changed_field_count != 1 else ''}"
            )

        msg = (
            f"Record set preservation failed at '{collection_path}' between "
            f"'{rel_baseline}' ({baseline_analysis.record_count} records) and "
            f"'{rel_input}' ({input_analysis.record_count} records): "
            f"{', '.join(summary_parts)}."
        )
        return make_assertion_result(
            run_id=run_id,
            assertion=assertion,
            status=AssertionStatus.FAIL,
            expected=expected,
            observed=observed,
            message=msg,
        )


_DEFAULT_JSON_ADAPTER = JsonAssertionAdapter()


def evaluate_json_assertion(
    assertion: PlannedAssertion,
    staging_root: Path | str,
    run_id: str,
) -> AssertionResult:
    """Evaluates a planned v1 JSON assertion against a quiescent staging root."""
    return _DEFAULT_JSON_ADAPTER.evaluate(assertion, staging_root, run_id)
