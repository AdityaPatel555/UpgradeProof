"""JSON assertion adapter evaluating confined staging JSON evidence (UP-017).

Evaluates the three single-input v1 JSON assertion types:
- `json_path_exists`
- `json_path_equals`
- `json_array_count_equals`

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
from upgradeproof.assertions.files import FileObjectKind
from upgradeproof.contracts.models import AssertionType
from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.models import (
    AssertionResult,
    validate_identifier,
    validate_strict_bool,
    validate_strict_int,
)
from upgradeproof.domain.statuses import AssertionStatus
from upgradeproof.planning.planner import PlannedAssertion
from upgradeproof.security.paths import PathValidationError, is_reparse_or_symlink, validate_relative_path

DEFAULT_MAX_JSON_BYTES: int = 4_194_304  # 4 MiB conservative default input size cap
DEFAULT_JSON_READ_CHUNK_SIZE: int = 65_536  # 64 KiB bounded read buffer
MAX_JSON_PATH_LENGTH: int = 256  # Aligned with upgradeproof.contract.v1.schema.json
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
) -> dict[str, Any]:
    if assertion_type is AssertionType.JSON_PATH_EXISTS:
        return {"input": rel_path, "json_path": json_path, "exists": True}
    if assertion_type is AssertionType.JSON_PATH_EQUALS:
        return {"input": rel_path, "json_path": json_path, "expected": None}
    return {"input": rel_path, "json_path": json_path, "expected_count": None}


def _blocked_expected_payload(assertion: PlannedAssertion) -> dict[str, Any]:
    # Never echo an unvalidated path string that could mirror a host path.
    payload: dict[str, Any] = {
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
) -> AssertionResult:
    return make_assertion_result(
        run_id=run_id,
        assertion=assertion,
        status=AssertionStatus.ERROR,
        expected=expected,
        observed={"error": True, "error_type": error_type},
        message=message,
    )


class JsonAssertionAdapter:
    """Evaluates v1 JSON path and array count assertions against a quiescent staging root."""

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
        """Returns True when `assertion_type` is one of the v1 single-input JSON assertions."""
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

        raw_input = assertion.params.get("input")
        if "input" not in assertion.params or not isinstance(raw_input, str):
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(assertion.type, None),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' ({assertion.type.value}) "
                    "requires a string 'input' parameter."
                ),
            )

        try:
            safe_path = validate_relative_path(raw_input)
        except PathValidationError as exc:
            return _make_blocked_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_blocked_expected_payload(assertion),
                reason_code="UNSAFE_PATH",
                detail=exc.reason,
                message=(
                    f"Blocked assertion '{clean_assertion_id}' ({assertion.type.value}): "
                    f"input path rejected ({exc.reason})."
                ),
            )

        rel_path = safe_path.normalized_posix

        raw_json_path = assertion.params.get("json_path")
        if "json_path" not in assertion.params or not isinstance(raw_json_path, str):
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(assertion.type, rel_path),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' ({assertion.type.value}) "
                    "requires a string 'json_path' parameter."
                ),
            )

        try:
            parsed_path = parse_json_path(raw_json_path)
        except JsonPathError as exc:
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=_error_expected_placeholder(assertion.type, rel_path),
                error_type="InvalidParameter",
                message=(
                    f"Assertion '{clean_assertion_id}' has invalid 'json_path': "
                    f"{exc.reason}"
                ),
            )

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

        try:
            loaded = load_confined_json_file(
                staging_root,
                rel_path,
                max_bytes=self._max_json_bytes,
                chunk_size=self._read_chunk_size,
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
        except JsonSizeLimitError as exc:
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
                extra_observed={
                    "max_bytes": exc.max_bytes,
                    "observed_bytes": exc.observed_bytes,
                },
            )
        except (StagingEvaluationError, JsonInputError) as exc:
            reason_text = exc.reason if exc.reason.endswith(".") else f"{exc.reason}."
            return _make_error_result(
                run_id=clean_run_id,
                assertion=assertion,
                expected=expected,
                error_type=exc.error_type,
                message=(
                    f"Error evaluating assertion '{clean_assertion_id}' for '{rel_path}': "
                    f"{reason_text}"
                ),
            )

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


_DEFAULT_JSON_ADAPTER = JsonAssertionAdapter()


def evaluate_json_assertion(
    assertion: PlannedAssertion,
    staging_root: Path | str,
    run_id: str,
) -> AssertionResult:
    """Evaluates a planned v1 JSON assertion against a quiescent staging root."""
    return _DEFAULT_JSON_ADAPTER.evaluate(assertion, staging_root, run_id)
