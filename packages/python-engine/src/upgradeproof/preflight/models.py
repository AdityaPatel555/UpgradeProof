"""Pure, host-independent preflight readiness models and deterministic aggregation (UP-022)."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum, StrEnum
from types import MappingProxyType
from typing import Any

from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.models import (
    format_utc_timestamp,
    parse_utc_timestamp,
    validate_identifier,
    validate_non_empty_text,
    validate_strict_bool,
)
from upgradeproof.preflight.errors import PreflightValidationError

MAX_CAPABILITY_NAME_LENGTH: int = 128
MAX_CAPABILITY_MESSAGE_LENGTH: int = 512
MAX_PREFLIGHT_SUMMARY_LENGTH: int = 512
MAX_PREFLIGHT_CAPABILITIES: int = 64
MAX_CAPABILITY_VALUE_DEPTH: int = 4
MAX_CAPABILITY_VALUE_ITEMS: int = 32
MAX_CAPABILITY_VALUE_KEY_LENGTH: int = 128
MAX_CAPABILITY_VALUE_STR_LENGTH: int = 512
MAX_CAPABILITY_VALUE_JSON_BYTES: int = 2048
MAX_PREFLIGHT_JSON_BYTES: int = 262_144

_CAPABILITY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"id", "name", "state", "required", "message", "expected", "observed"}
)
_PREFLIGHT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"evaluated_at", "status", "can_execute", "summary", "capabilities"}
)


class PreflightStatus(StrEnum):
    """Aggregate host readiness outcome derived from preflight capability records."""

    READY = "READY"
    DEGRADED = "DEGRADED"
    BLOCKED = "BLOCKED"

    @property
    def can_execute(self) -> bool:
        """Returns True only when required host prerequisites are satisfied (`READY` or `DEGRADED`)."""
        return self is not PreflightStatus.BLOCKED


class CapabilityState(StrEnum):
    """Observed availability state of a single preflight capability check."""

    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"
    UNKNOWN = "UNKNOWN"


def _validate_capability_id(value: Any, *, field: str = "id") -> str:
    try:
        return validate_identifier(value, field=field)
    except DomainValidationError as exc:
        raise PreflightValidationError(exc.field, exc.reason) from exc


def _validate_text(value: Any, *, field: str, max_length: int) -> str:
    try:
        return validate_non_empty_text(value, field=field, max_length=max_length)
    except DomainValidationError as exc:
        raise PreflightValidationError(exc.field, exc.reason) from exc


def _validate_bool(value: Any, *, field: str) -> bool:
    try:
        return validate_strict_bool(value, field=field)
    except DomainValidationError as exc:
        raise PreflightValidationError(exc.field, exc.reason) from exc


def _parse_utc(value: Any, *, field: str) -> datetime:
    try:
        return parse_utc_timestamp(value, field=field)
    except DomainValidationError as exc:
        raise PreflightValidationError(exc.field, exc.reason) from exc


def _parse_preflight_enum(enum_cls: type[StrEnum], value: Any, *, field: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, Enum) or not isinstance(value, str):
        allowed = ", ".join(item.value for item in enum_cls)
        raise PreflightValidationError(
            field,
            f"invalid value {value!r}; expected one of: {allowed}",
        )
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(item.value for item in enum_cls)
        raise PreflightValidationError(
            field,
            f"invalid value {value!r}; expected one of: {allowed}",
        ) from exc


def _thaw_json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw_json_value(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_json_value(item) for item in value]
    return value


def _freeze_bounded_json_value(
    value: Any,
    *,
    field: str,
    depth: int = 0,
    active_ids: set[int] | None = None,
) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int) and not isinstance(value, Enum):
        return value
    if isinstance(value, float) and not isinstance(value, Enum):
        if not math.isfinite(value):
            raise PreflightValidationError(
                field,
                "JSON numbers must be finite (NaN/Infinity forbidden)",
            )
        return value
    if isinstance(value, str):
        text = value.value if isinstance(value, StrEnum) else value
        if type(text) is not str:
            raise PreflightValidationError(
                field,
                f"expected JSON string, got {type(value).__name__}",
            )
        if len(text) > MAX_CAPABILITY_VALUE_STR_LENGTH:
            raise PreflightValidationError(
                field,
                f"string length {len(text)} exceeds maximum {MAX_CAPABILITY_VALUE_STR_LENGTH}",
            )
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
            raise PreflightValidationError(field, "must not contain control characters")
        return text

    seen = active_ids if active_ids is not None else set()
    if isinstance(value, Mapping):
        if depth + 1 > MAX_CAPABILITY_VALUE_DEPTH:
            raise PreflightValidationError(
                field,
                f"nesting depth exceeds maximum {MAX_CAPABILITY_VALUE_DEPTH}",
            )
        if len(value) > MAX_CAPABILITY_VALUE_ITEMS:
            raise PreflightValidationError(
                field,
                f"mapping length {len(value)} exceeds maximum {MAX_CAPABILITY_VALUE_ITEMS}",
            )
        obj_id = id(value)
        if obj_id in seen:
            raise PreflightValidationError(field, "circular reference is not JSON-serializable")
        seen.add(obj_id)
        try:
            frozen: dict[str, Any] = {}
            for key, item in value.items():
                if type(key) is not str:
                    raise PreflightValidationError(
                        field,
                        f"JSON object keys must be strings, got {type(key).__name__}",
                    )
                if not key or len(key) > MAX_CAPABILITY_VALUE_KEY_LENGTH:
                    raise PreflightValidationError(
                        field,
                        f"JSON object key length must be 1..{MAX_CAPABILITY_VALUE_KEY_LENGTH}",
                    )
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in key):
                    raise PreflightValidationError(
                        field,
                        "JSON object key must not contain control characters",
                    )
                frozen[key] = _freeze_bounded_json_value(
                    item,
                    field=f"{field}.{key}",
                    depth=depth + 1,
                    active_ids=seen,
                )
            return MappingProxyType(frozen)
        finally:
            seen.remove(obj_id)

    if isinstance(value, (list, tuple)):
        if depth + 1 > MAX_CAPABILITY_VALUE_DEPTH:
            raise PreflightValidationError(
                field,
                f"nesting depth exceeds maximum {MAX_CAPABILITY_VALUE_DEPTH}",
            )
        if len(value) > MAX_CAPABILITY_VALUE_ITEMS:
            raise PreflightValidationError(
                field,
                f"sequence length {len(value)} exceeds maximum {MAX_CAPABILITY_VALUE_ITEMS}",
            )
        obj_id = id(value)
        if obj_id in seen:
            raise PreflightValidationError(field, "circular reference is not JSON-serializable")
        seen.add(obj_id)
        try:
            return tuple(
                _freeze_bounded_json_value(
                    item,
                    field=f"{field}[]",
                    depth=depth + 1,
                    active_ids=seen,
                )
                for item in value
            )
        finally:
            seen.remove(obj_id)

    raise PreflightValidationError(
        field,
        f"value of type {type(value).__name__} is not JSON-serializable",
    )


def _validate_and_freeze_json(value: Any, *, field: str) -> Any:
    frozen = _freeze_bounded_json_value(value, field=field)
    if frozen is not None:
        try:
            encoded = json.dumps(
                _thaw_json_value(frozen),
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        except ValueError as exc:
            raise PreflightValidationError(field, f"invalid JSON value: {exc}") from exc
        if len(encoded) > MAX_CAPABILITY_VALUE_JSON_BYTES:
            raise PreflightValidationError(
                field,
                f"serialized JSON size {len(encoded)} bytes exceeds maximum {MAX_CAPABILITY_VALUE_JSON_BYTES} bytes",
            )
    return frozen


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    decoded: dict[str, Any] = {}
    for key, value in pairs:
        if key in decoded:
            raise PreflightValidationError("$", f"duplicate JSON object key {key!r}")
        decoded[key] = value
    return decoded


def _reject_non_finite_json_constant(token: str) -> Any:
    raise PreflightValidationError("$", f"invalid non-finite JSON constant {token!r}")


def _parse_json_object(raw_json: str, *, model_name: str) -> Mapping[str, Any]:
    if not isinstance(raw_json, str) or not raw_json.strip():
        raise PreflightValidationError("$", f"{model_name}.from_json expected non-empty JSON string")
    encoded_size = len(raw_json.encode("utf-8"))
    if encoded_size > MAX_PREFLIGHT_JSON_BYTES:
        raise PreflightValidationError(
            "$",
            f"{model_name} JSON payload size {encoded_size} bytes exceeds maximum {MAX_PREFLIGHT_JSON_BYTES} bytes",
        )
    try:
        decoded = json.loads(
            raw_json,
            parse_constant=_reject_non_finite_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except PreflightValidationError:
        raise
    except json.JSONDecodeError as exc:
        raise PreflightValidationError("$", f"invalid JSON for {model_name}: {exc.msg}") from exc
    if not isinstance(decoded, Mapping):
        raise PreflightValidationError(
            "$",
            f"{model_name}.from_json expected JSON object, got {type(decoded).__name__}",
        )
    return decoded


def _require_mapping(data: Any, *, model_name: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise PreflightValidationError(
            "$",
            f"{model_name}.from_dict expected mapping, got {type(data).__name__}",
        )
    return data


def _require_key(data: Mapping[str, Any], key: str, *, model_name: str) -> Any:
    if key not in data:
        raise PreflightValidationError(key, f"missing required field '{key}' on {model_name}")
    return data[key]


def _reject_unknown_keys(
    data: Mapping[str, Any],
    *,
    allowed_keys: frozenset[str],
    model_name: str,
) -> None:
    unexpected = sorted(set(data.keys()) - allowed_keys)
    if unexpected:
        raise PreflightValidationError(
            unexpected[0],
            f"unexpected field '{unexpected[0]}' on {model_name}",
        )


@dataclass(frozen=True, slots=True)
class CapabilityRecord:
    """Immutable observation of a single host capability check."""

    id: str
    name: str
    state: CapabilityState
    required: bool
    message: str
    expected: Any = None
    observed: Any = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", _validate_capability_id(self.id, field="id"))
        object.__setattr__(
            self,
            "name",
            _validate_text(self.name, field="name", max_length=MAX_CAPABILITY_NAME_LENGTH),
        )
        object.__setattr__(
            self,
            "state",
            _parse_preflight_enum(CapabilityState, self.state, field="state"),
        )
        object.__setattr__(self, "required", _validate_bool(self.required, field="required"))
        object.__setattr__(
            self,
            "message",
            _validate_text(self.message, field="message", max_length=MAX_CAPABILITY_MESSAGE_LENGTH),
        )
        object.__setattr__(
            self,
            "expected",
            _validate_and_freeze_json(self.expected, field="expected"),
        )
        object.__setattr__(
            self,
            "observed",
            _validate_and_freeze_json(self.observed, field="observed"),
        )

    @property
    def is_available(self) -> bool:
        """Returns True only when the capability state is explicitly `AVAILABLE`."""
        return self.state is CapabilityState.AVAILABLE

    @property
    def blocks_execution(self) -> bool:
        """Returns True if this capability is required and unavailable or unknown."""
        return self.required and self.state is not CapabilityState.AVAILABLE

    @property
    def degrades_execution(self) -> bool:
        """Returns True if this capability is optional and unavailable or unknown."""
        return (not self.required) and self.state is not CapabilityState.AVAILABLE

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "state": self.state.value,
            "required": self.required,
            "message": self.message,
            "expected": _thaw_json_value(self.expected),
            "observed": _thaw_json_value(self.observed),
        }

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CapabilityRecord:
        mapping = _require_mapping(data, model_name="CapabilityRecord")
        _reject_unknown_keys(
            mapping,
            allowed_keys=_CAPABILITY_ALLOWED_KEYS,
            model_name="CapabilityRecord",
        )
        return cls(
            id=_require_key(mapping, "id", model_name="CapabilityRecord"),
            name=_require_key(mapping, "name", model_name="CapabilityRecord"),
            state=_require_key(mapping, "state", model_name="CapabilityRecord"),
            required=_require_key(mapping, "required", model_name="CapabilityRecord"),
            message=_require_key(mapping, "message", model_name="CapabilityRecord"),
            expected=mapping.get("expected"),
            observed=mapping.get("observed"),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> CapabilityRecord:
        return cls.from_dict(_parse_json_object(raw_json, model_name="CapabilityRecord"))


def _validate_capabilities(capabilities: Sequence[CapabilityRecord]) -> tuple[CapabilityRecord, ...]:
    if not isinstance(capabilities, Sequence) or isinstance(capabilities, (str, bytes, bytearray)):
        raise PreflightValidationError(
            "capabilities",
            f"expected sequence of CapabilityRecord items, got {type(capabilities).__name__}",
        )
    if not capabilities:
        raise PreflightValidationError(
            "capabilities",
            "capabilities must not be empty",
        )
    if len(capabilities) > MAX_PREFLIGHT_CAPABILITIES:
        raise PreflightValidationError(
            "capabilities",
            f"capability count {len(capabilities)} exceeds maximum {MAX_PREFLIGHT_CAPABILITIES}",
        )

    seen_ids: dict[str, str] = {}
    validated: list[CapabilityRecord] = []
    for idx, item in enumerate(capabilities):
        if not isinstance(item, CapabilityRecord):
            raise PreflightValidationError(
                f"capabilities[{idx}]",
                f"expected CapabilityRecord, got {type(item).__name__}",
            )
        normalized_key = item.id.lower()
        if normalized_key in seen_ids:
            prior_id = seen_ids[normalized_key]
            if prior_id == item.id:
                reason = f"duplicate capability id {item.id!r}"
            else:
                reason = f"duplicate capability id {item.id!r} (conflicts with {prior_id!r})"
            raise PreflightValidationError(f"capabilities[{idx}].id", reason)
        seen_ids[normalized_key] = item.id
        validated.append(item)
    return tuple(validated)


def _derive_status_from_validated(capabilities: tuple[CapabilityRecord, ...]) -> PreflightStatus:
    has_degraded_optional = False
    for capability in capabilities:
        if capability.required:
            if capability.state is not CapabilityState.AVAILABLE:
                return PreflightStatus.BLOCKED
        elif capability.state is not CapabilityState.AVAILABLE:
            has_degraded_optional = True
    if has_degraded_optional:
        return PreflightStatus.DEGRADED
    return PreflightStatus.READY


def evaluate_preflight_status(capabilities: Sequence[CapabilityRecord]) -> PreflightStatus:
    """Computes the deterministic aggregate readiness status from capability records.

    Aggregation rules:
    1. Empty capability collections are rejected (`PreflightValidationError`) and never treated as `READY`.
    2. Duplicate capability identifiers are rejected (`PreflightValidationError`).
    3. Any required capability that is `UNAVAILABLE` or `UNKNOWN` yields `BLOCKED`.
    4. If all required capabilities are `AVAILABLE` and any optional capability is `UNAVAILABLE` or
       `UNKNOWN`, the aggregate status is `DEGRADED`.
    5. When every recorded capability is `AVAILABLE`, the aggregate status is `READY`.
    """
    validated = _validate_capabilities(capabilities)
    return _derive_status_from_validated(validated)


def _format_id_preview(items: Sequence[CapabilityRecord], *, max_ids: int = 3) -> str:
    ids = [item.id for item in items[:max_ids]]
    remaining = len(items) - len(ids)
    preview = ", ".join(ids)
    if remaining > 0:
        preview = f"{preview} (+{remaining} more)"
    return preview


def _clamp_summary(text: str) -> str:
    if len(text) <= MAX_PREFLIGHT_SUMMARY_LENGTH:
        return text
    truncated = text[: MAX_PREFLIGHT_SUMMARY_LENGTH - 3].rstrip()
    return f"{truncated}..." if truncated else text[:MAX_PREFLIGHT_SUMMARY_LENGTH]


def _build_default_summary(
    status: PreflightStatus,
    capabilities: tuple[CapabilityRecord, ...],
) -> str:
    total = len(capabilities)
    required_count = sum(1 for item in capabilities if item.required)
    optional_count = total - required_count
    if status is PreflightStatus.BLOCKED:
        blocking = [item for item in capabilities if item.blocks_execution]
        preview = _format_id_preview(blocking)
        return _clamp_summary(
            f"Preflight BLOCKED: {len(blocking)} required capability check(s) "
            f"unavailable or unknown ({preview})."
        )
    if status is PreflightStatus.DEGRADED:
        degraded = [item for item in capabilities if item.degrades_execution]
        preview = _format_id_preview(degraded)
        return _clamp_summary(
            f"Preflight DEGRADED: all {required_count} required capability check(s) available; "
            f"{len(degraded)} optional capability check(s) unavailable or unknown ({preview})."
        )
    return _clamp_summary(
        f"Preflight READY: all {total} capability check(s) available "
        f"({required_count} required, {optional_count} optional)."
    )


@dataclass(frozen=True, slots=True)
class PreflightResult:
    """Immutable aggregate preflight readiness evaluation derived from capability records."""

    evaluated_at: datetime
    capabilities: tuple[CapabilityRecord, ...]
    summary: str
    status: PreflightStatus = field(init=False)

    def __init__(
        self,
        evaluated_at: datetime | str,
        capabilities: Sequence[CapabilityRecord],
        summary: str | None = None,
    ) -> None:
        clean_ts = _parse_utc(evaluated_at, field="evaluated_at")
        clean_caps = _validate_capabilities(capabilities)
        derived_status = _derive_status_from_validated(clean_caps)
        if summary is None:
            clean_summary = _build_default_summary(derived_status, clean_caps)
        else:
            clean_summary = _validate_text(
                summary,
                field="summary",
                max_length=MAX_PREFLIGHT_SUMMARY_LENGTH,
            )

        object.__setattr__(self, "evaluated_at", clean_ts)
        object.__setattr__(self, "capabilities", clean_caps)
        object.__setattr__(self, "summary", clean_summary)
        object.__setattr__(self, "status", derived_status)

    @property
    def can_execute(self) -> bool:
        """Returns True when the host satisfies all required capabilities (`READY` or `DEGRADED`)."""
        return self.status.can_execute

    @property
    def blocking_capabilities(self) -> tuple[CapabilityRecord, ...]:
        """Returns required capabilities that are unavailable or unknown, preserving input order."""
        return tuple(item for item in self.capabilities if item.blocks_execution)

    @property
    def degraded_capabilities(self) -> tuple[CapabilityRecord, ...]:
        """Returns optional capabilities that are unavailable or unknown, preserving input order."""
        return tuple(item for item in self.capabilities if item.degrades_execution)

    def get_capability(self, capability_id: str) -> CapabilityRecord | None:
        """Finds a recorded capability by exact identifier, returning None when absent."""
        for item in self.capabilities:
            if item.id == capability_id:
                return item
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "evaluated_at": format_utc_timestamp(self.evaluated_at),
            "status": self.status.value,
            "can_execute": self.can_execute,
            "summary": self.summary,
            "capabilities": [item.to_dict() for item in self.capabilities],
        }

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PreflightResult:
        mapping = _require_mapping(data, model_name="PreflightResult")
        _reject_unknown_keys(
            mapping,
            allowed_keys=_PREFLIGHT_ALLOWED_KEYS,
            model_name="PreflightResult",
        )
        raw_evaluated_at = _require_key(mapping, "evaluated_at", model_name="PreflightResult")
        raw_capabilities = _require_key(mapping, "capabilities", model_name="PreflightResult")
        if not isinstance(raw_capabilities, Sequence) or isinstance(
            raw_capabilities, (str, bytes, bytearray)
        ):
            raise PreflightValidationError(
                "capabilities",
                f"expected sequence of capability records, got {type(raw_capabilities).__name__}",
            )
        if len(raw_capabilities) > MAX_PREFLIGHT_CAPABILITIES:
            raise PreflightValidationError(
                "capabilities",
                f"capability count {len(raw_capabilities)} exceeds maximum {MAX_PREFLIGHT_CAPABILITIES}",
            )

        parsed_capabilities: list[CapabilityRecord] = []
        for idx, raw_item in enumerate(raw_capabilities):
            try:
                parsed_capabilities.append(CapabilityRecord.from_dict(raw_item))
            except PreflightValidationError as exc:
                field_path = (
                    f"capabilities[{idx}]"
                    if exc.field == "$"
                    else f"capabilities[{idx}].{exc.field}"
                )
                raise PreflightValidationError(field_path, exc.reason) from exc

        summary_arg: str | None = None
        if "summary" in mapping:
            raw_summary = mapping["summary"]
            if raw_summary is None:
                raise PreflightValidationError("summary", "expected string, got NoneType")
            summary_arg = raw_summary

        result = cls(
            evaluated_at=raw_evaluated_at,
            capabilities=parsed_capabilities,
            summary=summary_arg,
        )

        if "status" in mapping:
            supplied_status = _parse_preflight_enum(
                PreflightStatus,
                mapping["status"],
                field="status",
            )
            if supplied_status is not result.status:
                raise PreflightValidationError(
                    "status",
                    f"supplied status '{supplied_status.value}' contradicts derived status '{result.status.value}'",
                )

        if "can_execute" in mapping:
            supplied_can_execute = _validate_bool(mapping["can_execute"], field="can_execute")
            if supplied_can_execute is not result.can_execute:
                raise PreflightValidationError(
                    "can_execute",
                    f"supplied can_execute {supplied_can_execute!r} contradicts derived "
                    f"can_execute {result.can_execute!r} for status '{result.status.value}'",
                )

        return result

    @classmethod
    def from_json(cls, raw_json: str) -> PreflightResult:
        return cls.from_dict(_parse_json_object(raw_json, model_name="PreflightResult"))


def evaluate_preflight(
    capabilities: Sequence[CapabilityRecord],
    *,
    evaluated_at: datetime | str | None = None,
    summary: str | None = None,
) -> PreflightResult:
    """Builds an immutable `PreflightResult` with deterministic status aggregation."""
    timestamp = datetime.now(timezone.utc) if evaluated_at is None else evaluated_at
    return PreflightResult(
        evaluated_at=timestamp,
        capabilities=capabilities,
        summary=summary,
    )
