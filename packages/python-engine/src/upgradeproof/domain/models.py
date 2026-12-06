"""Typed immutable domain models for projects, releases, runs, assertions, and artifacts."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, ClassVar

from upgradeproof.contracts.loader import compute_canonical_contract_sha256
from upgradeproof.contracts.models import InstallerAdapter
from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.statuses import (
    ArtifactKind,
    ArtifactTrustStatus,
    AssertionStatus,
    ExecutionMode,
    RunLifecycleStatus,
    TestVerdict,
    validate_status_and_verdict,
)
from upgradeproof.security.paths import PathValidationError, validate_relative_path

_ENTITY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_APP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$")
_SHA256_RE = re.compile(r"^(?:sha256:)?([a-fA-F0-9]{64})$")
_EVENT_TYPE_RE = re.compile(r"^[a-z][a-z0-9._-]{1,63}$")
_MEDIA_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$")


def validate_identifier(value: Any, *, field: str) -> str:
    """Validates a stable entity identifier (2-64 safe identifier chars, no traversal/whitespace)."""
    if not isinstance(value, str):
        raise DomainValidationError(field, f"expected string identifier, got {type(value).__name__}")
    if not _ENTITY_ID_RE.fullmatch(value) or ".." in value:
        raise DomainValidationError(
            field,
            f"invalid identifier {value!r}; expected 2-64 chars matching ^[A-Za-z0-9][A-Za-z0-9._-]{{1,63}}$ without '..'",
        )
    return value


def validate_application_id(value: Any, *, field: str = "application_id") -> str:
    """Validates a stable reverse-DNS or application identifier (3-128 chars)."""
    if not isinstance(value, str):
        raise DomainValidationError(field, f"expected string application_id, got {type(value).__name__}")
    if not _APP_ID_RE.fullmatch(value) or ".." in value:
        raise DomainValidationError(
            field,
            f"invalid application_id {value!r}; expected 3-128 chars matching ^[A-Za-z0-9][A-Za-z0-9._-]{{2,127}}$ without '..'",
        )
    return value


def validate_version(value: Any, *, field: str = "version") -> str:
    """Validates a non-empty release version string (1-64 chars)."""
    if not isinstance(value, str):
        raise DomainValidationError(field, f"expected string version, got {type(value).__name__}")
    if not _VERSION_RE.fullmatch(value):
        raise DomainValidationError(
            field,
            f"invalid version {value!r}; expected 1-64 chars matching ^[A-Za-z0-9][A-Za-z0-9.+_-]{{0,63}}$",
        )
    return value


def validate_non_empty_text(value: Any, *, field: str, max_length: int = 512) -> str:
    """Validates a non-empty, printable string without control characters."""
    if not isinstance(value, str):
        raise DomainValidationError(field, f"expected string, got {type(value).__name__}")
    if not value.strip():
        raise DomainValidationError(field, "must not be empty or whitespace-only")
    if len(value) > max_length:
        raise DomainValidationError(field, f"length {len(value)} exceeds maximum {max_length}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise DomainValidationError(field, "must not contain control characters")
    return value


def validate_strict_int(value: Any, *, field: str, minimum: int = 0) -> int:
    """Validates an integer (explicitly rejecting booleans) >= `minimum`."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise DomainValidationError(field, f"expected integer, got {type(value).__name__}")
    if value < minimum:
        raise DomainValidationError(field, f"value {value} must be >= {minimum}")
    return value


def validate_strict_bool(value: Any, *, field: str) -> bool:
    """Validates a strict boolean without implicit truthy/int coercion."""
    if not isinstance(value, bool):
        raise DomainValidationError(field, f"expected boolean, got {type(value).__name__}")
    return value


def normalize_sha256(value: Any, *, field: str = "sha256") -> str:
    """Validates and normalizes a SHA-256 digest to canonical `sha256:<64-lowercase-hex>`."""
    if not isinstance(value, str):
        raise DomainValidationError(field, f"expected SHA-256 string, got {type(value).__name__}")
    match = _SHA256_RE.fullmatch(value)
    if match is None:
        raise DomainValidationError(
            field,
            f"invalid SHA-256 digest {value!r}; expected 64 hex chars with optional 'sha256:' prefix",
        )
    return f"sha256:{match.group(1).lower()}"


def parse_utc_timestamp(value: Any, *, field: str) -> datetime:
    """Parses a timezone-aware datetime or RFC 3339 string and normalizes to UTC."""
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise DomainValidationError(field, "datetime must be timezone-aware (UTC)")
        return value.astimezone(timezone.utc)

    if isinstance(value, str):
        if not value.strip():
            raise DomainValidationError(field, "timestamp string must not be empty")
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError as exc:
            raise DomainValidationError(field, f"invalid ISO 8601 / RFC 3339 timestamp {value!r}") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise DomainValidationError(field, f"timestamp {value!r} must include explicit UTC/timezone offset")
        return parsed.astimezone(timezone.utc)

    raise DomainValidationError(field, f"expected datetime or ISO 8601 string, got {type(value).__name__}")


def format_utc_timestamp(dt: datetime) -> str:
    """Formats a UTC datetime as canonical RFC 3339 (`...Z`)."""
    utc_dt = parse_utc_timestamp(dt, field="timestamp")
    iso = utc_dt.isoformat()
    if iso.endswith("+00:00"):
        return f"{iso[:-6]}Z"
    return iso


def _validate_safe_rel_path(value: Any, *, field: str) -> str:
    if not isinstance(value, str):
        raise DomainValidationError(field, f"expected relative path string, got {type(value).__name__}")
    try:
        return validate_relative_path(value).normalized_posix
    except PathValidationError as exc:
        raise DomainValidationError(field, exc.reason) from exc


def _freeze_json_value(value: Any, *, field: str) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DomainValidationError(field, "JSON numbers must be finite (NaN/Infinity forbidden)")
        return value
    if isinstance(value, Mapping):
        frozen: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise DomainValidationError(field, f"JSON object keys must be strings, got {type(k).__name__}")
            frozen[k] = _freeze_json_value(v, field=f"{field}.{k}")
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json_value(item, field=f"{field}[]") for item in value)
    raise DomainValidationError(
        field,
        f"value of type {type(value).__name__} is not JSON-serializable",
    )


def _freeze_json_mapping(value: Any, *, field: str) -> MappingProxyType[str, Any]:
    if value is None:
        return MappingProxyType({})
    if not isinstance(value, Mapping):
        raise DomainValidationError(field, f"expected JSON object mapping, got {type(value).__name__}")
    frozen = _freeze_json_value(value, field=field)
    assert isinstance(frozen, MappingProxyType)
    return frozen


def _thaw_json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw_json_value(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_json_value(item) for item in value]
    return value


def _parse_enum(enum_cls: type[Any], value: Any, *, field: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(item.value for item in enum_cls)
        raise DomainValidationError(
            field,
            f"invalid value {value!r}; expected one of: {allowed}",
        ) from exc


def _require_mapping(data: Any, *, model_name: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise DomainValidationError("$", f"{model_name}.from_dict expected mapping, got {type(data).__name__}")
    return data


def _require_key(data: Mapping[str, Any], key: str, *, model_name: str) -> Any:
    if key not in data:
        raise DomainValidationError(key, f"missing required field '{key}' on {model_name}")
    return data[key]


@dataclass(frozen=True, slots=True)
class Project:
    """Tracked desktop application project (`DATA_MODEL.md`: `projects`)."""

    id: str
    name: str
    application_id: str
    project_root: str
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", validate_identifier(self.id, field="id"))
        object.__setattr__(self, "name", validate_non_empty_text(self.name, field="name", max_length=256))
        object.__setattr__(self, "application_id", validate_application_id(self.application_id))
        object.__setattr__(
            self,
            "project_root",
            validate_non_empty_text(self.project_root, field="project_root", max_length=1024),
        )
        created = parse_utc_timestamp(self.created_at, field="created_at")
        updated = parse_utc_timestamp(self.updated_at, field="updated_at")
        if updated < created:
            raise DomainValidationError("updated_at", "updated_at must be >= created_at")
        object.__setattr__(self, "created_at", created)
        object.__setattr__(self, "updated_at", updated)

        if self.archived_at is not None:
            archived = parse_utc_timestamp(self.archived_at, field="archived_at")
            if archived < created:
                raise DomainValidationError("archived_at", "archived_at must be >= created_at")
            object.__setattr__(self, "archived_at", archived)

    def with_archived(self, archived_at: datetime | str) -> Project:
        """Returns a new archived `Project` snapshot with validated monotonic timestamps."""
        ts = parse_utc_timestamp(archived_at, field="archived_at")
        updated = ts if ts > self.updated_at else self.updated_at
        return Project(
            id=self.id,
            name=self.name,
            application_id=self.application_id,
            project_root=self.project_root,
            created_at=self.created_at,
            updated_at=updated,
            archived_at=ts,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "application_id": self.application_id,
            "project_root": self.project_root,
            "created_at": format_utc_timestamp(self.created_at),
            "updated_at": format_utc_timestamp(self.updated_at),
            "archived_at": format_utc_timestamp(self.archived_at) if self.archived_at else None,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Project:
        mapping = _require_mapping(data, model_name="Project")
        return cls(
            id=_require_key(mapping, "id", model_name="Project"),
            name=_require_key(mapping, "name", model_name="Project"),
            application_id=_require_key(mapping, "application_id", model_name="Project"),
            project_root=_require_key(mapping, "project_root", model_name="Project"),
            created_at=_require_key(mapping, "created_at", model_name="Project"),
            updated_at=_require_key(mapping, "updated_at", model_name="Project"),
            archived_at=mapping.get("archived_at"),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> Project:
        return cls.from_dict(json.loads(raw_json))


@dataclass(frozen=True, slots=True)
class ContractSnapshot:
    """Immutable stored contract snapshot referenced by runs (`DATA_MODEL.md`: `contract_snapshots`)."""

    id: str
    project_id: str
    schema_version: int
    sha256: str
    content_json: str
    created_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", validate_identifier(self.id, field="id"))
        object.__setattr__(self, "project_id", validate_identifier(self.project_id, field="project_id"))
        object.__setattr__(
            self,
            "schema_version",
            validate_strict_int(self.schema_version, field="schema_version", minimum=1),
        )
        normalized_digest = normalize_sha256(self.sha256, field="sha256")
        object.__setattr__(self, "sha256", normalized_digest)

        if not isinstance(self.content_json, str) or not self.content_json.strip():
            raise DomainValidationError("content_json", "content_json must be a non-empty JSON string")
        try:
            decoded = json.loads(self.content_json)
        except json.JSONDecodeError as exc:
            raise DomainValidationError("content_json", f"invalid JSON in contract snapshot: {exc.msg}") from exc
        if not isinstance(decoded, dict):
            raise DomainValidationError("content_json", "contract snapshot JSON root must be an object")

        computed_digest = compute_canonical_contract_sha256(decoded)
        if computed_digest != normalized_digest:
            raise DomainValidationError(
                "sha256",
                f"digest mismatch: expected {computed_digest} for content_json, got {normalized_digest}",
            )
        object.__setattr__(self, "created_at", parse_utc_timestamp(self.created_at, field="created_at"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "project_id": self.project_id,
            "schema_version": self.schema_version,
            "sha256": self.sha256,
            "content_json": self.content_json,
            "created_at": format_utc_timestamp(self.created_at),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContractSnapshot:
        mapping = _require_mapping(data, model_name="ContractSnapshot")
        return cls(
            id=_require_key(mapping, "id", model_name="ContractSnapshot"),
            project_id=_require_key(mapping, "project_id", model_name="ContractSnapshot"),
            schema_version=_require_key(mapping, "schema_version", model_name="ContractSnapshot"),
            sha256=_require_key(mapping, "sha256", model_name="ContractSnapshot"),
            content_json=_require_key(mapping, "content_json", model_name="ContractSnapshot"),
            created_at=_require_key(mapping, "created_at", model_name="ContractSnapshot"),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> ContractSnapshot:
        return cls.from_dict(json.loads(raw_json))


@dataclass(frozen=True, slots=True)
class Release:
    """Persisted release installer artifact metadata (`DATA_MODEL.md`: `releases`)."""

    id: str
    project_id: str
    version: str
    artifact_relative_path: str
    artifact_sha256: str
    artifact_size_bytes: int
    installer_adapter: InstallerAdapter
    created_at: datetime

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", validate_identifier(self.id, field="id"))
        object.__setattr__(self, "project_id", validate_identifier(self.project_id, field="project_id"))
        object.__setattr__(self, "version", validate_version(self.version, field="version"))
        object.__setattr__(
            self,
            "artifact_relative_path",
            _validate_safe_rel_path(self.artifact_relative_path, field="artifact_relative_path"),
        )
        object.__setattr__(
            self,
            "artifact_sha256",
            normalize_sha256(self.artifact_sha256, field="artifact_sha256"),
        )
        object.__setattr__(
            self,
            "artifact_size_bytes",
            validate_strict_int(self.artifact_size_bytes, field="artifact_size_bytes", minimum=0),
        )
        object.__setattr__(
            self,
            "installer_adapter",
            _parse_enum(InstallerAdapter, self.installer_adapter, field="installer_adapter"),
        )
        object.__setattr__(self, "created_at", parse_utc_timestamp(self.created_at, field="created_at"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "project_id": self.project_id,
            "version": self.version,
            "artifact_relative_path": self.artifact_relative_path,
            "artifact_sha256": self.artifact_sha256,
            "artifact_size_bytes": self.artifact_size_bytes,
            "installer_adapter": self.installer_adapter.value,
            "created_at": format_utc_timestamp(self.created_at),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Release:
        mapping = _require_mapping(data, model_name="Release")
        return cls(
            id=_require_key(mapping, "id", model_name="Release"),
            project_id=_require_key(mapping, "project_id", model_name="Release"),
            version=_require_key(mapping, "version", model_name="Release"),
            artifact_relative_path=_require_key(mapping, "artifact_relative_path", model_name="Release"),
            artifact_sha256=_require_key(mapping, "artifact_sha256", model_name="Release"),
            artifact_size_bytes=_require_key(mapping, "artifact_size_bytes", model_name="Release"),
            installer_adapter=_require_key(mapping, "installer_adapter", model_name="Release"),
            created_at=_require_key(mapping, "created_at", model_name="Release"),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> Release:
        return cls.from_dict(json.loads(raw_json))


@dataclass(frozen=True, slots=True)
class ReleasePair:
    """Validated previous-to-target release pair belonging to a single project."""

    project_id: str
    from_release: Release
    to_release: Release

    def __post_init__(self) -> None:
        object.__setattr__(self, "project_id", validate_identifier(self.project_id, field="project_id"))
        if not isinstance(self.from_release, Release):
            raise DomainValidationError("from_release", "expected Release instance")
        if not isinstance(self.to_release, Release):
            raise DomainValidationError("to_release", "expected Release instance")
        if self.from_release.project_id != self.project_id:
            raise DomainValidationError(
                "from_release.project_id",
                f"release belongs to project '{self.from_release.project_id}', expected '{self.project_id}'",
            )
        if self.to_release.project_id != self.project_id:
            raise DomainValidationError(
                "to_release.project_id",
                f"release belongs to project '{self.to_release.project_id}', expected '{self.project_id}'",
            )
        if self.from_release.id == self.to_release.id:
            raise DomainValidationError(
                "to_release.id",
                f"cannot upgrade a release to itself ({self.to_release.id!r})",
            )
        if self.from_release.version == self.to_release.version:
            raise DomainValidationError(
                "to_release.version",
                f"from_release and to_release must not share identical version {self.to_release.version!r}",
            )


@dataclass(frozen=True, slots=True)
class AssertionResult:
    """Evaluated outcome of a single continuity assertion (`DATA_MODEL.md`: `assertion_results`)."""

    id: str
    run_id: str
    assertion_id: str
    status: AssertionStatus
    required: bool
    expected: Any
    observed: Any
    message: str
    evidence_ids: tuple[str, ...] = ()
    duration_ms: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", validate_identifier(self.id, field="id"))
        object.__setattr__(self, "run_id", validate_identifier(self.run_id, field="run_id"))
        object.__setattr__(self, "assertion_id", validate_identifier(self.assertion_id, field="assertion_id"))
        object.__setattr__(self, "status", _parse_enum(AssertionStatus, self.status, field="status"))
        object.__setattr__(self, "required", validate_strict_bool(self.required, field="required"))
        object.__setattr__(self, "expected", _freeze_json_value(self.expected, field="expected"))
        object.__setattr__(self, "observed", _freeze_json_value(self.observed, field="observed"))
        object.__setattr__(
            self,
            "message",
            validate_non_empty_text(self.message, field="message", max_length=2048),
        )

        if not isinstance(self.evidence_ids, (tuple, list)):
            raise DomainValidationError("evidence_ids", "expected sequence of evidence identifiers")
        validated_ids: list[str] = []
        seen: set[str] = set()
        for idx, eid in enumerate(self.evidence_ids):
            clean = validate_identifier(eid, field=f"evidence_ids[{idx}]")
            if clean in seen:
                raise DomainValidationError(f"evidence_ids[{idx}]", f"duplicate evidence id {clean!r}")
            seen.add(clean)
            validated_ids.append(clean)
        object.__setattr__(self, "evidence_ids", tuple(validated_ids))

        if self.duration_ms is not None:
            object.__setattr__(
                self,
                "duration_ms",
                validate_strict_int(self.duration_ms, field="duration_ms", minimum=0),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "run_id": self.run_id,
            "assertion_id": self.assertion_id,
            "status": self.status.value,
            "required": self.required,
            "expected": _thaw_json_value(self.expected),
            "observed": _thaw_json_value(self.observed),
            "message": self.message,
            "evidence_ids": list(self.evidence_ids),
            "duration_ms": self.duration_ms,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssertionResult:
        mapping = _require_mapping(data, model_name="AssertionResult")
        return cls(
            id=_require_key(mapping, "id", model_name="AssertionResult"),
            run_id=_require_key(mapping, "run_id", model_name="AssertionResult"),
            assertion_id=_require_key(mapping, "assertion_id", model_name="AssertionResult"),
            status=_require_key(mapping, "status", model_name="AssertionResult"),
            required=_require_key(mapping, "required", model_name="AssertionResult"),
            expected=_require_key(mapping, "expected", model_name="AssertionResult"),
            observed=_require_key(mapping, "observed", model_name="AssertionResult"),
            message=_require_key(mapping, "message", model_name="AssertionResult"),
            evidence_ids=tuple(mapping.get("evidence_ids", ())),
            duration_ms=mapping.get("duration_ms"),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> AssertionResult:
        return cls.from_dict(json.loads(raw_json))


@dataclass(frozen=True, slots=True)
class RunEvent:
    """Monotonically sequenced lifecycle event for a run (`DATA_MODEL.md`: `run_events`)."""

    id: str
    run_id: str
    sequence: int
    occurred_at: datetime
    event_type: str
    payload: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", validate_identifier(self.id, field="id"))
        object.__setattr__(self, "run_id", validate_identifier(self.run_id, field="run_id"))
        object.__setattr__(self, "sequence", validate_strict_int(self.sequence, field="sequence", minimum=1))
        object.__setattr__(self, "occurred_at", parse_utc_timestamp(self.occurred_at, field="occurred_at"))
        if not isinstance(self.event_type, str) or not _EVENT_TYPE_RE.fullmatch(self.event_type):
            raise DomainValidationError(
                "event_type",
                f"invalid event_type {self.event_type!r}; expected lowercase dotted identifier",
            )
        object.__setattr__(self, "payload", _freeze_json_mapping(self.payload, field="payload"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "run_id": self.run_id,
            "sequence": self.sequence,
            "occurred_at": format_utc_timestamp(self.occurred_at),
            "event_type": self.event_type,
            "payload": _thaw_json_value(self.payload),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunEvent:
        mapping = _require_mapping(data, model_name="RunEvent")
        return cls(
            id=_require_key(mapping, "id", model_name="RunEvent"),
            run_id=_require_key(mapping, "run_id", model_name="RunEvent"),
            sequence=_require_key(mapping, "sequence", model_name="RunEvent"),
            occurred_at=_require_key(mapping, "occurred_at", model_name="RunEvent"),
            event_type=_require_key(mapping, "event_type", model_name="RunEvent"),
            payload=mapping.get("payload", {}),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> RunEvent:
        return cls.from_dict(json.loads(raw_json))


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    """Tracked evidence or staged artifact metadata (`DATA_MODEL.md`: `artifacts`)."""

    id: str
    run_id: str
    kind: ArtifactKind
    relative_path: str
    sha256: str
    size_bytes: int
    media_type: str
    created_at: datetime
    trusted_status: ArtifactTrustStatus = ArtifactTrustStatus.UNTRUSTED

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", validate_identifier(self.id, field="id"))
        object.__setattr__(self, "run_id", validate_identifier(self.run_id, field="run_id"))
        object.__setattr__(self, "kind", _parse_enum(ArtifactKind, self.kind, field="kind"))
        object.__setattr__(
            self,
            "relative_path",
            _validate_safe_rel_path(self.relative_path, field="relative_path"),
        )
        object.__setattr__(self, "sha256", normalize_sha256(self.sha256, field="sha256"))
        object.__setattr__(
            self,
            "size_bytes",
            validate_strict_int(self.size_bytes, field="size_bytes", minimum=0),
        )
        if not isinstance(self.media_type, str) or not _MEDIA_TYPE_RE.fullmatch(self.media_type):
            raise DomainValidationError(
                "media_type",
                f"invalid media_type {self.media_type!r}; expected RFC media type such as 'application/json'",
            )
        object.__setattr__(
            self,
            "trusted_status",
            _parse_enum(ArtifactTrustStatus, self.trusted_status, field="trusted_status"),
        )
        object.__setattr__(self, "created_at", parse_utc_timestamp(self.created_at, field="created_at"))

    def with_trust_status(self, new_status: ArtifactTrustStatus) -> ArtifactRecord:
        """Controlled trust transition: only `UNTRUSTED -> VALIDATED|REJECTED` is permitted."""
        target = _parse_enum(ArtifactTrustStatus, new_status, field="trusted_status")
        if self.trusted_status is not ArtifactTrustStatus.UNTRUSTED:
            raise DomainValidationError(
                "trusted_status",
                f"cannot transition artifact trust from '{self.trusted_status.value}' to '{target.value}'",
            )
        if target is ArtifactTrustStatus.UNTRUSTED:
            raise DomainValidationError("trusted_status", "cannot transition artifact to 'untrusted'")
        return ArtifactRecord(
            id=self.id,
            run_id=self.run_id,
            kind=self.kind,
            relative_path=self.relative_path,
            sha256=self.sha256,
            size_bytes=self.size_bytes,
            media_type=self.media_type,
            created_at=self.created_at,
            trusted_status=target,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "run_id": self.run_id,
            "kind": self.kind.value,
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "media_type": self.media_type,
            "trusted_status": self.trusted_status.value,
            "created_at": format_utc_timestamp(self.created_at),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ArtifactRecord:
        mapping = _require_mapping(data, model_name="ArtifactRecord")
        return cls(
            id=_require_key(mapping, "id", model_name="ArtifactRecord"),
            run_id=_require_key(mapping, "run_id", model_name="ArtifactRecord"),
            kind=_require_key(mapping, "kind", model_name="ArtifactRecord"),
            relative_path=_require_key(mapping, "relative_path", model_name="ArtifactRecord"),
            sha256=_require_key(mapping, "sha256", model_name="ArtifactRecord"),
            size_bytes=_require_key(mapping, "size_bytes", model_name="ArtifactRecord"),
            media_type=_require_key(mapping, "media_type", model_name="ArtifactRecord"),
            created_at=_require_key(mapping, "created_at", model_name="ArtifactRecord"),
            trusted_status=mapping.get("trusted_status", ArtifactTrustStatus.UNTRUSTED),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> ArtifactRecord:
        return cls.from_dict(json.loads(raw_json))


@dataclass(frozen=True, slots=True)
class RunSummary:
    """Aggregated counts of required and optional assertion results (`REPORT_SCHEMA.md`)."""

    total_assertions: int
    required_passed: int
    required_failed: int
    required_blocked: int
    required_error: int
    required_skipped: int
    optional_passed: int
    optional_failed: int
    optional_blocked: int
    optional_error: int
    optional_skipped: int

    def __post_init__(self) -> None:
        fields = (
            "total_assertions",
            "required_passed",
            "required_failed",
            "required_blocked",
            "required_error",
            "required_skipped",
            "optional_passed",
            "optional_failed",
            "optional_blocked",
            "optional_error",
            "optional_skipped",
        )
        for name in fields:
            object.__setattr__(self, name, validate_strict_int(getattr(self, name), field=name, minimum=0))

        component_sum = (
            self.required_passed
            + self.required_failed
            + self.required_blocked
            + self.required_error
            + self.required_skipped
            + self.optional_passed
            + self.optional_failed
            + self.optional_blocked
            + self.optional_error
            + self.optional_skipped
        )
        if self.total_assertions != component_sum:
            raise DomainValidationError(
                "total_assertions",
                f"total_assertions ({self.total_assertions}) must equal sum of counts ({component_sum})",
            )

    @classmethod
    def from_assertion_results(cls, results: Sequence[AssertionResult]) -> RunSummary:
        counts: dict[tuple[bool, AssertionStatus], int] = {}
        for item in results:
            key = (item.required, item.status)
            counts[key] = counts.get(key, 0) + 1
        return cls(
            total_assertions=len(results),
            required_passed=counts.get((True, AssertionStatus.PASS), 0),
            required_failed=counts.get((True, AssertionStatus.FAIL), 0),
            required_blocked=counts.get((True, AssertionStatus.BLOCKED), 0),
            required_error=counts.get((True, AssertionStatus.ERROR), 0),
            required_skipped=counts.get((True, AssertionStatus.SKIPPED), 0),
            optional_passed=counts.get((False, AssertionStatus.PASS), 0),
            optional_failed=counts.get((False, AssertionStatus.FAIL), 0),
            optional_blocked=counts.get((False, AssertionStatus.BLOCKED), 0),
            optional_error=counts.get((False, AssertionStatus.ERROR), 0),
            optional_skipped=counts.get((False, AssertionStatus.SKIPPED), 0),
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "total_assertions": self.total_assertions,
            "required_passed": self.required_passed,
            "required_failed": self.required_failed,
            "required_blocked": self.required_blocked,
            "required_error": self.required_error,
            "required_skipped": self.required_skipped,
            "optional_passed": self.optional_passed,
            "optional_failed": self.optional_failed,
            "optional_blocked": self.optional_blocked,
            "optional_error": self.optional_error,
            "optional_skipped": self.optional_skipped,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunSummary:
        mapping = _require_mapping(data, model_name="RunSummary")
        return cls(
            total_assertions=_require_key(mapping, "total_assertions", model_name="RunSummary"),
            required_passed=_require_key(mapping, "required_passed", model_name="RunSummary"),
            required_failed=_require_key(mapping, "required_failed", model_name="RunSummary"),
            required_blocked=_require_key(mapping, "required_blocked", model_name="RunSummary"),
            required_error=_require_key(mapping, "required_error", model_name="RunSummary"),
            required_skipped=_require_key(mapping, "required_skipped", model_name="RunSummary"),
            optional_passed=_require_key(mapping, "optional_passed", model_name="RunSummary"),
            optional_failed=_require_key(mapping, "optional_failed", model_name="RunSummary"),
            optional_blocked=_require_key(mapping, "optional_blocked", model_name="RunSummary"),
            optional_error=_require_key(mapping, "optional_error", model_name="RunSummary"),
            optional_skipped=_require_key(mapping, "optional_skipped", model_name="RunSummary"),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> RunSummary:
        return cls.from_dict(json.loads(raw_json))


@dataclass(frozen=True, slots=True)
class TestRun:
    """Immutable snapshot of a single upgrade continuity test run (`DATA_MODEL.md`: `test_runs`)."""

    __test__: ClassVar[bool] = False

    id: str
    project_id: str
    contract_snapshot_id: str
    from_release_id: str
    to_release_id: str
    status: RunLifecycleStatus
    verdict: TestVerdict | None
    execution_mode: ExecutionMode
    started_at: datetime
    finished_at: datetime | None = None
    environment: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    manifest_sha256: str | None = None
    error_code: str | None = None
    error_summary: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", validate_identifier(self.id, field="id"))
        object.__setattr__(self, "project_id", validate_identifier(self.project_id, field="project_id"))
        object.__setattr__(
            self,
            "contract_snapshot_id",
            validate_identifier(self.contract_snapshot_id, field="contract_snapshot_id"),
        )
        from_id = validate_identifier(self.from_release_id, field="from_release_id")
        to_id = validate_identifier(self.to_release_id, field="to_release_id")
        if from_id == to_id:
            raise DomainValidationError(
                "to_release_id",
                f"from_release_id and to_release_id must differ ({to_id!r})",
            )
        object.__setattr__(self, "from_release_id", from_id)
        object.__setattr__(self, "to_release_id", to_id)

        status = _parse_enum(RunLifecycleStatus, self.status, field="status")
        object.__setattr__(self, "status", status)

        verdict = (
            _parse_enum(TestVerdict, self.verdict, field="verdict")
            if self.verdict is not None
            else None
        )
        object.__setattr__(self, "verdict", verdict)

        mode = _parse_enum(ExecutionMode, self.execution_mode, field="execution_mode")
        object.__setattr__(self, "execution_mode", mode)

        validate_status_and_verdict(status, verdict, mode)

        started = parse_utc_timestamp(self.started_at, field="started_at")
        object.__setattr__(self, "started_at", started)

        if status.is_active:
            if self.finished_at is not None:
                raise DomainValidationError(
                    "finished_at",
                    f"active run status '{status.value}' must not set finished_at",
                )
        else:
            if self.finished_at is None:
                raise DomainValidationError(
                    "finished_at",
                    f"terminal run status '{status.value}' requires finished_at",
                )
            finished = parse_utc_timestamp(self.finished_at, field="finished_at")
            if finished < started:
                raise DomainValidationError("finished_at", "finished_at must be >= started_at")
            object.__setattr__(self, "finished_at", finished)

        object.__setattr__(
            self,
            "environment",
            _freeze_json_mapping(self.environment, field="environment"),
        )

        if self.manifest_sha256 is not None:
            object.__setattr__(
                self,
                "manifest_sha256",
                normalize_sha256(self.manifest_sha256, field="manifest_sha256"),
            )

        if self.error_code is not None:
            object.__setattr__(
                self,
                "error_code",
                validate_non_empty_text(self.error_code, field="error_code", max_length=64),
            )
        if self.error_summary is not None:
            object.__setattr__(
                self,
                "error_summary",
                validate_non_empty_text(self.error_summary, field="error_summary", max_length=2048),
            )

    @property
    def duration_ms(self) -> int | None:
        """Returns elapsed run time in milliseconds when `finished_at` is set."""
        if self.finished_at is None:
            return None
        delta = self.finished_at - self.started_at
        return int(round(delta.total_seconds() * 1000))

    @classmethod
    def create_initial(
        cls,
        *,
        id: str,
        project_id: str,
        contract_snapshot_id: str,
        from_release_id: str,
        to_release_id: str,
        execution_mode: ExecutionMode,
        started_at: datetime | str,
        environment: Mapping[str, Any] | None = None,
    ) -> TestRun:
        """Creates a new `CREATED` run with no final verdict yet."""
        return cls(
            id=id,
            project_id=project_id,
            contract_snapshot_id=contract_snapshot_id,
            from_release_id=from_release_id,
            to_release_id=to_release_id,
            status=RunLifecycleStatus.CREATED,
            verdict=None,
            execution_mode=execution_mode,
            started_at=parse_utc_timestamp(started_at, field="started_at"),
            finished_at=None,
            environment=environment if environment is not None else MappingProxyType({}),
        )

    def validate_relationships(
        self,
        *,
        project: Project,
        contract_snapshot: ContractSnapshot,
        from_release: Release,
        to_release: Release,
    ) -> ReleasePair:
        """Verifies all foreign keys and release pair consistency for this run."""
        if self.project_id != project.id:
            raise DomainValidationError(
                "project_id",
                f"run references project '{self.project_id}', got '{project.id}'",
            )
        if contract_snapshot.id != self.contract_snapshot_id:
            raise DomainValidationError(
                "contract_snapshot_id",
                f"run references snapshot '{self.contract_snapshot_id}', got '{contract_snapshot.id}'",
            )
        if contract_snapshot.project_id != project.id:
            raise DomainValidationError(
                "contract_snapshot.project_id",
                f"snapshot belongs to project '{contract_snapshot.project_id}', expected '{project.id}'",
            )
        if from_release.id != self.from_release_id:
            raise DomainValidationError(
                "from_release_id",
                f"run references from_release '{self.from_release_id}', got '{from_release.id}'",
            )
        if to_release.id != self.to_release_id:
            raise DomainValidationError(
                "to_release_id",
                f"run references to_release '{self.to_release_id}', got '{to_release.id}'",
            )
        return ReleasePair(
            project_id=project.id,
            from_release=from_release,
            to_release=to_release,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "project_id": self.project_id,
            "contract_snapshot_id": self.contract_snapshot_id,
            "from_release_id": self.from_release_id,
            "to_release_id": self.to_release_id,
            "status": self.status.value,
            "verdict": self.verdict.value if self.verdict is not None else None,
            "execution_mode": self.execution_mode.value,
            "started_at": format_utc_timestamp(self.started_at),
            "finished_at": format_utc_timestamp(self.finished_at) if self.finished_at else None,
            "environment": _thaw_json_value(self.environment),
            "manifest_sha256": self.manifest_sha256,
            "error_code": self.error_code,
            "error_summary": self.error_summary,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, allow_nan=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TestRun:
        mapping = _require_mapping(data, model_name="TestRun")
        return cls(
            id=_require_key(mapping, "id", model_name="TestRun"),
            project_id=_require_key(mapping, "project_id", model_name="TestRun"),
            contract_snapshot_id=_require_key(mapping, "contract_snapshot_id", model_name="TestRun"),
            from_release_id=_require_key(mapping, "from_release_id", model_name="TestRun"),
            to_release_id=_require_key(mapping, "to_release_id", model_name="TestRun"),
            status=_require_key(mapping, "status", model_name="TestRun"),
            verdict=mapping.get("verdict"),
            execution_mode=_require_key(mapping, "execution_mode", model_name="TestRun"),
            started_at=_require_key(mapping, "started_at", model_name="TestRun"),
            finished_at=mapping.get("finished_at"),
            environment=mapping.get("environment", {}),
            manifest_sha256=mapping.get("manifest_sha256"),
            error_code=mapping.get("error_code"),
            error_summary=mapping.get("error_summary"),
        )

    @classmethod
    def from_json(cls, raw_json: str) -> TestRun:
        return cls.from_dict(json.loads(raw_json))
