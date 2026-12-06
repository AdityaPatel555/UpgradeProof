"""Reusable schema configuration, safe caching, and Draft 2020-12 validation for v1 reports."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Mapping
import copy
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
import threading
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker, ValidationError
from jsonschema.exceptions import SchemaError

from upgradeproof.reporting.errors import (
    ReportConfigurationError,
    ReportExportIssue,
    ReportSchemaError,
    ReportSchemaValidationError,
    sanitize_report_error_text,
)

SUPPORTED_REPORT_SCHEMA_VERSION: int = 1
DEFAULT_REPORT_SCHEMA_ENV_VAR: str = "UPGRADEPROOF_REPORT_SCHEMA_PATH"
MAX_REPORT_SCHEMA_BYTES: int = 1_048_576  # 1 MiB safety bound
_SCHEMA_FILENAME_TEMPLATE: str = "upgradeproof.report.v{version}.schema.json"
_EXPECTED_DRAFT_URI: str = "https://json-schema.org/draft/2020-12/schema"
_MAX_CACHED_SCHEMAS: int = 8

_RFC3339_DT_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:[Zz]|[+-][0-9]{2}:[0-9]{2})$"
)

_CACHE_LOCK = threading.RLock()
_SCHEMA_CACHE: OrderedDict[tuple[str, int, int, int], LoadedReportSchema] = OrderedDict()


def check_rfc3339_datetime(instance: object) -> bool:
    """Validates RFC 3339 date-time format including calendar validity and explicit offset."""
    if not isinstance(instance, str):
        return True
    if _RFC3339_DT_RE.fullmatch(instance) is None:
        raise ValueError(f"invalid RFC 3339 date-time: {instance!r}")
    # Python's datetime.fromisoformat rejects leap-second ':60'; normalize ':60' to ':59' for calendar check.
    normalized = re.sub(r":60(?=(?:\.[0-9]+)?(?:[Zz]|[+-]))", ":59", instance)
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"missing timezone offset in date-time: {instance!r}")
    return True


def build_report_format_checker() -> FormatChecker:
    """Builds a `jsonschema.FormatChecker` with deterministic RFC 3339 `date-time` checking."""
    checker = FormatChecker()
    checker.checks("date-time", ValueError)(check_rfc3339_datetime)
    return checker


def _validate_supported_version(version: Any, *, field: str = "report_schema_version") -> int:
    if isinstance(version, bool) or not isinstance(version, int):
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            "Report schema version must be an integer.",
            [
                ReportExportIssue(
                    path=f"$.{field}",
                    reason=f"expected integer, got {type(version).__name__}",
                )
            ],
        )
    if version != SUPPORTED_REPORT_SCHEMA_VERSION:
        raise ReportConfigurationError(
            "REPORT_SCHEMA_VERSION_UNSUPPORTED",
            f"Unsupported report schema version {version}.",
            [
                ReportExportIssue(
                    path=f"$.{field}",
                    reason=(
                        f"unsupported report_schema_version {version}; "
                        f"expected {SUPPORTED_REPORT_SCHEMA_VERSION}"
                    ),
                )
            ],
        )
    return version


def _validate_config_path(raw: Any, *, field_name: str) -> Path:
    if isinstance(raw, Path):
        text = str(raw)
    elif isinstance(raw, str):
        text = raw
    else:
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            f"Invalid {field_name} configuration.",
            [
                ReportExportIssue(
                    path=f"config.{field_name}",
                    reason=f"expected Path or string, got {type(raw).__name__}",
                )
            ],
        )

    if not text.strip():
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            f"Invalid {field_name} configuration.",
            [
                ReportExportIssue(
                    path=f"config.{field_name}",
                    reason="path must not be empty or whitespace-only",
                )
            ],
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            f"Invalid {field_name} configuration.",
            [
                ReportExportIssue(
                    path=f"config.{field_name}",
                    reason="path must not contain control characters",
                )
            ],
        )
    return Path(text)


def default_report_v1_schema_path() -> Path:
    """Locates the repository development schema path when running from a source checkout.

    Callers in packaged runtimes should supply explicit `ReportSchemaConfig` or `schema_path`
    rather than assuming the repository root exists.
    """
    current = Path(__file__).resolve()
    for parent in current.parents:
        candidate = parent / "packages" / "reports" / _SCHEMA_FILENAME_TEMPLATE.format(
            version=SUPPORTED_REPORT_SCHEMA_VERSION
        )
        if candidate.is_file():
            return candidate
    raise ReportConfigurationError(
        "REPORT_CONFIGURATION_ERROR",
        "Report schema location must be explicitly configured.",
        [
            ReportExportIssue(
                path="config.schema_path",
                reason="development workspace report schema was not found; pass explicit schema configuration",
            )
        ],
    )


@dataclass(frozen=True, slots=True)
class ReportSchemaConfig:
    """Explicit schema location and version configuration for report validation/export."""

    schema_path: Path | None = None
    schema_dir: Path | None = None
    report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        validated_version = _validate_supported_version(
            self.report_schema_version,
            field="report_schema_version",
        )
        object.__setattr__(self, "report_schema_version", validated_version)

        has_path = self.schema_path is not None
        has_dir = self.schema_dir is not None
        if has_path == has_dir:
            reason = (
                "specify exactly one of 'schema_path' or 'schema_dir', not both"
                if has_path
                else "specify either 'schema_path' or 'schema_dir'"
            )
            raise ReportConfigurationError(
                "REPORT_CONFIGURATION_ERROR",
                "Invalid report schema configuration.",
                [ReportExportIssue(path="config", reason=reason)],
            )

        if self.schema_path is not None:
            object.__setattr__(
                self,
                "schema_path",
                _validate_config_path(self.schema_path, field_name="schema_path"),
            )
        if self.schema_dir is not None:
            object.__setattr__(
                self,
                "schema_dir",
                _validate_config_path(self.schema_dir, field_name="schema_dir"),
            )

    @property
    def resolved_schema_path(self) -> Path:
        """Returns the configured schema file path (without exposing it in error strings)."""
        if self.schema_path is not None:
            return self.schema_path
        assert self.schema_dir is not None
        filename = _SCHEMA_FILENAME_TEMPLATE.format(version=self.report_schema_version)
        return self.schema_dir / filename

    @classmethod
    def from_path(
        cls,
        schema_path: Path | str,
        *,
        report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
    ) -> ReportSchemaConfig:
        """Creates a schema config pointing directly to a schema file path."""
        return cls(
            schema_path=_validate_config_path(schema_path, field_name="schema_path"),
            report_schema_version=report_schema_version,
        )

    @classmethod
    def from_directory(
        cls,
        schema_dir: Path | str,
        *,
        report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
    ) -> ReportSchemaConfig:
        """Creates a schema config resolving versioned schemas under `schema_dir`."""
        return cls(
            schema_dir=_validate_config_path(schema_dir, field_name="schema_dir"),
            report_schema_version=report_schema_version,
        )

    @classmethod
    def from_env(
        cls,
        env_var: str = DEFAULT_REPORT_SCHEMA_ENV_VAR,
        *,
        report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
    ) -> ReportSchemaConfig:
        """Creates a schema config from an explicit environment variable."""
        if not isinstance(env_var, str) or not env_var.strip():
            raise ReportConfigurationError(
                "REPORT_CONFIGURATION_ERROR",
                "Invalid environment variable name for report schema configuration.",
                [ReportExportIssue(path="config.env_var", reason="expected non-empty string")],
            )
        raw_value = os.environ.get(env_var)
        if raw_value is None or not raw_value.strip():
            raise ReportConfigurationError(
                "REPORT_CONFIGURATION_ERROR",
                "Report schema environment variable is not configured.",
                [
                    ReportExportIssue(
                        path="config.schema_path",
                        reason=f"environment variable '{env_var}' is unset or empty",
                    )
                ],
            )
        return cls.from_path(raw_value, report_schema_version=report_schema_version)

    @classmethod
    def from_workspace_default(
        cls,
        *,
        report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
    ) -> ReportSchemaConfig:
        """Creates a config using the repository checkout schema (dev/testing convenience)."""
        _validate_supported_version(report_schema_version, field="report_schema_version")
        return cls.from_path(
            default_report_v1_schema_path(),
            report_schema_version=report_schema_version,
        )


def resolve_schema_config(
    *,
    schema_config: ReportSchemaConfig | None = None,
    schema_path: Path | str | None = None,
    report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
) -> ReportSchemaConfig:
    """Resolves explicit schema configuration without assuming a repository checkout."""
    validated_version = _validate_supported_version(
        report_schema_version,
        field="report_schema_version",
    )
    if schema_config is not None and schema_path is not None:
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            "Ambiguous report schema configuration.",
            [
                ReportExportIssue(
                    path="config",
                    reason="provide either 'schema_config' or 'schema_path', not both",
                )
            ],
        )
    if schema_config is not None:
        if not isinstance(schema_config, ReportSchemaConfig):
            raise ReportConfigurationError(
                "REPORT_CONFIGURATION_ERROR",
                "Invalid report schema configuration object.",
                [
                    ReportExportIssue(
                        path="config.schema_config",
                        reason=f"expected ReportSchemaConfig, got {type(schema_config).__name__}",
                    )
                ],
            )
        if schema_config.report_schema_version != validated_version:
            raise ReportConfigurationError(
                "REPORT_CONFIGURATION_ERROR",
                "Conflicting report schema versions in exporter configuration.",
                [
                    ReportExportIssue(
                        path="config.report_schema_version",
                        reason=(
                            f"schema_config version {schema_config.report_schema_version} "
                            f"does not match requested version {validated_version}"
                        ),
                    )
                ],
            )
        return schema_config
    if schema_path is not None:
        return ReportSchemaConfig.from_path(
            schema_path,
            report_schema_version=validated_version,
        )
    raise ReportConfigurationError(
        "REPORT_CONFIGURATION_ERROR",
        "Report schema location must be explicitly configured.",
        [
            ReportExportIssue(
                path="config",
                reason="provide 'schema_config' or 'schema_path'",
            )
        ],
    )


@dataclass(frozen=True, slots=True)
class LoadedReportSchema:
    """Validated, compiled Draft 2020-12 schema and validator cached safely for reuse."""

    version: int
    _schema: dict[str, Any]
    validator: Draft202012Validator

    @property
    def schema(self) -> dict[str, Any]:
        """Returns an isolated deep copy so callers cannot mutate the cached schema."""
        return copy.deepcopy(self._schema)


def clear_report_schema_cache() -> None:
    """Clears the in-process parsed schema and validator cache."""
    with _CACHE_LOCK:
        _SCHEMA_CACHE.clear()


def _parse_and_compile_schema(target: Path, *, expected_version: int) -> LoadedReportSchema:
    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        raise ReportSchemaError(
            "REPORT_SCHEMA_IO_ERROR",
            "Configured report schema file could not be read.",
            [ReportExportIssue(path="$schema", reason=f"read failed ({type(exc).__name__})")],
        ) from exc

    if len(raw_bytes) == 0:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Configured report schema file is empty.",
            [ReportExportIssue(path="$schema", reason="schema payload must not be empty")],
        )
    if len(raw_bytes) > MAX_REPORT_SCHEMA_BYTES:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Configured report schema exceeds maximum allowed size.",
            [
                ReportExportIssue(
                    path="$schema",
                    reason=f"schema size {len(raw_bytes)} bytes exceeds limit {MAX_REPORT_SCHEMA_BYTES} bytes",
                )
            ],
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Configured report schema is not valid UTF-8.",
            [ReportExportIssue(path="$schema", reason=f"UTF-8 decode error at byte {exc.start}")],
        ) from exc

    try:
        decoded = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Configured report schema contains malformed JSON.",
            [
                ReportExportIssue(
                    path="$schema",
                    reason=f"JSON syntax error at line {exc.lineno}, column {exc.colno}: {exc.msg}",
                )
            ],
        ) from exc

    if not isinstance(decoded, dict):
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Report schema root must be a JSON object.",
            [ReportExportIssue(path="$schema", reason=f"expected object, got {type(decoded).__name__}")],
        )

    dialect = decoded.get("$schema")
    if dialect != _EXPECTED_DRAFT_URI:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Report schema must declare JSON Schema Draft 2020-12 dialect.",
            [
                ReportExportIssue(
                    path="$schema.$schema",
                    reason=f"expected Draft 2020-12 dialect {_EXPECTED_DRAFT_URI!r}",
                )
            ],
        )

    try:
        Draft202012Validator.check_schema(decoded)
    except SchemaError as exc:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Configured report schema is not a valid Draft 2020-12 schema.",
            [
                ReportExportIssue(
                    path="$schema",
                    reason=sanitize_report_error_text(exc.message, max_length=256),
                )
            ],
        ) from exc

    properties = decoded.get("properties")
    version_prop = properties.get("report_schema_version") if isinstance(properties, dict) else None
    schema_const = version_prop.get("const") if isinstance(version_prop, dict) else None
    if isinstance(schema_const, bool) or not isinstance(schema_const, int):
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Report schema must define integer constant 'properties.report_schema_version.const'.",
            [
                ReportExportIssue(
                    path="$schema.properties.report_schema_version.const",
                    reason="missing or non-integer report_schema_version constant",
                )
            ],
        )
    if schema_const != expected_version:
        raise ReportSchemaError(
            "REPORT_SCHEMA_VERSION_UNSUPPORTED",
            f"Report schema declares unsupported version {schema_const}.",
            [
                ReportExportIssue(
                    path="$schema.properties.report_schema_version.const",
                    reason=f"unsupported schema version {schema_const}; expected {expected_version}",
                )
            ],
        )

    validator = Draft202012Validator(decoded, format_checker=build_report_format_checker())
    return LoadedReportSchema(
        version=expected_version,
        _schema=copy.deepcopy(decoded),
        validator=validator,
    )


def load_report_schema(config: ReportSchemaConfig) -> LoadedReportSchema:
    """Loads, validates, and caches the configured report schema (fail-closed)."""
    if not isinstance(config, ReportSchemaConfig):
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            "Invalid report schema configuration object.",
            [
                ReportExportIssue(
                    path="config",
                    reason=f"expected ReportSchemaConfig, got {type(config).__name__}",
                )
            ],
        )

    target = config.resolved_schema_path
    try:
        st = target.stat()
    except FileNotFoundError as exc:
        raise ReportSchemaError(
            "REPORT_SCHEMA_NOT_FOUND",
            "Configured report schema file was not found.",
            [ReportExportIssue(path="$schema", reason="configured schema file does not exist")],
        ) from exc
    except OSError as exc:
        raise ReportSchemaError(
            "REPORT_SCHEMA_IO_ERROR",
            "Configured report schema file could not be accessed.",
            [ReportExportIssue(path="$schema", reason=f"stat failed ({type(exc).__name__})")],
        ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise ReportSchemaError(
            "REPORT_SCHEMA_IO_ERROR",
            "Configured report schema location is not a regular file.",
            [ReportExportIssue(path="$schema", reason="expected a regular schema file")],
        )
    if st.st_size == 0:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Configured report schema file is empty.",
            [ReportExportIssue(path="$schema", reason="schema file is empty")],
        )
    if st.st_size > MAX_REPORT_SCHEMA_BYTES:
        raise ReportSchemaError(
            "REPORT_SCHEMA_INVALID",
            "Configured report schema exceeds maximum allowed size.",
            [
                ReportExportIssue(
                    path="$schema",
                    reason=f"schema size {st.st_size} bytes exceeds limit {MAX_REPORT_SCHEMA_BYTES} bytes",
                )
            ],
        )

    cache_key = (
        str(target.resolve()),
        st.st_mtime_ns,
        st.st_size,
        config.report_schema_version,
    )
    with _CACHE_LOCK:
        cached = _SCHEMA_CACHE.get(cache_key)
        if cached is not None:
            _SCHEMA_CACHE.move_to_end(cache_key)
            return cached

    loaded = _parse_and_compile_schema(target, expected_version=config.report_schema_version)
    with _CACHE_LOCK:
        existing = _SCHEMA_CACHE.get(cache_key)
        if existing is not None:
            _SCHEMA_CACHE.move_to_end(cache_key)
            return existing
        _SCHEMA_CACHE[cache_key] = loaded
        while len(_SCHEMA_CACHE) > _MAX_CACHED_SCHEMAS:
            _SCHEMA_CACHE.popitem(last=False)
    return loaded


def _format_json_path(parts: Iterable[str | int]) -> str:
    result = "$"
    for part in parts:
        if isinstance(part, int):
            result += f"[{part}]"
        else:
            result += f".{part}"
    return result


def _format_schema_validation_reason(err: ValidationError) -> str:
    # Avoid echoing environment values, long strings, or full object/array dumps into error details.
    if err.absolute_path and err.absolute_path[0] == "environment":
        return sanitize_report_error_text(
            f"environment field failed '{err.validator}' constraint",
            max_length=256,
        )
    if isinstance(err.instance, (dict, list)) and err.validator not in (
        "required",
        "additionalProperties",
        "minItems",
        "maxItems",
    ):
        return sanitize_report_error_text(
            f"value failed '{err.validator}' constraint",
            max_length=256,
        )
    if isinstance(err.instance, str) and len(err.instance) > 64 and err.validator in (
        "pattern",
        "maxLength",
        "minLength",
        "format",
        "anyOf",
        "not",
    ):
        return sanitize_report_error_text(
            f"string value failed '{err.validator}' constraint",
            max_length=256,
        )
    return sanitize_report_error_text(err.message, max_length=256)


def validate_report_document(
    document: Mapping[str, Any],
    *,
    loaded_schema: LoadedReportSchema | None = None,
    schema_config: ReportSchemaConfig | None = None,
    schema_path: Path | str | None = None,
    report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
) -> None:
    """Validates a report dictionary against the configured canonical JSON Schema."""
    if not isinstance(document, Mapping):
        raise ReportSchemaValidationError(
            "REPORT_SCHEMA_VALIDATION_FAILED",
            "Report document must be a JSON object.",
            [ReportExportIssue(path="$", reason=f"expected object, got {type(document).__name__}")],
        )

    raw_version = document.get("report_schema_version")
    if isinstance(raw_version, bool) or not isinstance(raw_version, int):
        raise ReportSchemaValidationError(
            "REPORT_SCHEMA_VALIDATION_FAILED",
            "Report document has invalid 'report_schema_version'.",
            [
                ReportExportIssue(
                    path="$.report_schema_version",
                    reason=f"expected integer report_schema_version, got {type(raw_version).__name__}",
                )
            ],
        )
    if raw_version != report_schema_version:
        raise ReportSchemaValidationError(
            "REPORT_SCHEMA_VERSION_UNSUPPORTED",
            f"Unsupported report_schema_version {raw_version}.",
            [
                ReportExportIssue(
                    path="$.report_schema_version",
                    reason=f"unsupported report_schema_version {raw_version}; expected {report_schema_version}",
                )
            ],
        )

    active_schema = loaded_schema
    if active_schema is None:
        resolved_cfg = resolve_schema_config(
            schema_config=schema_config,
            schema_path=schema_path,
            report_schema_version=report_schema_version,
        )
        active_schema = load_report_schema(resolved_cfg)

    errors = sorted(
        active_schema.validator.iter_errors(document),
        key=lambda item: (_format_json_path(item.absolute_path), item.validator),
    )
    if errors:
        issues = [
            ReportExportIssue(
                path=_format_json_path(err.absolute_path),
                reason=_format_schema_validation_reason(err),
            )
            for err in errors
        ]
        raise ReportSchemaValidationError(
            "REPORT_SCHEMA_VALIDATION_FAILED",
            "Generated report document failed JSON Schema v1 validation.",
            issues,
        )
