"""Canonical JSON report export, schema loading, and v1 validation APIs (UP-020)."""

from upgradeproof.reporting.errors import (
    ReportConfigurationError,
    ReportExportError,
    ReportExportIssue,
    ReportRelationshipError,
    ReportSchemaError,
    ReportSchemaValidationError,
    ReportSerializationError,
    ReportValidationError,
)
from upgradeproof.reporting.exporter import (
    ReportExporter,
    build_report_document,
    export_report_json,
    serialize_report_json,
)
from upgradeproof.reporting.schema import (
    DEFAULT_REPORT_SCHEMA_ENV_VAR,
    MAX_REPORT_SCHEMA_BYTES,
    SUPPORTED_REPORT_SCHEMA_VERSION,
    LoadedReportSchema,
    ReportSchemaConfig,
    build_report_format_checker,
    check_rfc3339_datetime,
    clear_report_schema_cache,
    default_report_v1_schema_path,
    load_report_schema,
    resolve_schema_config,
    validate_report_document,
)

__all__ = [
    "DEFAULT_REPORT_SCHEMA_ENV_VAR",
    "LoadedReportSchema",
    "MAX_REPORT_SCHEMA_BYTES",
    "ReportConfigurationError",
    "ReportExportError",
    "ReportExportIssue",
    "ReportExporter",
    "ReportRelationshipError",
    "ReportSchemaConfig",
    "ReportSchemaError",
    "ReportSchemaValidationError",
    "ReportSerializationError",
    "ReportValidationError",
    "SUPPORTED_REPORT_SCHEMA_VERSION",
    "build_report_document",
    "build_report_format_checker",
    "check_rfc3339_datetime",
    "clear_report_schema_cache",
    "default_report_v1_schema_path",
    "export_report_json",
    "load_report_schema",
    "resolve_schema_config",
    "serialize_report_json",
    "validate_report_document",
]
