"""Canonical v1 JSON report exporter for UpgradeProof domain models (UP-020).

Serialization policy:
- Object keys are sorted lexicographically (`sort_keys=True`) at every nesting level.
- Input sequence order is preserved for `assertions`, `artifacts`, `limitations`,
  `evidence_ids`, and nested JSON arrays inside assertion `expected`/`observed`.
- UTF-8 Unicode characters are emitted directly (`ensure_ascii=False`).
- Non-finite numbers (`NaN`, `Infinity`, `-Infinity`) and non-JSON Python objects are
  rejected (`allow_nan=False`, no `default=` coercion/stringification).
- Default formatting is compact canonical JSON (`separators=(",", ":")`); callers may
  opt into deterministic `indent` (`0 <= indent <= 8`) for human-readable files.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import Enum
import json
import math
from pathlib import Path
from typing import Any

from upgradeproof.contracts.models import InstallerAdapter
from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.models import (
    ArtifactRecord,
    AssertionResult,
    ContractSnapshot,
    Project,
    Release,
    RunSummary,
    TestRun,
    format_utc_timestamp,
    normalize_sha256,
    parse_utc_timestamp,
    validate_identifier,
    validate_non_empty_text,
    validate_strict_bool,
    validate_strict_int,
    validate_version,
)
from upgradeproof.domain.statuses import (
    AssertionStatus,
    ExecutionMode,
    RunLifecycleStatus,
    TestVerdict,
    evaluate_assertion_verdict,
    validate_status_and_verdict,
)
from upgradeproof.reporting.errors import (
    ReportConfigurationError,
    ReportExportIssue,
    ReportRelationshipError,
    ReportSerializationError,
    ReportValidationError,
)
from upgradeproof.reporting.schema import (
    SUPPORTED_REPORT_SCHEMA_VERSION,
    LoadedReportSchema,
    ReportSchemaConfig,
    load_report_schema,
    resolve_schema_config,
    validate_report_document,
)
from upgradeproof.security.paths import PathValidationError, validate_relative_path

_ALLOWLISTED_ENVIRONMENT_FIELDS: tuple[str, ...] = (
    "host_os",
    "host_build",
    "sandbox_adapter",
    "sandbox_network",
)
_MAX_ASSERTIONS: int = 1024
_MAX_ARTIFACTS: int = 1024
_MAX_LIMITATIONS: int = 64
_MAX_LIMITATION_LENGTH: int = 512
_MAX_EVIDENCE_IDS_PER_ASSERTION: int = 128
_MAX_INDENT: int = 8


class _UnsetType:
    """Sentinel distinguishing omitted optional `indent` from explicit `indent=None`."""


_UNSET = _UnsetType()


def _validate_indent(indent: Any) -> int | None:
    if indent is None:
        return None
    if isinstance(indent, bool) or not isinstance(indent, int):
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            "Invalid JSON indentation setting.",
            [
                ReportExportIssue(
                    path="config.indent",
                    reason=f"expected integer or None, got {type(indent).__name__}",
                )
            ],
        )
    if indent < 0 or indent > _MAX_INDENT:
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            "Invalid JSON indentation setting.",
            [
                ReportExportIssue(
                    path="config.indent",
                    reason=f"indent {indent} must be between 0 and {_MAX_INDENT}",
                )
            ],
        )
    return indent


def _validate_engine_version(engine_version: Any) -> str:
    try:
        return validate_version(engine_version, field="engine_version")
    except DomainValidationError as exc:
        raise ReportConfigurationError(
            "REPORT_CONFIGURATION_ERROR",
            "Invalid engine_version configuration.",
            [ReportExportIssue(path="$.environment.engine_version", reason=exc.reason)],
        ) from exc


def _is_non_sequence_collection(value: Any) -> bool:
    return isinstance(value, (str, bytes, bytearray, Mapping)) or not isinstance(value, Sequence)


def _clone_json_value(
    value: Any,
    *,
    field: str,
    allow_frozen_containers: bool,
    _active_ids: set[int] | None = None,
) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return int(value) if isinstance(value, Enum) else value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ReportSerializationError(
                "REPORT_SERIALIZATION_ERROR",
                "Report contains non-finite floating-point value.",
                [ReportExportIssue(path=field, reason="NaN and Infinity values are forbidden")],
            )
        return float(value)
    if isinstance(value, str):
        return value.value if isinstance(value, Enum) else value

    seen = _active_ids if _active_ids is not None else set()
    is_mapping = isinstance(value, Mapping) if allow_frozen_containers else isinstance(value, dict)
    is_sequence = (
        isinstance(value, (list, tuple)) if allow_frozen_containers else isinstance(value, list)
    )
    if not is_mapping and not is_sequence:
        raise ReportSerializationError(
            "REPORT_SERIALIZATION_ERROR",
            "Report contains non-JSON-serializable value.",
            [
                ReportExportIssue(
                    path=field,
                    reason=f"value of type {type(value).__name__} is not valid JSON",
                )
            ],
        )

    obj_id = id(value)
    if obj_id in seen:
        raise ReportSerializationError(
            "REPORT_SERIALIZATION_ERROR",
            "Report contains a circular reference.",
            [ReportExportIssue(path=field, reason="circular reference detected")],
        )
    seen.add(obj_id)
    try:
        if is_mapping:
            cloned_dict: dict[str, Any] = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise ReportSerializationError(
                        "REPORT_SERIALIZATION_ERROR",
                        "JSON object keys must be strings.",
                        [
                            ReportExportIssue(
                                path=field,
                                reason=f"expected string key, got {type(key).__name__}",
                            )
                        ],
                    )
                key_str = key.value if isinstance(key, Enum) else key
                cloned_dict[key_str] = _clone_json_value(
                    item,
                    field=f"{field}.{key_str}",
                    allow_frozen_containers=allow_frozen_containers,
                    _active_ids=seen,
                )
            return cloned_dict

        return [
            _clone_json_value(
                item,
                field=f"{field}[{idx}]",
                allow_frozen_containers=allow_frozen_containers,
                _active_ids=seen,
            )
            for idx, item in enumerate(value)
        ]
    finally:
        seen.remove(obj_id)


def serialize_report_json(
    document: Mapping[str, Any],
    *,
    indent: int | None = None,
) -> str:
    """Serializes a validated report dictionary into canonical deterministic UTF-8 JSON."""
    validated_indent = _validate_indent(indent)
    if not isinstance(document, dict):
        raise ReportSerializationError(
            "REPORT_SERIALIZATION_ERROR",
            "Report root must be a plain JSON object dictionary.",
            [ReportExportIssue(path="$", reason=f"expected dict, got {type(document).__name__}")],
        )

    strict_doc = _clone_json_value(
        document,
        field="$",
        allow_frozen_containers=False,
    )
    try:
        if validated_indent is None:
            return json.dumps(
                strict_doc,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        return json.dumps(
            strict_doc,
            sort_keys=True,
            indent=validated_indent,
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError, OverflowError) as exc:
        raise ReportSerializationError(
            "REPORT_SERIALIZATION_ERROR",
            "Failed to serialize report to canonical JSON.",
            [ReportExportIssue(path="$", reason=type(exc).__name__)],
        ) from exc


def _require_canonical_sha256(value: Any, *, path: str) -> str:
    try:
        normalized = normalize_sha256(value, field=path)
    except DomainValidationError as exc:
        raise ReportValidationError(
            "REPORT_INVALID_SHA256",
            "SHA-256 digest is invalid.",
            [ReportExportIssue(path=path, reason=exc.reason)],
        ) from exc
    if value != normalized:
        raise ReportValidationError(
            "REPORT_INVALID_SHA256",
            "SHA-256 digest must be in canonical 'sha256:<64-lowercase-hex>' form.",
            [ReportExportIssue(path=path, reason="non-canonical SHA-256 digest representation")],
        )
    return normalized


def _validate_input_types(
    *,
    run: Any,
    project: Any,
    contract_snapshot: Any,
    from_release: Any,
    to_release: Any,
    assertion_results: Any,
    artifacts: Any,
    limitations: Any,
    summary: Any,
) -> None:
    checks: tuple[tuple[str, Any, type[Any], str], ...] = (
        ("$.run", run, TestRun, "TestRun"),
        ("$.project", project, Project, "Project"),
        ("$.contract", contract_snapshot, ContractSnapshot, "ContractSnapshot"),
        ("$.upgrade.from_release", from_release, Release, "Release"),
        ("$.upgrade.to_release", to_release, Release, "Release"),
    )
    for path, obj, expected_cls, label in checks:
        if not isinstance(obj, expected_cls):
            raise ReportValidationError(
                "REPORT_INVALID_INPUT",
                f"Invalid input type for {path}.",
                [ReportExportIssue(path=path, reason=f"expected {label}, got {type(obj).__name__}")],
            )

    for seq_path, seq_obj in (
        ("$.assertions", assertion_results),
        ("$.artifacts", artifacts),
        ("$.limitations", limitations),
    ):
        if _is_non_sequence_collection(seq_obj):
            raise ReportValidationError(
                "REPORT_INVALID_INPUT",
                f"Invalid collection type for {seq_path}.",
                [
                    ReportExportIssue(
                        path=seq_path,
                        reason=f"expected sequence, got {type(seq_obj).__name__}",
                    )
                ],
            )

    if summary is not None and not isinstance(summary, RunSummary):
        raise ReportValidationError(
            "REPORT_INVALID_INPUT",
            "Invalid summary override type.",
            [
                ReportExportIssue(
                    path="$.summary",
                    reason=f"expected RunSummary or None, got {type(summary).__name__}",
                )
            ],
        )


def _build_run_section(run: TestRun) -> dict[str, Any]:
    try:
        validate_identifier(run.id, field="run.id")
    except DomainValidationError as exc:
        raise ReportValidationError(
            "REPORT_INVALID_RUN_STATE",
            "Invalid run identifier.",
            [ReportExportIssue(path="$.run.id", reason=exc.reason)],
        ) from exc

    if not isinstance(run.status, RunLifecycleStatus):
        raise ReportValidationError(
            "REPORT_INVALID_RUN_STATE",
            "Run status must be a valid RunLifecycleStatus.",
            [
                ReportExportIssue(
                    path="$.run.status",
                    reason=f"invalid status type {type(run.status).__name__}",
                )
            ],
        )
    if not run.status.is_terminal:
        raise ReportValidationError(
            "REPORT_ACTIVE_RUN_REJECTED",
            f"Cannot export active run with status '{run.status.value}'; only terminal runs may be exported.",
            [
                ReportExportIssue(
                    path="$.run.status",
                    reason=f"active lifecycle status '{run.status.value}' cannot be exported",
                )
            ],
        )
    if not isinstance(run.execution_mode, ExecutionMode):
        raise ReportValidationError(
            "REPORT_INVALID_RUN_STATE",
            "Run execution_mode must be a valid ExecutionMode.",
            [
                ReportExportIssue(
                    path="$.run.execution_mode",
                    reason=f"invalid execution_mode type {type(run.execution_mode).__name__}",
                )
            ],
        )

    try:
        validate_status_and_verdict(run.status, run.verdict, run.execution_mode)
    except DomainValidationError as exc:
        raise ReportValidationError(
            "REPORT_INVALID_RUN_STATE",
            "Run status, verdict, and execution_mode are inconsistent.",
            [ReportExportIssue(path=f"$.run.{exc.field}", reason=exc.reason)],
        ) from exc

    if run.verdict is None or run.finished_at is None:
        raise ReportValidationError(
            "REPORT_INVALID_RUN_STATE",
            "Terminal run is missing final verdict or finished_at timestamp.",
            [ReportExportIssue(path="$.run", reason="terminal run requires verdict and finished_at")],
        )

    try:
        started_utc = parse_utc_timestamp(run.started_at, field="run.started_at")
        finished_utc = parse_utc_timestamp(run.finished_at, field="run.finished_at")
    except DomainValidationError as exc:
        raise ReportValidationError(
            "REPORT_INVALID_TIMESTAMP",
            "Run timestamps are invalid.",
            [ReportExportIssue(path=f"$.{exc.field}", reason=exc.reason)],
        ) from exc

    if finished_utc < started_utc:
        raise ReportValidationError(
            "REPORT_INVALID_TIMESTAMP",
            "Run finished_at precedes started_at.",
            [ReportExportIssue(path="$.run.finished_at", reason="finished_at must be >= started_at")],
        )

    duration_ms = run.duration_ms
    try:
        validated_duration = validate_strict_int(duration_ms, field="run.duration_ms", minimum=0)
    except DomainValidationError as exc:
        raise ReportValidationError(
            "REPORT_INVALID_RUN_STATE",
            "Run duration_ms is invalid.",
            [ReportExportIssue(path="$.run.duration_ms", reason=exc.reason)],
        ) from exc

    return {
        "id": run.id,
        "status": run.status.value,
        "verdict": run.verdict.value,
        "execution_mode": run.execution_mode.value,
        "started_at": format_utc_timestamp(started_utc),
        "finished_at": format_utc_timestamp(finished_utc),
        "duration_ms": validated_duration,
        "error_code": run.error_code,
        "error_summary": run.error_summary,
    }


def _validate_domain_relationships(
    *,
    run: TestRun,
    project: Project,
    contract_snapshot: ContractSnapshot,
    from_release: Release,
    to_release: Release,
) -> None:
    try:
        run.validate_relationships(
            project=project,
            contract_snapshot=contract_snapshot,
            from_release=from_release,
            to_release=to_release,
        )
    except DomainValidationError as exc:
        raise ReportRelationshipError(
            "REPORT_RELATIONSHIP_ERROR",
            "Run, project, contract snapshot, and release entities are inconsistent.",
            [ReportExportIssue(path=f"$.{exc.field}", reason=exc.reason)],
        ) from exc


def _build_project_section(project: Project) -> dict[str, Any]:
    # Project export is strictly allowlisted: never include project_root or host timestamps.
    return {
        "id": project.id,
        "name": project.name,
        "application_id": project.application_id,
    }


def _build_upgrade_section(from_release: Release, to_release: Release) -> dict[str, Any]:
    try:
        from_ver = validate_version(from_release.version, field="upgrade.from_version")
        to_ver = validate_version(to_release.version, field="upgrade.to_version")
    except DomainValidationError as exc:
        raise ReportValidationError(
            "REPORT_INVALID_RELEASE",
            "Release version metadata is invalid.",
            [ReportExportIssue(path=f"$.{exc.field}", reason=exc.reason)],
        ) from exc

    if not isinstance(from_release.installer_adapter, InstallerAdapter):
        raise ReportValidationError(
            "REPORT_INVALID_RELEASE",
            "Invalid from_release installer_adapter.",
            [
                ReportExportIssue(
                    path="$.upgrade.from_installer_adapter",
                    reason=f"expected InstallerAdapter, got {type(from_release.installer_adapter).__name__}",
                )
            ],
        )
    if not isinstance(to_release.installer_adapter, InstallerAdapter):
        raise ReportValidationError(
            "REPORT_INVALID_RELEASE",
            "Invalid to_release installer_adapter.",
            [
                ReportExportIssue(
                    path="$.upgrade.to_installer_adapter",
                    reason=f"expected InstallerAdapter, got {type(to_release.installer_adapter).__name__}",
                )
            ],
        )

    return {
        "from_version": from_ver,
        "to_version": to_ver,
        "from_artifact_sha256": _require_canonical_sha256(
            from_release.artifact_sha256,
            path="$.upgrade.from_artifact_sha256",
        ),
        "to_artifact_sha256": _require_canonical_sha256(
            to_release.artifact_sha256,
            path="$.upgrade.to_artifact_sha256",
        ),
        "from_installer_adapter": from_release.installer_adapter.value,
        "to_installer_adapter": to_release.installer_adapter.value,
    }


def _build_environment_section(run: TestRun, *, engine_version: str) -> dict[str, Any]:
    env_mapping = run.environment
    if not isinstance(env_mapping, Mapping):
        raise ReportValidationError(
            "REPORT_INVALID_ENVIRONMENT",
            "TestRun.environment must be a mapping.",
            [
                ReportExportIssue(
                    path="$.environment",
                    reason=f"expected mapping, got {type(env_mapping).__name__}",
                )
            ],
        )

    # Strict allowlist: never export arbitrary keys (e.g. USERPROFILE, tokens, PATH).
    env_section: dict[str, Any] = {}
    for key in _ALLOWLISTED_ENVIRONMENT_FIELDS:
        if key in env_mapping:
            env_section[key] = _clone_json_value(
                env_mapping[key],
                field=f"$.environment.{key}",
                allow_frozen_containers=True,
            )
        else:
            env_section[key] = None

    adapter = env_section["sandbox_adapter"]
    if run.execution_mode is ExecutionMode.SIMULATED and adapter == ExecutionMode.SANDBOX.value:
        raise ReportValidationError(
            "REPORT_INVALID_ENVIRONMENT",
            "Simulated run must not claim 'windows-sandbox' as sandbox_adapter.",
            [
                ReportExportIssue(
                    path="$.environment.sandbox_adapter",
                    reason="simulated execution_mode cannot declare 'windows-sandbox'",
                )
            ],
        )
    if run.execution_mode is ExecutionMode.SANDBOX and adapter == ExecutionMode.SIMULATED.value:
        raise ReportValidationError(
            "REPORT_INVALID_ENVIRONMENT",
            "Windows Sandbox run must not declare 'simulated' as sandbox_adapter.",
            [
                ReportExportIssue(
                    path="$.environment.sandbox_adapter",
                    reason="windows-sandbox execution_mode cannot declare 'simulated'",
                )
            ],
        )

    env_section["engine_version"] = engine_version
    return env_section


def _build_contract_section(contract_snapshot: ContractSnapshot) -> dict[str, Any]:
    try:
        schema_version = validate_strict_int(
            contract_snapshot.schema_version,
            field="contract.schema_version",
            minimum=1,
        )
    except DomainValidationError as exc:
        raise ReportValidationError(
            "REPORT_INVALID_CONTRACT_SNAPSHOT",
            "Contract snapshot schema_version is invalid.",
            [ReportExportIssue(path="$.contract.schema_version", reason=exc.reason)],
        ) from exc

    return {
        "schema_version": schema_version,
        "sha256": _require_canonical_sha256(
            contract_snapshot.sha256,
            path="$.contract.sha256",
        ),
    }


def _build_artifacts_section(
    artifacts: Sequence[ArtifactRecord],
    *,
    run_id: str,
) -> tuple[list[dict[str, Any]], set[str]]:
    if len(artifacts) > _MAX_ARTIFACTS:
        raise ReportValidationError(
            "REPORT_TOO_MANY_ARTIFACTS",
            f"Artifact count {len(artifacts)} exceeds maximum {_MAX_ARTIFACTS}.",
            [
                ReportExportIssue(
                    path="$.artifacts",
                    reason=f"expected at most {_MAX_ARTIFACTS} artifacts",
                )
            ],
        )

    seen_ids: set[str] = set()
    serialized: list[dict[str, Any]] = []
    for idx, artifact in enumerate(artifacts):
        item_path = f"$.artifacts[{idx}]"
        if not isinstance(artifact, ArtifactRecord):
            raise ReportValidationError(
                "REPORT_INVALID_INPUT",
                f"Invalid artifact entry at {item_path}.",
                [
                    ReportExportIssue(
                        path=item_path,
                        reason=f"expected ArtifactRecord, got {type(artifact).__name__}",
                    )
                ],
            )
        if artifact.run_id != run_id:
            raise ReportRelationshipError(
                "REPORT_ARTIFACT_RUN_MISMATCH",
                f"Artifact '{artifact.id}' belongs to a different run.",
                [
                    ReportExportIssue(
                        path=f"{item_path}.run_id",
                        reason=f"artifact belongs to run '{artifact.run_id}', expected '{run_id}'",
                    )
                ],
            )
        if artifact.id in seen_ids:
            raise ReportValidationError(
                "REPORT_DUPLICATE_ARTIFACT_ID",
                f"Duplicate artifact id '{artifact.id}'.",
                [ReportExportIssue(path=f"{item_path}.id", reason=f"duplicate artifact id '{artifact.id}'")],
            )
        seen_ids.add(artifact.id)

        try:
            safe_rel = validate_relative_path(artifact.relative_path).normalized_posix
        except PathValidationError as exc:
            raise ReportValidationError(
                "REPORT_UNSAFE_ARTIFACT_PATH",
                "Artifact relative_path failed safety validation.",
                [ReportExportIssue(path=f"{item_path}.relative_path", reason=exc.reason)],
            ) from exc
        if artifact.relative_path != safe_rel:
            raise ReportValidationError(
                "REPORT_UNSAFE_ARTIFACT_PATH",
                "Artifact relative_path must be normalized POSIX relative path.",
                [
                    ReportExportIssue(
                        path=f"{item_path}.relative_path",
                        reason="relative_path is not in canonical safe POSIX form",
                    )
                ],
            )

        _require_canonical_sha256(artifact.sha256, path=f"{item_path}.sha256")
        try:
            validate_strict_int(artifact.size_bytes, field="size_bytes", minimum=0)
            parse_utc_timestamp(artifact.created_at, field="created_at")
        except DomainValidationError as exc:
            raise ReportValidationError(
                "REPORT_INVALID_ARTIFACT",
                "Artifact metadata failed validation.",
                [ReportExportIssue(path=item_path, reason=exc.reason)],
            ) from exc

        serialized.append(artifact.to_dict())

    return serialized, seen_ids


def _build_assertions_section(
    assertion_results: Sequence[AssertionResult],
    *,
    run_id: str,
    artifact_ids: set[str],
) -> list[dict[str, Any]]:
    if len(assertion_results) > _MAX_ASSERTIONS:
        raise ReportValidationError(
            "REPORT_TOO_MANY_ASSERTIONS",
            f"Assertion count {len(assertion_results)} exceeds maximum {_MAX_ASSERTIONS}.",
            [
                ReportExportIssue(
                    path="$.assertions",
                    reason=f"expected at most {_MAX_ASSERTIONS} assertion results",
                )
            ],
        )

    seen_result_ids: set[str] = set()
    seen_assertion_ids: set[str] = set()
    serialized: list[dict[str, Any]] = []

    for idx, item in enumerate(assertion_results):
        item_path = f"$.assertions[{idx}]"
        if not isinstance(item, AssertionResult):
            raise ReportValidationError(
                "REPORT_INVALID_INPUT",
                f"Invalid assertion entry at {item_path}.",
                [
                    ReportExportIssue(
                        path=item_path,
                        reason=f"expected AssertionResult, got {type(item).__name__}",
                    )
                ],
            )
        if item.run_id != run_id:
            raise ReportRelationshipError(
                "REPORT_ASSERTION_RUN_MISMATCH",
                f"Assertion result '{item.id}' belongs to a different run.",
                [
                    ReportExportIssue(
                        path=f"{item_path}.run_id",
                        reason=f"assertion belongs to run '{item.run_id}', expected '{run_id}'",
                    )
                ],
            )
        if item.id in seen_result_ids:
            raise ReportValidationError(
                "REPORT_DUPLICATE_ASSERTION_RESULT_ID",
                f"Duplicate assertion result id '{item.id}'.",
                [ReportExportIssue(path=f"{item_path}.id", reason=f"duplicate assertion result id '{item.id}'")],
            )
        seen_result_ids.add(item.id)

        if item.assertion_id in seen_assertion_ids:
            raise ReportValidationError(
                "REPORT_DUPLICATE_ASSERTION_ID",
                f"Duplicate contract assertion_id '{item.assertion_id}'.",
                [
                    ReportExportIssue(
                        path=f"{item_path}.assertion_id",
                        reason=f"duplicate assertion_id '{item.assertion_id}'",
                    )
                ],
            )
        seen_assertion_ids.add(item.assertion_id)

        if not isinstance(item.status, AssertionStatus):
            raise ReportValidationError(
                "REPORT_INVALID_ASSERTION",
                "Assertion status must be a valid AssertionStatus.",
                [
                    ReportExportIssue(
                        path=f"{item_path}.status",
                        reason=f"invalid status type {type(item.status).__name__}",
                    )
                ],
            )
        try:
            required = validate_strict_bool(item.required, field="required")
            if item.duration_ms is not None:
                duration_ms = validate_strict_int(item.duration_ms, field="duration_ms", minimum=0)
            else:
                duration_ms = None
        except DomainValidationError as exc:
            raise ReportValidationError(
                "REPORT_INVALID_ASSERTION",
                "Assertion field validation failed.",
                [ReportExportIssue(path=item_path, reason=exc.reason)],
            ) from exc

        if len(item.evidence_ids) > _MAX_EVIDENCE_IDS_PER_ASSERTION:
            raise ReportValidationError(
                "REPORT_INVALID_ASSERTION",
                "Assertion evidence_ids exceeds maximum allowed entries.",
                [
                    ReportExportIssue(
                        path=f"{item_path}.evidence_ids",
                        reason=f"expected at most {_MAX_EVIDENCE_IDS_PER_ASSERTION} evidence references",
                    )
                ],
            )

        seen_evidence: set[str] = set()
        for e_idx, eid in enumerate(item.evidence_ids):
            if eid in seen_evidence:
                raise ReportValidationError(
                    "REPORT_INVALID_ASSERTION",
                    "Assertion contains duplicate evidence reference.",
                    [
                        ReportExportIssue(
                            path=f"{item_path}.evidence_ids[{e_idx}]",
                            reason=f"duplicate evidence_id '{eid}'",
                        )
                    ],
                )
            seen_evidence.add(eid)
            if eid not in artifact_ids:
                raise ReportRelationshipError(
                    "REPORT_MISSING_EVIDENCE_REFERENCE",
                    f"Assertion '{item.assertion_id}' references missing evidence artifact '{eid}'.",
                    [
                        ReportExportIssue(
                            path=f"{item_path}.evidence_ids[{e_idx}]",
                            reason=f"artifact id '{eid}' is not present in exported artifacts",
                        )
                    ],
                )

        # Deliberate v1 mapping: AssertionResult.to_dict() includes run_id, which is excluded here.
        serialized.append(
            {
                "id": item.id,
                "assertion_id": item.assertion_id,
                "status": item.status.value,
                "required": required,
                "expected": _clone_json_value(
                    item.expected,
                    field=f"{item_path}.expected",
                    allow_frozen_containers=True,
                ),
                "observed": _clone_json_value(
                    item.observed,
                    field=f"{item_path}.observed",
                    allow_frozen_containers=True,
                ),
                "message": item.message,
                "evidence_ids": list(item.evidence_ids),
                "duration_ms": duration_ms,
            }
        )

    return serialized


def _build_and_verify_summary(
    *,
    run: TestRun,
    assertion_results: Sequence[AssertionResult],
    provided_summary: RunSummary | None,
) -> dict[str, int]:
    computed = RunSummary.from_assertion_results(assertion_results)
    if provided_summary is not None and provided_summary != computed:
        raise ReportValidationError(
            "REPORT_SUMMARY_MISMATCH",
            "Provided RunSummary disagrees with exported assertion results.",
            [
                ReportExportIssue(
                    path="$.summary",
                    reason="summary counts do not match RunSummary.from_assertion_results()",
                )
            ],
        )

    if run.status is RunLifecycleStatus.PASSED:
        computed_verdict = evaluate_assertion_verdict(
            assertion_results,
            execution_mode=run.execution_mode,
        )
        if computed_verdict is not TestVerdict.PASS:
            raise ReportValidationError(
                "REPORT_INVALID_PASSED_RUN",
                "PASSED report violates assertion safety invariants.",
                [
                    ReportExportIssue(
                        path="$.assertions",
                        reason=(
                            "PASSED run requires at least one required passing assertion and "
                            f"zero required non-PASS assertions (computed verdict: {computed_verdict.value})"
                        ),
                    )
                ],
            )
        if (
            computed.total_assertions < 1
            or computed.required_passed < 1
            or computed.required_failed != 0
            or computed.required_blocked != 0
            or computed.required_error != 0
            or computed.required_skipped != 0
        ):
            raise ReportValidationError(
                "REPORT_INVALID_PASSED_RUN",
                "PASSED report summary violates required assertion counts.",
                [
                    ReportExportIssue(
                        path="$.summary",
                        reason="PASSED run requires total_assertions >= 1, required_passed >= 1, and zero required failures/blocks/errors/skips",
                    )
                ],
            )

    return computed.to_dict()


def _validate_limitations(limitations: Sequence[str]) -> list[str]:
    if len(limitations) > _MAX_LIMITATIONS:
        raise ReportValidationError(
            "REPORT_INVALID_LIMITATIONS",
            f"Limitations count {len(limitations)} exceeds maximum {_MAX_LIMITATIONS}.",
            [
                ReportExportIssue(
                    path="$.limitations",
                    reason=f"expected at most {_MAX_LIMITATIONS} limitation entries",
                )
            ],
        )

    validated: list[str] = []
    for idx, entry in enumerate(limitations):
        item_path = f"$.limitations[{idx}]"
        # Reject non-string types strictly rather than coercing with str().
        if type(entry) is not str:
            raise ReportValidationError(
                "REPORT_INVALID_LIMITATIONS",
                f"Invalid limitation entry at {item_path}.",
                [
                    ReportExportIssue(
                        path=item_path,
                        reason=f"expected str, got {type(entry).__name__}",
                    )
                ],
            )
        try:
            validated.append(
                validate_non_empty_text(
                    entry,
                    field=item_path,
                    max_length=_MAX_LIMITATION_LENGTH,
                )
            )
        except DomainValidationError as exc:
            raise ReportValidationError(
                "REPORT_INVALID_LIMITATIONS",
                f"Invalid limitation text at {item_path}.",
                [ReportExportIssue(path=item_path, reason=exc.reason)],
            ) from exc
    return validated


def _build_integrity_section(run: TestRun) -> dict[str, str | None]:
    if run.manifest_sha256 is None:
        return {"manifest_sha256": None}
    return {
        "manifest_sha256": _require_canonical_sha256(
            run.manifest_sha256,
            path="$.integrity.manifest_sha256",
        )
    }


def _build_validated_report_document(
    *,
    run: TestRun,
    project: Project,
    contract_snapshot: ContractSnapshot,
    from_release: Release,
    to_release: Release,
    assertion_results: Sequence[AssertionResult],
    artifacts: Sequence[ArtifactRecord],
    limitations: Sequence[str],
    summary: RunSummary | None,
    engine_version: str,
    loaded_schema: LoadedReportSchema,
) -> dict[str, Any]:
    _validate_input_types(
        run=run,
        project=project,
        contract_snapshot=contract_snapshot,
        from_release=from_release,
        to_release=to_release,
        assertion_results=assertion_results,
        artifacts=artifacts,
        limitations=limitations,
        summary=summary,
    )

    run_section = _build_run_section(run)
    _validate_domain_relationships(
        run=run,
        project=project,
        contract_snapshot=contract_snapshot,
        from_release=from_release,
        to_release=to_release,
    )

    project_section = _build_project_section(project)
    upgrade_section = _build_upgrade_section(from_release, to_release)
    environment_section = _build_environment_section(run, engine_version=engine_version)
    contract_section = _build_contract_section(contract_snapshot)
    artifact_section, artifact_ids = _build_artifacts_section(artifacts, run_id=run.id)
    assertion_section = _build_assertions_section(
        assertion_results,
        run_id=run.id,
        artifact_ids=artifact_ids,
    )
    summary_section = _build_and_verify_summary(
        run=run,
        assertion_results=assertion_results,
        provided_summary=summary,
    )
    limitations_section = _validate_limitations(limitations)
    integrity_section = _build_integrity_section(run)

    document: dict[str, Any] = {
        "report_schema_version": loaded_schema.version,
        "run": run_section,
        "project": project_section,
        "upgrade": upgrade_section,
        "environment": environment_section,
        "contract": contract_section,
        "summary": summary_section,
        "assertions": assertion_section,
        "artifacts": artifact_section,
        "limitations": limitations_section,
        "integrity": integrity_section,
    }

    validate_report_document(
        document,
        loaded_schema=loaded_schema,
        report_schema_version=loaded_schema.version,
    )
    return document


class ReportExporter:
    """Validates domain coherence and exports canonical schema-validated v1 JSON reports."""

    def __init__(
        self,
        *,
        engine_version: str,
        schema_config: ReportSchemaConfig | None = None,
        schema_path: Path | str | None = None,
        report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
        indent: int | None = None,
    ) -> None:
        self._engine_version = _validate_engine_version(engine_version)
        self._schema_config = resolve_schema_config(
            schema_config=schema_config,
            schema_path=schema_path,
            report_schema_version=report_schema_version,
        )
        self._indent = _validate_indent(indent)
        # Fail closed immediately on missing, unreadable, invalid, or unsupported schema.
        load_report_schema(self._schema_config)

    @property
    def engine_version(self) -> str:
        """Explicit engine version embedded into exported reports."""
        return self._engine_version

    @property
    def schema_config(self) -> ReportSchemaConfig:
        """Explicit schema configuration used for report validation."""
        return self._schema_config

    @property
    def report_schema_version(self) -> int:
        """Configured report schema major version."""
        return self._schema_config.report_schema_version

    @property
    def indent(self) -> int | None:
        """Default JSON indentation setting used by `export_json()`."""
        return self._indent

    def build_document(
        self,
        *,
        run: TestRun,
        project: Project,
        contract_snapshot: ContractSnapshot,
        from_release: Release,
        to_release: Release,
        assertion_results: Sequence[AssertionResult],
        artifacts: Sequence[ArtifactRecord] = (),
        limitations: Sequence[str] = (),
        summary: RunSummary | None = None,
    ) -> dict[str, Any]:
        """Builds and schema-validates a canonical v1 report dictionary."""
        loaded_schema = load_report_schema(self._schema_config)
        return _build_validated_report_document(
            run=run,
            project=project,
            contract_snapshot=contract_snapshot,
            from_release=from_release,
            to_release=to_release,
            assertion_results=assertion_results,
            artifacts=artifacts,
            limitations=limitations,
            summary=summary,
            engine_version=self._engine_version,
            loaded_schema=loaded_schema,
        )

    def export_json(
        self,
        *,
        run: TestRun,
        project: Project,
        contract_snapshot: ContractSnapshot,
        from_release: Release,
        to_release: Release,
        assertion_results: Sequence[AssertionResult],
        artifacts: Sequence[ArtifactRecord] = (),
        limitations: Sequence[str] = (),
        summary: RunSummary | None = None,
        indent: int | None | _UnsetType = _UNSET,
    ) -> str:
        """Builds, schema-validates, and serializes a canonical deterministic v1 JSON report."""
        effective_indent = self._indent if isinstance(indent, _UnsetType) else indent
        validated_indent = _validate_indent(effective_indent)
        document = self.build_document(
            run=run,
            project=project,
            contract_snapshot=contract_snapshot,
            from_release=from_release,
            to_release=to_release,
            assertion_results=assertion_results,
            artifacts=artifacts,
            limitations=limitations,
            summary=summary,
        )
        return serialize_report_json(document, indent=validated_indent)


def build_report_document(
    *,
    run: TestRun,
    project: Project,
    contract_snapshot: ContractSnapshot,
    from_release: Release,
    to_release: Release,
    assertion_results: Sequence[AssertionResult],
    artifacts: Sequence[ArtifactRecord] = (),
    limitations: Sequence[str] = (),
    engine_version: str,
    schema_config: ReportSchemaConfig | None = None,
    schema_path: Path | str | None = None,
    report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
    summary: RunSummary | None = None,
) -> dict[str, Any]:
    """Builds and validates a canonical v1 report dictionary from UpgradeProof domain models."""
    exporter = ReportExporter(
        engine_version=engine_version,
        schema_config=schema_config,
        schema_path=schema_path,
        report_schema_version=report_schema_version,
    )
    return exporter.build_document(
        run=run,
        project=project,
        contract_snapshot=contract_snapshot,
        from_release=from_release,
        to_release=to_release,
        assertion_results=assertion_results,
        artifacts=artifacts,
        limitations=limitations,
        summary=summary,
    )


def export_report_json(
    *,
    run: TestRun,
    project: Project,
    contract_snapshot: ContractSnapshot,
    from_release: Release,
    to_release: Release,
    assertion_results: Sequence[AssertionResult],
    artifacts: Sequence[ArtifactRecord] = (),
    limitations: Sequence[str] = (),
    engine_version: str,
    schema_config: ReportSchemaConfig | None = None,
    schema_path: Path | str | None = None,
    report_schema_version: int = SUPPORTED_REPORT_SCHEMA_VERSION,
    summary: RunSummary | None = None,
    indent: int | None = None,
) -> str:
    """Builds, validates, and deterministically serializes a canonical v1 JSON report."""
    exporter = ReportExporter(
        engine_version=engine_version,
        schema_config=schema_config,
        schema_path=schema_path,
        report_schema_version=report_schema_version,
        indent=indent,
    )
    return exporter.export_json(
        run=run,
        project=project,
        contract_snapshot=contract_snapshot,
        from_release=from_release,
        to_release=to_release,
        assertion_results=assertion_results,
        artifacts=artifacts,
        limitations=limitations,
        summary=summary,
    )
