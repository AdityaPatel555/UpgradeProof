"""Schema and semantic contract validation for UpgradeProof v1."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, ValidationError

from upgradeproof.contracts.errors import ContractIssue, ContractValidationError
from upgradeproof.contracts.models import AssertionType, ContractV1, TransformKind
from upgradeproof.contracts.schema_loader import (
    SUPPORTED_CONTRACT_SCHEMA_VERSION,
    load_contract_v1_schema,
)
from upgradeproof.security.paths import PathValidationError, validate_relative_path


def _format_json_path(parts: Iterable[str | int]) -> str:
    result = "$"
    for part in parts:
        if isinstance(part, int):
            result += f"[{part}]"
        else:
            result += f".{part}"
    return result


def _extract_schema_issues(error: ValidationError) -> list[ContractIssue]:
    base_path = _format_json_path(error.absolute_path)

    if error.validator == "oneOf" and isinstance(error.instance, dict):
        assertion_type = error.instance.get("type")
        known_types = {item.value for item in AssertionType}
        if not isinstance(assertion_type, str) or assertion_type not in known_types:
            return [
                ContractIssue(
                    path=f"{base_path}.type",
                    reason=f"unknown assertion type {assertion_type!r}",
                )
            ]

        # Surface the sub-errors for the assertion branch matching `type`.
        matching_branch_errors = [
            sub
            for sub in error.context
            if not (sub.validator == "const" and list(sub.path) == ["type"])
        ]
        # Prefer errors whose sibling instance matches the declared assertion type.
        type_filtered = [
            sub
            for sub in matching_branch_errors
            if _branch_matches_type(sub, assertion_type)
        ]
        chosen = type_filtered or matching_branch_errors
        if chosen:
            issues: list[ContractIssue] = []
            for sub in chosen:
                sub_path = _format_json_path(sub.absolute_path)
                issues.append(ContractIssue(path=sub_path, reason=sub.message))
            return issues

    return [ContractIssue(path=base_path, reason=error.message)]


def _branch_matches_type(sub_error: ValidationError, assertion_type: str) -> bool:
    schema = sub_error.parent.schema if sub_error.parent else None
    if not isinstance(schema, dict):
        return False
    one_of = schema.get("oneOf")
    if not isinstance(one_of, list):
        return False
    for ref_entry in one_of:
        if isinstance(ref_entry, dict):
            ref = ref_entry.get("$ref", "")
            if ref.endswith(f"assertion_{assertion_type}") and sub_error.schema_path:
                # Match the branch index in schema_path if present.
                branch_idx = sub_error.schema_path[0] if sub_error.schema_path else None
                if isinstance(branch_idx, int) and branch_idx < len(one_of):
                    target_ref = one_of[branch_idx].get("$ref", "")
                    return target_ref.endswith(f"assertion_{assertion_type}")
    return False


def _check_safe_path(
    issues: list[ContractIssue], json_path: str, raw_path: str | None
) -> None:
    if raw_path is None:
        return
    try:
        validate_relative_path(raw_path)
    except PathValidationError as exc:
        issues.append(ContractIssue(path=json_path, reason=exc.reason))


def _validate_semantic_rules(contract: ContractV1) -> list[ContractIssue]:
    issues: list[ContractIssue] = []

    _check_safe_path(issues, "$.upgrade.from.artifact", contract.upgrade.from_release.artifact)
    _check_safe_path(issues, "$.upgrade.to.artifact", contract.upgrade.to_release.artifact)
    if contract.fixtures is not None:
        _check_safe_path(issues, "$.fixtures.state_path", contract.fixtures.state_path)
        for f_idx, seed_file in enumerate(contract.fixtures.seed_files):
            _check_safe_path(issues, f"$.fixtures.seed_files[{f_idx}]", seed_file)

    seen_assertion_ids: dict[str, int] = {}
    declared_steps = contract.steps.declared_step_names()

    step_entries = [
        ("install_previous", contract.steps.install_previous),
        ("upgrade", contract.steps.upgrade),
        ("verify", contract.steps.verify),
    ]
    if contract.steps.seed_fixtures is not None:
        step_entries.append(("seed_fixtures", contract.steps.seed_fixtures))
    if contract.steps.capture_baseline is not None:
        step_entries.append(("capture_baseline", contract.steps.capture_baseline))

    for step_name, step_cmd in step_entries:
        _check_safe_path(issues, f"$.steps.{step_name}.working_dir", step_cmd.working_dir)
        if "/" in step_cmd.executable or "\\" in step_cmd.executable:
            _check_safe_path(issues, f"$.steps.{step_name}.executable", step_cmd.executable)
        if step_cmd.timeout_seconds > contract.guest.timeout_seconds:
            issues.append(
                ContractIssue(
                    path=f"$.steps.{step_name}.timeout_seconds",
                    reason=(
                        f"step timeout ({step_cmd.timeout_seconds}s) exceeds guest.timeout_seconds "
                        f"({contract.guest.timeout_seconds}s)"
                    ),
                )
            )

    for idx, assertion in enumerate(contract.assertions):
        a_path = f"$.assertions[{idx}]"
        for field_name in ("path", "input", "baseline"):
            if field_name in assertion.params:
                _check_safe_path(
                    issues,
                    f"{a_path}.{field_name}",
                    str(assertion.params[field_name]),
                )
        if assertion.type is AssertionType.PROCESS_LAUNCHES:
            exe = str(assertion.params["executable"])
            if "/" in exe or "\\" in exe:
                _check_safe_path(issues, f"{a_path}.executable", exe)
        if assertion.id in seen_assertion_ids:
            first_idx = seen_assertion_ids[assertion.id]
            issues.append(
                ContractIssue(
                    path=f"{a_path}.id",
                    reason=(
                        f"duplicate assertion id {assertion.id!r} "
                        f"(already used at $.assertions[{first_idx}].id)"
                    ),
                )
            )
        else:
            seen_assertion_ids[assertion.id] = idx

        if assertion.type is AssertionType.FILE_SIZE_WITHIN:
            min_b = assertion.params["min_bytes"]
            max_b = assertion.params["max_bytes"]
            if min_b > max_b:
                issues.append(
                    ContractIssue(
                        path=a_path,
                        reason=f"min_bytes ({min_b}) must be <= max_bytes ({max_b})",
                    )
                )

        if assertion.type is AssertionType.COMMAND_EXIT_CODE:
            target_step = assertion.params["step"]
            if target_step not in {s.value for s in declared_steps}:
                issues.append(
                    ContractIssue(
                        path=f"{a_path}.step",
                        reason=f"references step {target_step!r} which is not declared in steps",
                    )
                )

        if assertion.type is AssertionType.JSON_FIELD_TRANSFORMED:
            transform = TransformKind(assertion.params["transform"])
            params = assertion.params.get("transform_params", {})
            if transform is TransformKind.CONSTANT and "value" not in params:
                issues.append(
                    ContractIssue(
                        path=f"{a_path}.transform_params",
                        reason="transform 'constant' requires 'transform_params.value'",
                    )
                )
            if transform in (TransformKind.PREFIX, TransformKind.SUFFIX):
                val = params.get("value")
                if not isinstance(val, str):
                    issues.append(
                        ContractIssue(
                            path=f"{a_path}.transform_params",
                            reason=f"transform '{transform.value}' requires string 'transform_params.value'",
                        )
                    )

    return issues


def validate_contract_dict(
    data: Any, *, schema_path: Path | None = None
) -> ContractV1:
    """Validates a decoded JSON contract dictionary and returns a typed `ContractV1`."""
    if not isinstance(data, dict):
        raise ContractValidationError(
            "CONTRACT_VALIDATION_FAILED",
            "Contract root must be a JSON object.",
            [ContractIssue(path="$", reason=f"expected object, got {type(data).__name__}")],
        )

    if "schema_version" not in data:
        raise ContractValidationError(
            "CONTRACT_VALIDATION_FAILED",
            "Contract contains invalid fields.",
            [ContractIssue(path="$.schema_version", reason="'schema_version' is a required property")],
        )

    raw_version = data["schema_version"]
    if isinstance(raw_version, bool) or not isinstance(raw_version, int):
        raise ContractValidationError(
            "CONTRACT_VALIDATION_FAILED",
            "Contract contains invalid fields.",
            [
                ContractIssue(
                    path="$.schema_version",
                    reason=f"expected integer schema_version, got {type(raw_version).__name__}",
                )
            ],
        )

    if raw_version != SUPPORTED_CONTRACT_SCHEMA_VERSION:
        raise ContractValidationError(
            "CONTRACT_SCHEMA_VERSION_UNSUPPORTED",
            f"Unsupported contract schema_version {raw_version}.",
            [
                ContractIssue(
                    path="$.schema_version",
                    reason=(
                        f"unsupported schema_version {raw_version}; "
                        f"expected {SUPPORTED_CONTRACT_SCHEMA_VERSION}"
                    ),
                )
            ],
        )

    schema = load_contract_v1_schema(schema_path)
    validator = Draft202012Validator(schema)
    raw_errors = list(validator.iter_errors(data))
    if raw_errors:
        issues: list[ContractIssue] = []
        for err in raw_errors:
            issues.extend(_extract_schema_issues(err))
        issues.sort(key=lambda item: (item.path, item.reason))
        raise ContractValidationError(
            "CONTRACT_VALIDATION_FAILED",
            "Contract contains invalid fields.",
            issues,
        )

    contract = ContractV1.from_dict(data)
    semantic_issues = _validate_semantic_rules(contract)
    if semantic_issues:
        semantic_issues.sort(key=lambda item: (item.path, item.reason))
        raise ContractValidationError(
            "CONTRACT_VALIDATION_FAILED",
            "Contract failed semantic validation.",
            semantic_issues,
        )

    return contract
