"""Pure deterministic test planner converting validated contracts into ordered execution plans (UP-014)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any

from upgradeproof.contracts.models import (
    AssertionType,
    ContractV1,
    FixturePreset,
    GuestNetworkPolicy,
    InstallerAdapter,
    LoadedContract,
    PlatformArchitecture,
    PlatformOS,
    StepCommand,
    StepName,
)
from upgradeproof.domain.errors import DomainValidationError
from upgradeproof.domain.models import (
    ReleasePair,
    _freeze_json_mapping,
    _thaw_json_value,
    normalize_sha256,
    validate_identifier,
    validate_strict_bool,
    validate_strict_int,
)
from upgradeproof.domain.statuses import ExecutionMode
from upgradeproof.planning.errors import PlanningError, PlanningIssue
from upgradeproof.security.paths import (
    PathValidationError,
    is_reparse_or_symlink,
    resolve_confined_path,
    validate_relative_path,
)

PLAN_SCHEMA_VERSION: int = 1
OUTPUT_MANIFEST_SCHEMA_VERSION: int = 1
DEFAULT_MAX_STDOUT_BYTES: int = 262_144  # 256 KiB per step stdout
DEFAULT_MAX_STDERR_BYTES: int = 262_144  # 256 KiB per step stderr
DEFAULT_MAX_ARTIFACT_COUNT: int = 128
DEFAULT_MAX_ARTIFACT_TOTAL_BYTES: int = 67_108_864  # 64 MiB bounded guest output


class PlanPhaseName(StrEnum):
    """Canonical ordered phases of an UpgradeProof execution plan (`EXECUTION_ENGINE.md`)."""

    PREFLIGHT = "PREFLIGHT"
    VALIDATE_INPUTS = "VALIDATE_INPUTS"
    STAGE_INPUTS = "STAGE_INPUTS"
    START_SANDBOX = "START_SANDBOX"
    GUEST_BOOTSTRAP = "GUEST_BOOTSTRAP"
    INSTALL_PREVIOUS = "INSTALL_PREVIOUS"
    SEED_FIXTURES = "SEED_FIXTURES"
    CAPTURE_BASELINE = "CAPTURE_BASELINE"
    INSTALL_TARGET = "INSTALL_TARGET"
    VERIFY_POST_UPGRADE = "VERIFY_POST_UPGRADE"
    COLLECT_EVIDENCE = "COLLECT_EVIDENCE"
    GENERATE_REPORT = "GENERATE_REPORT"
    CLEANUP = "CLEANUP"


class PhaseScope(StrEnum):
    """Execution boundary for a planned phase."""

    HOST = "host"
    GUEST = "guest"


_STEP_TO_PHASE: MappingProxyType[StepName, PlanPhaseName] = MappingProxyType(
    {
        StepName.INSTALL_PREVIOUS: PlanPhaseName.INSTALL_PREVIOUS,
        StepName.SEED_FIXTURES: PlanPhaseName.SEED_FIXTURES,
        StepName.CAPTURE_BASELINE: PlanPhaseName.CAPTURE_BASELINE,
        StepName.UPGRADE: PlanPhaseName.INSTALL_TARGET,
        StepName.VERIFY: PlanPhaseName.VERIFY_POST_UPGRADE,
    }
)


@dataclass(frozen=True, slots=True)
class PlanningPrerequisites:
    """Host and Sandbox readiness facts validated before execution."""

    sandbox_available: bool
    host_os: str = "windows"
    host_architecture: str = "x64"
    available_disk_bytes: int | None = None
    minimum_disk_bytes: int = 1_073_741_824  # 1 GiB minimum staging budget


@dataclass(frozen=True, slots=True)
class CleanupPolicy:
    """Staging cleanup and retention rules enforced on terminal run completion."""

    clean_staging_on_terminal: bool = True
    retain_on_failure: bool = False
    cleanup_deadline_seconds: int = 60

    def __post_init__(self) -> None:
        validate_strict_bool(self.clean_staging_on_terminal, field="clean_staging_on_terminal")
        validate_strict_bool(self.retain_on_failure, field="retain_on_failure")
        validate_strict_int(self.cleanup_deadline_seconds, field="cleanup_deadline_seconds", minimum=5)

    def to_dict(self) -> dict[str, Any]:
        return {
            "clean_staging_on_terminal": self.clean_staging_on_terminal,
            "retain_on_failure": self.retain_on_failure,
            "cleanup_deadline_seconds": self.cleanup_deadline_seconds,
        }


@dataclass(frozen=True, slots=True)
class TimeoutPolicy:
    """Global, step-level, and cleanup timeout bounds."""

    global_timeout_seconds: int
    max_step_timeout_seconds: int
    cumulative_step_timeout_seconds: int
    cleanup_deadline_seconds: int

    def to_dict(self) -> dict[str, int]:
        return {
            "global_timeout_seconds": self.global_timeout_seconds,
            "max_step_timeout_seconds": self.max_step_timeout_seconds,
            "cumulative_step_timeout_seconds": self.cumulative_step_timeout_seconds,
            "cleanup_deadline_seconds": self.cleanup_deadline_seconds,
        }


@dataclass(frozen=True, slots=True)
class ResourcePolicy:
    """Guest isolation, memory, and bounded output quotas."""

    network: GuestNetworkPolicy
    memory_mb: int
    max_stdout_bytes: int = DEFAULT_MAX_STDOUT_BYTES
    max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES
    max_artifact_count: int = DEFAULT_MAX_ARTIFACT_COUNT
    max_artifact_total_bytes: int = DEFAULT_MAX_ARTIFACT_TOTAL_BYTES

    def to_dict(self) -> dict[str, Any]:
        return {
            "network": self.network.value,
            "memory_mb": self.memory_mb,
            "max_stdout_bytes": self.max_stdout_bytes,
            "max_stderr_bytes": self.max_stderr_bytes,
            "max_artifact_count": self.max_artifact_count,
            "max_artifact_total_bytes": self.max_artifact_total_bytes,
        }


@dataclass(frozen=True, slots=True)
class OutputManifestSchema:
    """Expected guest output manifest contract validated during evidence collection."""

    manifest_schema_version: int
    required_fields: tuple[str, ...]
    expected_relative_paths: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_schema_version": self.manifest_schema_version,
            "required_fields": list(self.required_fields),
            "expected_relative_paths": list(self.expected_relative_paths),
        }


@dataclass(frozen=True, slots=True)
class PlannedArtifact:
    """Resolved input artifact metadata and SHA-256 hash recorded in the plan."""

    role: str
    relative_path: str
    sha256: str | None
    size_bytes: int | None
    hash_source: str
    hash_verified: bool
    adapter: InstallerAdapter | None = None
    version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "hash_source": self.hash_source,
            "hash_verified": self.hash_verified,
            "adapter": self.adapter.value if self.adapter is not None else None,
            "version": self.version,
        }


@dataclass(frozen=True, slots=True)
class PlannedGuestAction:
    """Normalized guest-only action with structured argv and canonical environment."""

    step: StepName
    executable: str
    args: tuple[str, ...]
    working_dir: str | None
    timeout_seconds: int
    expected_exit_codes: tuple[int, ...]
    env: MappingProxyType[str, str]
    capture_output: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step.value,
            "executable": self.executable,
            "args": list(self.args),
            "working_dir": self.working_dir,
            "timeout_seconds": self.timeout_seconds,
            "expected_exit_codes": list(self.expected_exit_codes),
            "env": {k: self.env[k] for k in sorted(self.env)},
            "capture_output": self.capture_output,
        }


@dataclass(frozen=True, slots=True)
class PlannedFixtures:
    """Deterministic fixture seeding configuration captured in the plan."""

    seed: int
    preset: FixturePreset
    state_path: str | None
    seed_files: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "preset": self.preset.value,
            "state_path": self.state_path,
            "seed_files": list(self.seed_files),
        }


@dataclass(frozen=True, slots=True)
class PlannedAssertion:
    """Assertion evaluation plan entry with resolved phase dependencies."""

    id: str
    type: AssertionType
    required: bool
    depends_on_phases: tuple[PlanPhaseName, ...]
    referenced_paths: tuple[str, ...]
    params: MappingProxyType[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type.value,
            "required": self.required,
            "depends_on_phases": [p.value for p in self.depends_on_phases],
            "referenced_paths": list(self.referenced_paths),
            "params": _thaw_json_value(self.params),
        }


@dataclass(frozen=True, slots=True)
class PlannedPhase:
    """Ordered phase node in the deterministic execution plan DAG."""

    order: int
    phase: PlanPhaseName
    scope: PhaseScope
    depends_on: tuple[PlanPhaseName, ...]
    step_name: StepName | None = None
    guest_action: PlannedGuestAction | None = None
    assertion_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "order": self.order,
            "phase": self.phase.value,
            "scope": self.scope.value,
            "depends_on": [dep.value for dep in self.depends_on],
            "step_name": self.step_name.value if self.step_name is not None else None,
            "guest_action": self.guest_action.to_dict() if self.guest_action is not None else None,
            "assertion_ids": list(self.assertion_ids),
        }


@dataclass(frozen=True, slots=True)
class ExecutionPlan:
    """Deterministic immutable execution plan generated without invoking target code."""

    plan_schema_version: int
    run_id: str
    execution_mode: ExecutionMode
    sandbox_profile_id: str
    contract_schema_version: int
    contract_sha256: str
    project_id: str
    application_id: str
    platform_os: PlatformOS
    platform_architecture: PlatformArchitecture
    from_version: str
    to_version: str
    artifacts: tuple[PlannedArtifact, ...]
    fixtures: PlannedFixtures | None
    phases: tuple[PlannedPhase, ...]
    assertions: tuple[PlannedAssertion, ...]
    timeout_policy: TimeoutPolicy
    resource_policy: ResourcePolicy
    output_manifest_schema: OutputManifestSchema
    cleanup_policy: CleanupPolicy
    plan_sha256: str = field(default="")

    def to_canonical_body_dict(self) -> dict[str, Any]:
        """Returns the canonical dictionary hashed to produce `plan_sha256`."""
        return {
            "plan_schema_version": self.plan_schema_version,
            "run_id": self.run_id,
            "execution_mode": self.execution_mode.value,
            "sandbox_profile_id": self.sandbox_profile_id,
            "contract_schema_version": self.contract_schema_version,
            "contract_sha256": self.contract_sha256,
            "project_id": self.project_id,
            "application_id": self.application_id,
            "platform_os": self.platform_os.value,
            "platform_architecture": self.platform_architecture.value,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "artifacts": [item.to_dict() for item in self.artifacts],
            "fixtures": self.fixtures.to_dict() if self.fixtures is not None else None,
            "phases": [phase.to_dict() for phase in self.phases],
            "assertions": [assertion.to_dict() for assertion in self.assertions],
            "timeout_policy": self.timeout_policy.to_dict(),
            "resource_policy": self.resource_policy.to_dict(),
            "output_manifest_schema": self.output_manifest_schema.to_dict(),
            "cleanup_policy": self.cleanup_policy.to_dict(),
        }

    def to_dict(self) -> dict[str, Any]:
        body = self.to_canonical_body_dict()
        body["plan_sha256"] = self.plan_sha256
        return body

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)


def compute_plan_sha256(plan_body: dict[str, Any]) -> str:
    """Computes canonical `sha256:<hex>` digest over a plan body dictionary."""
    encoded = json.dumps(
        plan_body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _normalize_rel_path(raw: str, json_path: str, issues: list[PlanningIssue]) -> str:
    try:
        return validate_relative_path(raw).normalized_posix
    except PathValidationError as exc:
        issues.append(PlanningIssue(path=json_path, reason=exc.reason))
        return raw


def _normalize_executable(raw: str, json_path: str, issues: list[PlanningIssue]) -> str:
    if "/" in raw or "\\" in raw:
        return _normalize_rel_path(raw, json_path, issues)
    return raw


def _hash_host_file(
    project_root: Path,
    rel_path: str,
    json_path: str,
    issues: list[PlanningIssue],
) -> tuple[str | None, int | None]:
    try:
        resolved = resolve_confined_path(project_root, rel_path, require_exists=True)
    except PathValidationError as exc:
        issues.append(PlanningIssue(path=json_path, reason=exc.reason))
        return None, None

    if not resolved.is_file():
        issues.append(
            PlanningIssue(path=json_path, reason=f"staged input '{rel_path}' is not a regular file")
        )
        return None, None

    try:
        size_bytes = resolved.stat().st_size
        with resolved.open("rb") as handle:
            digest = f"sha256:{hashlib.file_digest(handle, 'sha256').hexdigest()}"
        return digest, size_bytes
    except OSError as exc:
        issues.append(
            PlanningIssue(path=json_path, reason=f"unable to read input artifact '{rel_path}': {exc}")
        )
        return None, None


def _resolve_release_artifact(
    *,
    role: str,
    rel_path: str,
    contract_sha256_raw: str | None,
    adapter: InstallerAdapter,
    version: str,
    json_path: str,
    release_sha256: str | None,
    release_size: int | None,
    project_root: Path | None,
    issues: list[PlanningIssue],
) -> PlannedArtifact:
    contract_sha: str | None = None
    if contract_sha256_raw is not None:
        try:
            contract_sha = normalize_sha256(contract_sha256_raw, field=f"{json_path}.sha256")
        except DomainValidationError as exc:
            issues.append(PlanningIssue(path=f"{json_path}.sha256", reason=exc.reason))

    disk_sha: str | None = None
    disk_size: int | None = None
    if project_root is not None:
        disk_sha, disk_size = _hash_host_file(project_root, rel_path, f"{json_path}.artifact", issues)

    if contract_sha is not None and release_sha256 is not None and contract_sha != release_sha256:
        issues.append(
            PlanningIssue(
                path=f"{json_path}.sha256",
                reason=(
                    f"release digest '{release_sha256}' does not match contract digest '{contract_sha}'"
                ),
            )
        )

    if disk_sha is not None and contract_sha is not None and disk_sha != contract_sha:
        issues.append(
            PlanningIssue(
                path=f"{json_path}.sha256",
                reason=(
                    f"artifact '{rel_path}' digest '{disk_sha}' does not match declared contract "
                    f"digest '{contract_sha}'"
                ),
            )
        )

    if disk_sha is not None and release_sha256 is not None and disk_sha != release_sha256:
        issues.append(
            PlanningIssue(
                path=f"{json_path}.artifact",
                reason=(
                    f"artifact '{rel_path}' digest '{disk_sha}' does not match persisted release "
                    f"digest '{release_sha256}'"
                ),
            )
        )

    if disk_size is not None and release_size is not None and disk_size != release_size:
        issues.append(
            PlanningIssue(
                path=f"{json_path}.artifact",
                reason=(
                    f"artifact '{rel_path}' size {disk_size} bytes does not match persisted release "
                    f"size {release_size} bytes"
                ),
            )
        )

    if disk_sha is not None:
        final_sha = disk_sha
        final_size = disk_size
        hash_source = "host_file"
        hash_verified = True
    elif release_sha256 is not None:
        final_sha = release_sha256
        final_size = release_size
        hash_source = "release_metadata"
        hash_verified = contract_sha is None or contract_sha == release_sha256
    elif contract_sha is not None:
        final_sha = contract_sha
        final_size = None
        hash_source = "contract_declared"
        hash_verified = False
    else:
        final_sha = None
        final_size = None
        hash_source = "unavailable"
        hash_verified = False

    return PlannedArtifact(
        role=role,
        relative_path=rel_path,
        sha256=final_sha,
        size_bytes=final_size,
        hash_source=hash_source,
        hash_verified=hash_verified,
        adapter=adapter,
        version=version,
    )


def _normalize_guest_action(
    step: StepName,
    cmd: StepCommand,
    json_path: str,
    issues: list[PlanningIssue],
) -> PlannedGuestAction:
    exe = _normalize_executable(cmd.executable, f"{json_path}.executable", issues)
    working_dir = (
        _normalize_rel_path(cmd.working_dir, f"{json_path}.working_dir", issues)
        if cmd.working_dir is not None
        else None
    )
    sorted_env = MappingProxyType({k: cmd.env[k] for k in sorted(cmd.env)})
    return PlannedGuestAction(
        step=step,
        executable=exe,
        args=cmd.args,
        working_dir=working_dir,
        timeout_seconds=cmd.timeout_seconds,
        expected_exit_codes=cmd.expected_exit_codes,
        env=sorted_env,
        capture_output=cmd.capture_output,
    )


def _validate_prerequisites(
    *,
    contract: ContractV1,
    execution_mode: ExecutionMode,
    preflight: PlanningPrerequisites | None,
    project_root: Path | None,
    releases: ReleasePair | None,
    issues: list[PlanningIssue],
) -> None:
    if contract.schema_version != 1:
        issues.append(
            PlanningIssue(
                path="$.schema_version",
                reason=f"unsupported contract schema_version {contract.schema_version}",
            )
        )
    if contract.platform.os is not PlatformOS.WINDOWS:
        issues.append(
            PlanningIssue(
                path="$.platform.os",
                reason=f"unsupported target OS {contract.platform.os!r}; only 'windows' is supported",
            )
        )
    if contract.guest.network is not GuestNetworkPolicy.DISABLED:
        issues.append(
            PlanningIssue(
                path="$.guest.network",
                reason="guest networking must remain 'disabled'",
            )
        )
    if contract.guest.timeout_seconds <= 0:
        issues.append(
            PlanningIssue(
                path="$.guest.timeout_seconds",
                reason="guest timeout_seconds must be positive",
            )
        )
    if contract.guest.memory_mb < 1024:
        issues.append(
            PlanningIssue(
                path="$.guest.memory_mb",
                reason="guest memory_mb must be >= 1024",
            )
        )

    if project_root is not None:
        if not project_root.exists():
            issues.append(
                PlanningIssue(path="$.project_root", reason=f"project_root does not exist: {project_root}")
            )
        elif is_reparse_or_symlink(project_root):
            issues.append(
                PlanningIssue(
                    path="$.project_root",
                    reason="project_root must not be a symlink or reparse point",
                )
            )
        elif not project_root.is_dir():
            issues.append(
                PlanningIssue(path="$.project_root", reason="project_root must be a directory")
            )

    if releases is not None:
        from_rel_path = _normalize_rel_path(
            contract.upgrade.from_release.artifact, "$.upgrade.from.artifact", issues
        )
        to_rel_path = _normalize_rel_path(
            contract.upgrade.to_release.artifact, "$.upgrade.to.artifact", issues
        )
        if releases.from_release.version != contract.upgrade.from_release.version:
            issues.append(
                PlanningIssue(
                    path="$.upgrade.from.version",
                    reason=(
                        f"release version '{releases.from_release.version}' does not match contract "
                        f"'{contract.upgrade.from_release.version}'"
                    ),
                )
            )
        if releases.to_release.version != contract.upgrade.to_release.version:
            issues.append(
                PlanningIssue(
                    path="$.upgrade.to.version",
                    reason=(
                        f"release version '{releases.to_release.version}' does not match contract "
                        f"'{contract.upgrade.to_release.version}'"
                    ),
                )
            )
        if releases.from_release.installer_adapter is not contract.upgrade.from_release.adapter:
            issues.append(
                PlanningIssue(
                    path="$.upgrade.from.adapter",
                    reason="release installer_adapter does not match contract",
                )
            )
        if releases.to_release.installer_adapter is not contract.upgrade.to_release.adapter:
            issues.append(
                PlanningIssue(
                    path="$.upgrade.to.adapter",
                    reason="release installer_adapter does not match contract",
                )
            )
        if releases.from_release.artifact_relative_path != from_rel_path:
            issues.append(
                PlanningIssue(
                    path="$.upgrade.from.artifact",
                    reason="release artifact_relative_path does not match contract",
                )
            )
        if releases.to_release.artifact_relative_path != to_rel_path:
            issues.append(
                PlanningIssue(
                    path="$.upgrade.to.artifact",
                    reason="release artifact_relative_path does not match contract",
                )
            )

    if preflight is not None:
        if execution_mode is ExecutionMode.SANDBOX:
            if preflight.host_os.strip().lower() != "windows":
                issues.append(
                    PlanningIssue(
                        path="$.preflight.host_os",
                        reason=f"Windows Sandbox requires Windows host, got '{preflight.host_os}'",
                    )
                )
            if not preflight.sandbox_available:
                issues.append(
                    PlanningIssue(
                        path="$.preflight.sandbox_available",
                        reason="Windows Sandbox prerequisite is unavailable on host",
                    )
                )
            if preflight.host_architecture.strip().lower() != contract.platform.architecture.value:
                issues.append(
                    PlanningIssue(
                        path="$.preflight.host_architecture",
                        reason=(
                            f"host architecture '{preflight.host_architecture}' does not match "
                            f"contract '{contract.platform.architecture.value}'"
                        ),
                    )
                )
        if (
            preflight.available_disk_bytes is not None
            and preflight.available_disk_bytes < preflight.minimum_disk_bytes
        ):
            issues.append(
                PlanningIssue(
                    path="$.preflight.available_disk_bytes",
                    reason=(
                        f"available disk {preflight.available_disk_bytes} bytes is below minimum "
                        f"{preflight.minimum_disk_bytes} bytes"
                    ),
                )
            )


def build_execution_plan(
    loaded_contract: LoadedContract,
    *,
    run_id: str,
    project_root: Path | None = None,
    releases: ReleasePair | None = None,
    execution_mode: ExecutionMode = ExecutionMode.SANDBOX,
    sandbox_profile_id: str | None = None,
    cleanup_policy: CleanupPolicy | None = None,
    preflight: PlanningPrerequisites | None = None,
) -> ExecutionPlan:
    """Builds a deterministic, side-effect-free `ExecutionPlan` from a validated contract.

    Never executes external processes or target installers/scripts.
    """
    if not isinstance(loaded_contract, LoadedContract):
        raise PlanningError(
            "PLAN_VALIDATION_FAILED",
            "Planner requires a validated LoadedContract.",
            [PlanningIssue(path="$", reason=f"expected LoadedContract, got {type(loaded_contract).__name__}")],
        )

    issues: list[PlanningIssue] = []

    try:
        clean_run_id = validate_identifier(run_id, field="run_id")
    except DomainValidationError as exc:
        issues.append(PlanningIssue(path="$.run_id", reason=exc.reason))
        clean_run_id = str(run_id)

    if not isinstance(execution_mode, ExecutionMode):
        issues.append(
            PlanningIssue(
                path="$.execution_mode",
                reason=f"expected ExecutionMode, got {type(execution_mode).__name__}",
            )
        )
        effective_mode = ExecutionMode.SANDBOX
    else:
        effective_mode = execution_mode

    default_profile = (
        "fake-sandbox-v1" if effective_mode is ExecutionMode.SIMULATED else "wsb-isolated-v1"
    )
    raw_profile = sandbox_profile_id if sandbox_profile_id is not None else default_profile
    try:
        clean_profile_id = validate_identifier(raw_profile, field="sandbox_profile_id")
    except DomainValidationError as exc:
        issues.append(PlanningIssue(path="$.sandbox_profile_id", reason=exc.reason))
        clean_profile_id = raw_profile

    effective_cleanup = cleanup_policy if cleanup_policy is not None else CleanupPolicy()
    contract = loaded_contract.contract

    try:
        contract_sha = normalize_sha256(loaded_contract.sha256, field="contract_sha256")
    except DomainValidationError as exc:
        issues.append(PlanningIssue(path="$.contract.sha256", reason=exc.reason))
        contract_sha = loaded_contract.sha256

    _validate_prerequisites(
        contract=contract,
        execution_mode=effective_mode,
        preflight=preflight,
        project_root=project_root,
        releases=releases,
        issues=issues,
    )

    if issues:
        # Categorize prerequisite vs hash vs general validation failures cleanly.
        code = (
            "PREREQUISITE_MISSING"
            if any(issue.path.startswith("$.preflight") or issue.path == "$.project_root" for issue in issues)
            else "PLAN_VALIDATION_FAILED"
        )
        raise PlanningError(code, "Execution prerequisite validation failed.", issues)

    # Resolve artifacts and hashes.
    from_rel = _normalize_rel_path(
        contract.upgrade.from_release.artifact, "$.upgrade.from.artifact", issues
    )
    to_rel = _normalize_rel_path(
        contract.upgrade.to_release.artifact, "$.upgrade.to.artifact", issues
    )
    artifacts: list[PlannedArtifact] = [
        _resolve_release_artifact(
            role="from_installer",
            rel_path=from_rel,
            contract_sha256_raw=contract.upgrade.from_release.sha256,
            adapter=contract.upgrade.from_release.adapter,
            version=contract.upgrade.from_release.version,
            json_path="$.upgrade.from",
            release_sha256=releases.from_release.artifact_sha256 if releases is not None else None,
            release_size=releases.from_release.artifact_size_bytes if releases is not None else None,
            project_root=project_root,
            issues=issues,
        ),
        _resolve_release_artifact(
            role="to_installer",
            rel_path=to_rel,
            contract_sha256_raw=contract.upgrade.to_release.sha256,
            adapter=contract.upgrade.to_release.adapter,
            version=contract.upgrade.to_release.version,
            json_path="$.upgrade.to",
            release_sha256=releases.to_release.artifact_sha256 if releases is not None else None,
            release_size=releases.to_release.artifact_size_bytes if releases is not None else None,
            project_root=project_root,
            issues=issues,
        ),
    ]

    planned_fixtures: PlannedFixtures | None = None
    if contract.fixtures is not None:
        state_path_norm = (
            _normalize_rel_path(contract.fixtures.state_path, "$.fixtures.state_path", issues)
            if contract.fixtures.state_path is not None
            else None
        )
        normalized_seed_files = tuple(
            sorted(
                {
                    _normalize_rel_path(item, f"$.fixtures.seed_files[{idx}]", issues)
                    for idx, item in enumerate(contract.fixtures.seed_files)
                }
            )
        )
        for idx, seed_rel in enumerate(normalized_seed_files):
            seed_sha: str | None = None
            seed_size: int | None = None
            hash_source = "unavailable"
            verified = False
            if project_root is not None:
                seed_sha, seed_size = _hash_host_file(
                    project_root, seed_rel, f"$.fixtures.seed_files[{idx}]", issues
                )
                if seed_sha is not None:
                    hash_source = "host_file"
                    verified = True
            artifacts.append(
                PlannedArtifact(
                    role="seed_file",
                    relative_path=seed_rel,
                    sha256=seed_sha,
                    size_bytes=seed_size,
                    hash_source=hash_source,
                    hash_verified=verified,
                )
            )

        planned_fixtures = PlannedFixtures(
            seed=contract.fixtures.seed,
            preset=contract.fixtures.preset,
            state_path=state_path_norm,
            seed_files=normalized_seed_files,
        )

    # Normalize declared step commands and verify timeout constraints.
    declared_step_actions: dict[StepName, PlannedGuestAction] = {}
    ordered_step_candidates: list[tuple[StepName, StepCommand | None]] = [
        (StepName.INSTALL_PREVIOUS, contract.steps.install_previous),
        (StepName.SEED_FIXTURES, contract.steps.seed_fixtures),
        (StepName.CAPTURE_BASELINE, contract.steps.capture_baseline),
        (StepName.UPGRADE, contract.steps.upgrade),
        (StepName.VERIFY, contract.steps.verify),
    ]
    for step_name, step_cmd in ordered_step_candidates:
        if step_cmd is None:
            continue
        s_path = f"$.steps.{step_name.value}"
        if step_cmd.timeout_seconds > contract.guest.timeout_seconds:
            issues.append(
                PlanningIssue(
                    path=f"{s_path}.timeout_seconds",
                    reason=(
                        f"step timeout ({step_cmd.timeout_seconds}s) exceeds guest.timeout_seconds "
                        f"({contract.guest.timeout_seconds}s)"
                    ),
                )
            )
        declared_step_actions[step_name] = _normalize_guest_action(step_name, step_cmd, s_path, issues)

    # Resolve assertions & dependencies deterministically.
    seen_assertion_ids: set[str] = set()
    planned_assertions: list[PlannedAssertion] = []
    expected_output_paths: set[str] = set()
    if planned_fixtures is not None and planned_fixtures.state_path is not None:
        expected_output_paths.add(planned_fixtures.state_path)

    for idx, assertion in enumerate(contract.assertions):
        a_path = f"$.assertions[{idx}]"
        if assertion.id in seen_assertion_ids:
            issues.append(
                PlanningIssue(
                    path=f"{a_path}.id",
                    reason=f"duplicate assertion id {assertion.id!r}",
                )
            )
        seen_assertion_ids.add(assertion.id)

        referenced_paths: list[str] = []
        for field_name in ("path", "input", "baseline"):
            if field_name in assertion.params:
                norm = _normalize_rel_path(
                    str(assertion.params[field_name]),
                    f"{a_path}.{field_name}",
                    issues,
                )
                referenced_paths.append(norm)
                if assertion.type is not AssertionType.FILE_NOT_EXISTS:
                    expected_output_paths.add(norm)

        deps: list[PlanPhaseName] = []
        if assertion.type is AssertionType.COMMAND_EXIT_CODE:
            target_step_raw = assertion.params.get("step")
            try:
                target_step = StepName(str(target_step_raw))
            except ValueError:
                issues.append(
                    PlanningIssue(
                        path=f"{a_path}.step",
                        reason=f"unknown step reference {target_step_raw!r}",
                    )
                )
                target_step = None
            if target_step is not None:
                if target_step not in declared_step_actions:
                    issues.append(
                        PlanningIssue(
                            path=f"{a_path}.step",
                            reason=f"references undeclared step {target_step.value!r}",
                        )
                    )
                else:
                    step_phase = _STEP_TO_PHASE[target_step]
                    if step_phase not in deps:
                        deps.append(step_phase)
        else:
            if "baseline" in assertion.params:
                if StepName.CAPTURE_BASELINE in declared_step_actions:
                    deps.append(PlanPhaseName.CAPTURE_BASELINE)
                elif StepName.SEED_FIXTURES in declared_step_actions:
                    deps.append(PlanPhaseName.SEED_FIXTURES)
                else:
                    deps.append(PlanPhaseName.INSTALL_PREVIOUS)
            deps.append(PlanPhaseName.INSTALL_TARGET)

        if PlanPhaseName.VERIFY_POST_UPGRADE not in deps:
            deps.append(PlanPhaseName.VERIFY_POST_UPGRADE)

        planned_assertions.append(
            PlannedAssertion(
                id=assertion.id,
                type=assertion.type,
                required=assertion.required,
                depends_on_phases=tuple(deps),
                referenced_paths=tuple(sorted(set(referenced_paths))),
                params=_freeze_json_mapping(assertion.params, field=a_path),
            )
        )

    if issues:
        code = "PLAN_VALIDATION_FAILED"
        if any("digest" in issue.reason or "size" in issue.reason for issue in issues):
            code = "ARTIFACT_HASH_MISMATCH"
        elif any("not a regular file" in issue.reason or "does not exist" in issue.reason or "unable to read" in issue.reason for issue in issues):
            code = "PREREQUISITE_MISSING"
        elif any("timeout" in issue.reason for issue in issues):
            code = "TIMEOUT_POLICY_INVALID"
        elif any("unsafe" in issue.reason or "escapes" in issue.reason or "reserved" in issue.reason for issue in issues):
            code = "UNSAFE_PATH"
        raise PlanningError(code, "Contract and artifact planning failed.", issues)

    # Assemble ordered phases and chain explicit dependencies.
    phase_specs: list[tuple[PlanPhaseName, PhaseScope, StepName | None]] = [
        (PlanPhaseName.PREFLIGHT, PhaseScope.HOST, None),
        (PlanPhaseName.VALIDATE_INPUTS, PhaseScope.HOST, None),
        (PlanPhaseName.STAGE_INPUTS, PhaseScope.HOST, None),
        (PlanPhaseName.START_SANDBOX, PhaseScope.HOST, None),
        (PlanPhaseName.GUEST_BOOTSTRAP, PhaseScope.GUEST, None),
        (PlanPhaseName.INSTALL_PREVIOUS, PhaseScope.GUEST, StepName.INSTALL_PREVIOUS),
    ]
    if StepName.SEED_FIXTURES in declared_step_actions:
        phase_specs.append((PlanPhaseName.SEED_FIXTURES, PhaseScope.GUEST, StepName.SEED_FIXTURES))
    if StepName.CAPTURE_BASELINE in declared_step_actions:
        phase_specs.append((PlanPhaseName.CAPTURE_BASELINE, PhaseScope.GUEST, StepName.CAPTURE_BASELINE))
    phase_specs.extend(
        [
            (PlanPhaseName.INSTALL_TARGET, PhaseScope.GUEST, StepName.UPGRADE),
            (PlanPhaseName.VERIFY_POST_UPGRADE, PhaseScope.GUEST, StepName.VERIFY),
            (PlanPhaseName.COLLECT_EVIDENCE, PhaseScope.HOST, None),
            (PlanPhaseName.GENERATE_REPORT, PhaseScope.HOST, None),
            (PlanPhaseName.CLEANUP, PhaseScope.HOST, None),
        ]
    )

    phases: list[PlannedPhase] = []
    prev_phase: PlanPhaseName | None = None
    assertion_id_tuple = tuple(item.id for item in planned_assertions)

    for order_idx, (phase_name, scope, step_name) in enumerate(phase_specs, start=1):
        depends_on = (prev_phase,) if prev_phase is not None else ()
        guest_action = declared_step_actions.get(step_name) if step_name is not None else None
        phase_assertions = assertion_id_tuple if phase_name is PlanPhaseName.VERIFY_POST_UPGRADE else ()
        phases.append(
            PlannedPhase(
                order=order_idx,
                phase=phase_name,
                scope=scope,
                depends_on=depends_on,
                step_name=step_name,
                guest_action=guest_action,
                assertion_ids=phase_assertions,
            )
        )
        prev_phase = phase_name

    step_timeouts = [action.timeout_seconds for action in declared_step_actions.values()]
    timeout_policy = TimeoutPolicy(
        global_timeout_seconds=contract.guest.timeout_seconds,
        max_step_timeout_seconds=max(step_timeouts),
        cumulative_step_timeout_seconds=sum(step_timeouts),
        cleanup_deadline_seconds=effective_cleanup.cleanup_deadline_seconds,
    )
    resource_policy = ResourcePolicy(
        network=contract.guest.network,
        memory_mb=contract.guest.memory_mb,
    )
    output_manifest_schema = OutputManifestSchema(
        manifest_schema_version=OUTPUT_MANIFEST_SCHEMA_VERSION,
        required_fields=("manifest_schema_version", "run_id", "steps", "artifacts"),
        expected_relative_paths=tuple(sorted(expected_output_paths)),
    )

    draft = ExecutionPlan(
        plan_schema_version=PLAN_SCHEMA_VERSION,
        run_id=clean_run_id,
        execution_mode=effective_mode,
        sandbox_profile_id=clean_profile_id,
        contract_schema_version=contract.schema_version,
        contract_sha256=contract_sha,
        project_id=contract.project.id,
        application_id=contract.project.application_id,
        platform_os=contract.platform.os,
        platform_architecture=contract.platform.architecture,
        from_version=contract.upgrade.from_release.version,
        to_version=contract.upgrade.to_release.version,
        artifacts=tuple(artifacts),
        fixtures=planned_fixtures,
        phases=tuple(phases),
        assertions=tuple(planned_assertions),
        timeout_policy=timeout_policy,
        resource_policy=resource_policy,
        output_manifest_schema=output_manifest_schema,
        cleanup_policy=effective_cleanup,
    )
    plan_hash = compute_plan_sha256(draft.to_canonical_body_dict())
    object.__setattr__(draft, "plan_sha256", plan_hash)
    return draft
