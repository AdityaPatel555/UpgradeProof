"""Typed domain models for UpgradeProof continuity contracts (v1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Mapping


class InstallerAdapter(StrEnum):
    """Supported installer adapters in contract v1."""

    TAURI_NSIS = "tauri-nsis"


class PlatformOS(StrEnum):
    """Supported guest operating systems."""

    WINDOWS = "windows"


class PlatformArchitecture(StrEnum):
    """Supported Windows CPU architectures."""

    X64 = "x64"
    ARM64 = "arm64"


class GuestNetworkPolicy(StrEnum):
    """Allowed guest network policies in MVP contracts."""

    DISABLED = "disabled"


class FixturePreset(StrEnum):
    """Supported contract fixture presets."""

    NORMAL = "normal"
    EMPTY = "empty"
    EDGE_CASES = "edge_cases"
    LARGE = "large"
    CUSTOM = "custom"


class AssertionType(StrEnum):
    """Known v1 continuity assertion types."""

    FILE_EXISTS = "file_exists"
    FILE_NOT_EXISTS = "file_not_exists"
    FILE_SHA256_EQUALS = "file_sha256_equals"
    FILE_SIZE_WITHIN = "file_size_within"
    JSON_PATH_EQUALS = "json_path_equals"
    JSON_PATH_EXISTS = "json_path_exists"
    JSON_ARRAY_COUNT_EQUALS = "json_array_count_equals"
    JSON_RECORD_SET_PRESERVED = "json_record_set_preserved"
    JSON_FIELD_TRANSFORMED = "json_field_transformed"
    COMMAND_EXIT_CODE = "command_exit_code"
    PROCESS_LAUNCHES = "process_launches"


class TransformKind(StrEnum):
    """Explicitly declared field transformation rules."""

    WORD_COUNT = "word_count"
    CONSTANT = "constant"
    EXACT_COPY = "exact_copy"
    PREFIX = "prefix"
    SUFFIX = "suffix"


class StepName(StrEnum):
    """Declared guest execution step names in contract v1."""

    INSTALL_PREVIOUS = "install_previous"
    SEED_FIXTURES = "seed_fixtures"
    CAPTURE_BASELINE = "capture_baseline"
    UPGRADE = "upgrade"
    VERIFY = "verify"


@dataclass(frozen=True, slots=True)
class ProjectSpec:
    """Application identity metadata for a continuity contract."""

    id: str
    name: str
    application_id: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProjectSpec:
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            application_id=str(data["application_id"]),
        )


@dataclass(frozen=True, slots=True)
class PlatformSpec:
    """Target OS and CPU architecture specification."""

    os: PlatformOS
    architecture: PlatformArchitecture

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PlatformSpec:
        return cls(
            os=PlatformOS(data["os"]),
            architecture=PlatformArchitecture(data["architecture"]),
        )


@dataclass(frozen=True, slots=True)
class ReleaseSpec:
    """Previous or target release artifact declaration."""

    version: str
    artifact: str
    adapter: InstallerAdapter
    sha256: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReleaseSpec:
        sha = data.get("sha256")
        return cls(
            version=str(data["version"]),
            artifact=str(data["artifact"]),
            adapter=InstallerAdapter(data["adapter"]),
            sha256=str(sha) if sha is not None else None,
        )


@dataclass(frozen=True, slots=True)
class UpgradeSpec:
    """Version-to-version release upgrade pair."""

    from_release: ReleaseSpec
    to_release: ReleaseSpec

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> UpgradeSpec:
        return cls(
            from_release=ReleaseSpec.from_dict(data["from"]),
            to_release=ReleaseSpec.from_dict(data["to"]),
        )


@dataclass(frozen=True, slots=True)
class GuestPolicy:
    """Disposable Windows Sandbox resource and isolation bounds."""

    network: GuestNetworkPolicy
    timeout_seconds: int
    memory_mb: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> GuestPolicy:
        return cls(
            network=GuestNetworkPolicy(data["network"]),
            timeout_seconds=int(data["timeout_seconds"]),
            memory_mb=int(data["memory_mb"]),
        )


@dataclass(frozen=True, slots=True)
class FixturesSpec:
    """Optional deterministic fixture configuration declared in a contract."""

    seed: int
    preset: FixturePreset
    state_path: str | None = None
    seed_files: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FixturesSpec:
        state_path = data.get("state_path")
        seed_files = tuple(str(item) for item in data.get("seed_files", ()))
        return cls(
            seed=int(data["seed"]),
            preset=FixturePreset(data["preset"]),
            state_path=str(state_path) if state_path is not None else None,
            seed_files=seed_files,
        )


@dataclass(frozen=True, slots=True)
class StepCommand:
    """Structured argv command executed inside the disposable guest only."""

    executable: str
    args: tuple[str, ...]
    timeout_seconds: int
    expected_exit_codes: tuple[int, ...]
    working_dir: str | None = None
    env: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    capture_output: bool = True

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StepCommand:
        raw_env = data.get("env", {})
        frozen_env = MappingProxyType({str(k): str(v) for k, v in raw_env.items()})
        working_dir = data.get("working_dir")
        return cls(
            executable=str(data["executable"]),
            args=tuple(str(arg) for arg in data["args"]),
            timeout_seconds=int(data["timeout_seconds"]),
            expected_exit_codes=tuple(int(code) for code in data["expected_exit_codes"]),
            working_dir=str(working_dir) if working_dir is not None else None,
            env=frozen_env,
            capture_output=bool(data.get("capture_output", True)),
        )


@dataclass(frozen=True, slots=True)
class StepsSpec:
    """Ordered guest workflow step commands."""

    install_previous: StepCommand
    upgrade: StepCommand
    verify: StepCommand
    seed_fixtures: StepCommand | None = None
    capture_baseline: StepCommand | None = None

    def declared_step_names(self) -> frozenset[StepName]:
        names = {StepName.INSTALL_PREVIOUS, StepName.UPGRADE, StepName.VERIFY}
        if self.seed_fixtures is not None:
            names.add(StepName.SEED_FIXTURES)
        if self.capture_baseline is not None:
            names.add(StepName.CAPTURE_BASELINE)
        return frozenset(names)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StepsSpec:
        seed_raw = data.get("seed_fixtures")
        baseline_raw = data.get("capture_baseline")
        return cls(
            install_previous=StepCommand.from_dict(data["install_previous"]),
            seed_fixtures=StepCommand.from_dict(seed_raw) if seed_raw is not None else None,
            capture_baseline=(
                StepCommand.from_dict(baseline_raw) if baseline_raw is not None else None
            ),
            upgrade=StepCommand.from_dict(data["upgrade"]),
            verify=StepCommand.from_dict(data["verify"]),
        )


@dataclass(frozen=True, slots=True)
class AssertionSpec:
    """Typed continuity assertion declaration."""

    id: str
    type: AssertionType
    required: bool
    description: str | None = None
    params: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssertionSpec:
        reserved = {"id", "type", "required", "description"}
        extra = {str(k): v for k, v in data.items() if k not in reserved}
        desc = data.get("description")
        return cls(
            id=str(data["id"]),
            type=AssertionType(data["type"]),
            required=bool(data["required"]),
            description=str(desc) if desc is not None else None,
            params=MappingProxyType(extra),
        )


@dataclass(frozen=True, slots=True)
class ContractV1:
    """Validated UpgradeProof continuity contract (schema version 1)."""

    schema_version: int
    project: ProjectSpec
    platform: PlatformSpec
    upgrade: UpgradeSpec
    guest: GuestPolicy
    steps: StepsSpec
    assertions: tuple[AssertionSpec, ...]
    fixtures: FixturesSpec | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ContractV1:
        fixtures_raw = data.get("fixtures")
        return cls(
            schema_version=int(data["schema_version"]),
            project=ProjectSpec.from_dict(data["project"]),
            platform=PlatformSpec.from_dict(data["platform"]),
            upgrade=UpgradeSpec.from_dict(data["upgrade"]),
            guest=GuestPolicy.from_dict(data["guest"]),
            fixtures=FixturesSpec.from_dict(fixtures_raw) if fixtures_raw is not None else None,
            steps=StepsSpec.from_dict(data["steps"]),
            assertions=tuple(AssertionSpec.from_dict(item) for item in data["assertions"]),
        )


@dataclass(frozen=True, slots=True)
class LoadedContract:
    """Loaded contract together with canonical SHA-256 digest and source byte count."""

    contract: ContractV1
    sha256: str
    raw_size_bytes: int
