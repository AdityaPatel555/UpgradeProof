"""Read-only Windows host preflight detection for Windows Sandbox prerequisites (UP-023).

This module separates pure interpretation of host capability facts from read-only
OS, registry, Win32 API, and PowerShell/CIM probes. Importing this module performs
no host inspection, subprocess execution, feature modification, or privilege escalation.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol, Union

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows runtime
    winreg = None  # type: ignore[assignment]

from upgradeproof.preflight.models import (
    CapabilityRecord,
    CapabilityState,
    PreflightResult,
    evaluate_preflight,
)

# Stable capability identifiers
CAPABILITY_OS_SUPPORTED: str = "host.os.supported"
CAPABILITY_EDITION_SUPPORTED: str = "host.edition.supported"
CAPABILITY_ARCHITECTURE_SUPPORTED: str = "host.architecture.supported"
CAPABILITY_SANDBOX_FEATURE: str = "windows.sandbox.feature"
CAPABILITY_VIRTUALIZATION_EXTENSIONS: str = "hardware.virtualization.extensions"
CAPABILITY_VIRTUALIZATION_FIRMWARE: str = "hardware.virtualization.firmware"
CAPABILITY_MEMORY_MINIMUM: str = "sandbox.resources.memory"
CAPABILITY_CPU_MINIMUM: str = "sandbox.resources.cpu"
CAPABILITY_STORAGE_MINIMUM: str = "sandbox.resources.storage"
CAPABILITY_MEMORY_RECOMMENDED: str = "sandbox.resources.memory.recommended"
CAPABILITY_CPU_RECOMMENDED: str = "sandbox.resources.cpu.recommended"

CAPABILITY_IDS: tuple[str, ...] = (
    CAPABILITY_OS_SUPPORTED,
    CAPABILITY_EDITION_SUPPORTED,
    CAPABILITY_ARCHITECTURE_SUPPORTED,
    CAPABILITY_SANDBOX_FEATURE,
    CAPABILITY_VIRTUALIZATION_EXTENSIONS,
    CAPABILITY_VIRTUALIZATION_FIRMWARE,
    CAPABILITY_MEMORY_MINIMUM,
    CAPABILITY_CPU_MINIMUM,
    CAPABILITY_STORAGE_MINIMUM,
    CAPABILITY_MEMORY_RECOMMENDED,
    CAPABILITY_CPU_RECOMMENDED,
)

# Policy, feature, and hardware baselines
WINDOWS_SANDBOX_FEATURE_NAME: str = "Containers-DisposableClientVM"
WINDOWS_11_MIN_BUILD: int = 22000
WINDOWS_11_22H2_MIN_BUILD: int = 22621
WINDOWS_SANDBOX_PLATFORM_MIN_BUILD: int = 18362

MIN_MEMORY_BYTES: int = 4 * 1024**3  # 4 GiB
RECOMMENDED_MEMORY_BYTES: int = 8 * 1024**3  # 8 GiB
MIN_CPU_PHYSICAL_CORES: int = 2
RECOMMENDED_CPU_PHYSICAL_CORES: int = 4
RECOMMENDED_CPU_LOGICAL_PROCESSORS: int = 8
MIN_DISK_BYTES: int = 1_073_741_824  # 1 GiB (matches PlanningPrerequisites.minimum_disk_bytes)

DEFAULT_PROBE_TIMEOUT_SECONDS: float = 10.0
DEFAULT_PROBE_MAX_OUTPUT_BYTES: int = 16_384
MAX_PROCESSOR_SOCKETS: int = 64

_CURRENT_VERSION_REG_PATH: str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_SYSTEM_ENV_REG_PATH: str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"

_SAFE_TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_SAFE_EDITION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

_IMAGE_FILE_MACHINE_TO_ARCH: MappingProxyType[int, str] = MappingProxyType(
    {
        0x8664: "AMD64",
        0xAA64: "ARM64",
        0x014C: "x86",
        0x0200: "IA64",
    }
)

_PROCESSOR_ARCH_CODE_TO_NAME: MappingProxyType[int, str] = MappingProxyType(
    {
        9: "AMD64",
        12: "ARM64",
        0: "x86",
        6: "IA64",
    }
)

_ALLOWED_ERROR_REASONS: MappingProxyType[str, str] = MappingProxyType(
    {
        "tool_missing": "Required Windows query tooling (PowerShell or DISM) is unavailable.",
        "permission_denied": "Read-only host query lacked permission to verify capability.",
        "timeout": "Read-only host query timed out before completing.",
        "oversized_output": "Host query output exceeded the allowed safety limit.",
        "malformed_output": "Host query returned malformed or unexpected data.",
        "os_error": "Host operating system query failed with an I/O or API error.",
        "query_failed": "Read-only host query failed.",
    }
)

# Normalized Windows edition classifications from EditionID registry values.
_SUPPORTED_EDITION_IDS: MappingProxyType[str, str] = MappingProxyType(
    {
        "professional": "pro",
        "professionaln": "pro",
        "professionalworkstation": "pro",
        "professionalworkstationn": "pro",
        "professionalworkstations": "pro",
        "professionalworkstationsn": "pro",
        "enterprise": "enterprise",
        "enterprisen": "enterprise",
        "enterprises": "enterprise",
        "enterprisesn": "enterprise",
        "enterpriseg": "enterprise",
        "enterprisegn": "enterprise",
        "professionaleducation": "pro_education",
        "professionaleducationn": "pro_education",
        "cloudedition": "se",
        "cloudeditionn": "se",
        "education": "education",
        "educationn": "education",
    }
)

_UNSUPPORTED_EDITION_IDS: MappingProxyType[str, str] = MappingProxyType(
    {
        "core": "home",
        "coren": "home",
        "coresinglelanguage": "home",
        "corecountryspecific": "home",
        "home": "home",
        "cloud": "s_mode",
        "cloudn": "s_mode",
        "starter": "starter",
        "startern": "starter",
    }
)

# Verified Win32 GetProductInfo / Win32_OperatingSystem.OperatingSystemSKU values.
_SUPPORTED_PRODUCT_SKUS: MappingProxyType[int, str] = MappingProxyType(
    {
        4: "enterprise",  # PRODUCT_ENTERPRISE
        27: "enterprise",  # PRODUCT_ENTERPRISE_N
        48: "pro",  # PRODUCT_PROFESSIONAL
        49: "pro",  # PRODUCT_PROFESSIONAL_N
        70: "enterprise",  # PRODUCT_ENTERPRISE_E
        121: "education",  # PRODUCT_EDUCATION
        122: "education",  # PRODUCT_EDUCATION_N
        125: "enterprise",  # PRODUCT_ENTERPRISE_S
        126: "enterprise",  # PRODUCT_ENTERPRISE_S_N
        161: "pro",  # PRODUCT_PRO_WORKSTATION
        162: "pro",  # PRODUCT_PRO_WORKSTATION_N
        164: "pro_education",  # PRODUCT_PRO_FOR_EDUCATION
        165: "pro_education",  # PRODUCT_PRO_FOR_EDUCATION_N
        171: "enterprise",  # PRODUCT_ENTERPRISE_G
        172: "enterprise",  # PRODUCT_ENTERPRISE_G_N
        202: "se",  # PRODUCT_CLOUDEDITIONN
        203: "se",  # PRODUCT_CLOUDEDITION
    }
)

_UNSUPPORTED_PRODUCT_SKUS: MappingProxyType[int, str] = MappingProxyType(
    {
        98: "home",  # PRODUCT_CORE_N
        99: "home",  # PRODUCT_CORE_COUNTRYSPECIFIC
        100: "home",  # PRODUCT_CORE_SINGLELANGUAGE
        101: "home",  # PRODUCT_CORE
        178: "s_mode",  # PRODUCT_CLOUD
        179: "s_mode",  # PRODUCT_CLOUDN
    }
)

_FEATURE_STATES_AVAILABLE: frozenset[str] = frozenset({"enabled"})
_FEATURE_STATES_UNAVAILABLE: frozenset[str] = frozenset(
    {"disabled", "disabledwithpayloadremoved"}
)
_FEATURE_STATES_PENDING_OR_UNKNOWN: frozenset[str] = frozenset(
    {
        "enablepending",
        "disablepending",
        "installpending",
        "uninstallpending",
        "partiallyinstalled",
        "superseded",
        "absent",
        "unknown",
    }
)

_VM_MANUFACTURER_RE = re.compile(
    r"\b(?:vmware|qemu|innotek|parallels|xen|bochs|nutanix|bhyve)\b",
    re.IGNORECASE,
)
_VM_MODEL_RE = re.compile(
    r"\b(?:virtual machine|xen|bochs|hvm domu|google compute engine|bhyve|openstack|kvm)\b"
    r"|\b(?:vmware|virtualbox|qemu|parallels)"
    r"|\bstandard pc \((?:i440fx|q35)\b",
    re.IGNORECASE,
)
_VM_BIOS_RE = re.compile(
    r"\b(?:vmware|virtualbox|qemu|bochs|parallels|nutanix|bhyve|hyper-v uefi)\b"
    r"|\b(?:vbox|vrtual)\s*-",
    re.IGNORECASE,
)
_VM_BASEBOARD_RE = re.compile(
    r"\b(?:virtual machine|vmware|virtualbox|innotek|qemu|bochs|parallels|nutanix|bhyve|440bx desktop reference platform)\b",
    re.IGNORECASE,
)
_MAX_OPTIONAL_CIM_RECORDS: int = 16

# Fixed, internally authored, strictly read-only PowerShell scripts (no user interpolation,
# single-quoted only so CreateProcess argv quoting never strips inner quotes).
_SANDBOX_FEATURE_QUERY_SCRIPT: str = (
    "$ErrorActionPreference = 'Stop'; "
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "try { "
    "$f = Get-WindowsOptionalFeature -Online -FeatureName 'Containers-DisposableClientVM' -ErrorAction Stop; "
    "if ($null -eq $f) { "
    "[pscustomobject]@{ source = 'dism_optional_feature'; feature_name = 'Containers-DisposableClientVM'; state = $null } | ConvertTo-Json -Compress "
    "} else { "
    "[pscustomobject]@{ source = 'dism_optional_feature'; feature_name = [string]$f.FeatureName; state = [string]$f.State } | ConvertTo-Json -Compress "
    "} "
    "} catch { "
    "if ($_.Exception.Message -match 'elevation|0x800702e4') { "
    "$c = Get-CimInstance -ClassName Win32_OptionalFeature -Filter 'Name = ''Containers-DisposableClientVM''' -ErrorAction Stop; "
    "if ($null -eq $c) { "
    "[pscustomobject]@{ source = 'win32_optional_feature'; feature_name = 'Containers-DisposableClientVM'; install_state = $null } | ConvertTo-Json -Compress "
    "} else { "
    "[pscustomobject]@{ source = 'win32_optional_feature'; feature_name = [string]$c.Name; install_state = [int]$c.InstallState } | ConvertTo-Json -Compress "
    "} "
    "} else { throw } "
    "}"
)

_VIRTUALIZATION_QUERY_SCRIPT: str = (
    "$ErrorActionPreference = 'Stop'; "
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    "$procs = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | "
    "Select-Object VMMonitorModeExtensions, SecondLevelAddressTranslationExtensions, VirtualizationFirmwareEnabled); "
    "$cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop | "
    "Select-Object HypervisorPresent, Manufacturer, Model, SystemFamily; "
    "$bios = try { @(Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue | "
    "Select-Object Manufacturer, SMBIOSBIOSVersion, Version) } catch { @() }; "
    "$bb = try { @(Get-CimInstance -ClassName Win32_BaseBoard -ErrorAction SilentlyContinue | "
    "Select-Object Manufacturer, Product) } catch { @() }; "
    "[pscustomobject]@{ processors = $procs; computer_system = $cs; bios = $bios; baseboard = $bb } | ConvertTo-Json -Depth 4 -Compress"
)


class HostProbeError(RuntimeError):
    """Sanitized host probe failure carrying only an allowlisted reason code."""

    def __init__(self, reason_code: str = "query_failed") -> None:
        normalized = reason_code if reason_code in _ALLOWED_ERROR_REASONS else "query_failed"
        self.reason_code = normalized
        super().__init__(_ALLOWED_ERROR_REASONS[normalized])


@dataclass(frozen=True, slots=True)
class HostProbeFailure:
    """Explicit failure outcome for an independent probe without leaking raw OS details."""

    reason_code: str

    def __post_init__(self) -> None:
        normalized = self.reason_code if self.reason_code in _ALLOWED_ERROR_REASONS else "query_failed"
        object.__setattr__(self, "reason_code", normalized)

    @property
    def sanitized_message(self) -> str:
        return _ALLOWED_ERROR_REASONS[self.reason_code]


@dataclass(frozen=True, slots=True)
class HostPlatformObservation:
    """Normalized host OS platform observation."""

    os_family: str

    def __post_init__(self) -> None:
        cleaned = (self.os_family or "unknown").strip().lower()
        if not _SAFE_TAG_RE.fullmatch(cleaned):
            cleaned = "unknown"
        object.__setattr__(self, "os_family", cleaned)

    @property
    def is_windows(self) -> bool:
        return self.os_family == "windows"


@dataclass(frozen=True, slots=True)
class WindowsOsObservation:
    """Read-only Windows OS version, build, and product type facts."""

    major_version: int | None
    minor_version: int | None
    build_number: int | None
    display_version: str | None = None
    installation_type: str | None = None
    product_type: int | None = None


@dataclass(frozen=True, slots=True)
class WindowsEditionObservation:
    """Read-only Windows edition identifier and SKU facts."""

    edition_id: str | None = None
    product_sku: int | None = None


@dataclass(frozen=True, slots=True)
class NativeArchitectureObservation:
    """Read-only native OS architecture observation (independent of WOW64/emulation)."""

    architecture: str | None = None


@dataclass(frozen=True, slots=True)
class SandboxFeatureObservation:
    """Read-only Windows Sandbox optional feature observation."""

    feature_name: str = WINDOWS_SANDBOX_FEATURE_NAME
    source: str = "dism_optional_feature"
    state: str | None = None
    install_state: int | None = None


@dataclass(frozen=True, slots=True)
class VirtualizationObservation:
    """Read-only CPU virtualization extensions, firmware enablement, and hypervisor facts."""

    vm_monitor_mode_extensions: bool | None = None
    slat_extensions: bool | None = None
    virtualization_firmware_enabled: bool | None = None
    hypervisor_present: bool | None = None
    running_in_vm: bool | None = None
    nested_virtualization_verified: bool | None = None


@dataclass(frozen=True, slots=True)
class MemoryObservation:
    """Read-only physical RAM observation in bytes."""

    total_physical_bytes: int | None = None


@dataclass(frozen=True, slots=True)
class CpuObservation:
    """Read-only CPU physical core and logical processor counts."""

    physical_cores: int | None = None
    logical_processors: int | None = None


@dataclass(frozen=True, slots=True)
class StorageObservation:
    """Read-only free disk space observation in bytes (never stores paths)."""

    available_bytes: int | None = None


OsResult = Union[WindowsOsObservation, HostProbeFailure, None]
EditionResult = Union[WindowsEditionObservation, HostProbeFailure, None]
ArchitectureResult = Union[NativeArchitectureObservation, HostProbeFailure, None]
FeatureResult = Union[SandboxFeatureObservation, HostProbeFailure, None]
VirtualizationResult = Union[VirtualizationObservation, HostProbeFailure, None]
MemoryResult = Union[MemoryObservation, HostProbeFailure, None]
CpuResult = Union[CpuObservation, HostProbeFailure, None]
StorageResult = Union[StorageObservation, HostProbeFailure, None]


@dataclass(frozen=True, slots=True)
class WindowsHostSnapshot:
    """Complete set of independent read-only host observations for pure preflight evaluation."""

    platform: HostPlatformObservation
    windows_os: OsResult = None
    edition: EditionResult = None
    architecture: ArchitectureResult = None
    sandbox_feature: FeatureResult = None
    virtualization: VirtualizationResult = None
    memory: MemoryResult = None
    cpu: CpuResult = None
    storage: StorageResult = None


class CommandRunner(Protocol):
    """Subprocess execution protocol for read-only PowerShell queries."""

    def __call__(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
    ) -> subprocess.CompletedProcess[bytes] | subprocess.CompletedProcess[str]:
        ...


class WindowsHostProbe(Protocol):
    """Narrow host-probe interface decoupling OS queries from pure preflight interpretation."""

    def probe_platform(self) -> HostPlatformObservation:
        ...

    def probe_windows_os(self) -> WindowsOsObservation | HostProbeFailure:
        ...

    def probe_windows_edition(self) -> WindowsEditionObservation | HostProbeFailure:
        ...

    def probe_native_architecture(self) -> NativeArchitectureObservation | HostProbeFailure:
        ...

    def probe_sandbox_feature(self) -> SandboxFeatureObservation | HostProbeFailure:
        ...

    def probe_virtualization(self) -> VirtualizationObservation | HostProbeFailure:
        ...

    def probe_memory(self) -> MemoryObservation | HostProbeFailure:
        ...

    def probe_cpu(self) -> CpuObservation | HostProbeFailure:
        ...

    def probe_storage(self) -> StorageObservation | HostProbeFailure:
        ...


def _strict_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _strict_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = val
    return obj


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token!r}")


def _parse_bounded_json_object(
    raw_output: bytes | str,
    *,
    max_bytes: int = DEFAULT_PROBE_MAX_OUTPUT_BYTES,
) -> Mapping[str, Any] | HostProbeFailure:
    if isinstance(raw_output, str):
        raw_bytes = raw_output.encode("utf-8", errors="surrogatepass")
    elif isinstance(raw_output, (bytes, bytearray)):
        raw_bytes = bytes(raw_output)
    else:
        return HostProbeFailure("malformed_output")

    if len(raw_bytes) > max_bytes:
        return HostProbeFailure("oversized_output")

    try:
        text = raw_bytes.decode("utf-8", errors="strict").strip()
    except UnicodeDecodeError:
        return HostProbeFailure("malformed_output")

    if not text:
        return HostProbeFailure("malformed_output")

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (ValueError, RecursionError):
        return HostProbeFailure("malformed_output")

    if not isinstance(parsed, Mapping):
        return HostProbeFailure("malformed_output")
    return parsed


def _records_match_vm_pattern(
    records: Sequence[Mapping[str, Any]],
    keys: tuple[str, ...],
    pattern: re.Pattern[str],
) -> bool:
    for record in records:
        for key in keys:
            raw_val = record.get(key)
            if isinstance(raw_val, str):
                cleaned = raw_val.strip()
                if cleaned and pattern.search(cleaned):
                    return True
    return False


def _classify_vm_from_system_info(
    manufacturer: Any,
    model: Any,
    *,
    system_family: Any = None,
    bios_records: Sequence[Mapping[str, Any]] = (),
    baseboard_records: Sequence[Mapping[str, Any]] = (),
    hypervisor_present: bool | None = None,
) -> bool | None:
    """Conservatively classifies VM indicators; returns True only on reliable VM evidence, else None."""
    mfg = manufacturer.strip() if isinstance(manufacturer, str) else ""
    mdl = model.strip() if isinstance(model, str) else ""
    family = system_family.strip() if isinstance(system_family, str) else ""

    if mfg and _VM_MANUFACTURER_RE.search(mfg):
        return True
    if mdl and _VM_MODEL_RE.search(mdl):
        return True
    if family and _VM_MODEL_RE.search(family):
        return True

    bios_match = _records_match_vm_pattern(
        bios_records,
        ("Manufacturer", "SMBIOSBIOSVersion", "Version"),
        _VM_BIOS_RE,
    )
    baseboard_match = _records_match_vm_pattern(
        baseboard_records,
        ("Manufacturer", "Product"),
        _VM_BASEBOARD_RE,
    )
    # Require independent DMI or hypervisor corroboration so a single BIOS/BaseBoard
    # string cannot establish VM classification on its own.
    if bios_match and baseboard_match:
        return True
    if (bios_match or baseboard_match) and hypervisor_present is True:
        return True
    return None


def parse_sandbox_feature_output(
    raw_output: bytes | str,
    *,
    max_bytes: int = DEFAULT_PROBE_MAX_OUTPUT_BYTES,
) -> SandboxFeatureObservation | HostProbeFailure:
    """Strictly parses bounded JSON output from the read-only Sandbox feature query."""
    parsed = _parse_bounded_json_object(raw_output, max_bytes=max_bytes)
    if isinstance(parsed, HostProbeFailure):
        return parsed

    source = parsed.get("source")
    if source not in ("dism_optional_feature", "win32_optional_feature"):
        return HostProbeFailure("malformed_output")

    raw_name = parsed.get("feature_name")
    if raw_name is not None and raw_name != WINDOWS_SANDBOX_FEATURE_NAME:
        return HostProbeFailure("malformed_output")

    if source == "dism_optional_feature":
        raw_state = parsed.get("state")
        if raw_state is not None and not isinstance(raw_state, str):
            return HostProbeFailure("malformed_output")
        cleaned_state = raw_state.strip() if isinstance(raw_state, str) and raw_state.strip() else None
        return SandboxFeatureObservation(
            feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
            source=source,
            state=cleaned_state,
            install_state=None,
        )

    raw_install_state = parsed.get("install_state")
    if raw_install_state is not None and (
        isinstance(raw_install_state, bool) or not isinstance(raw_install_state, int)
    ):
        return HostProbeFailure("malformed_output")
    return SandboxFeatureObservation(
        feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
        source=source,
        state=None,
        install_state=raw_install_state,
    )


def _aggregate_processor_bool(processors: Sequence[Mapping[str, Any]], key: str) -> bool | None:
    values: list[bool] = []
    for proc in processors:
        raw = proc.get(key)
        if raw is None:
            return None
        val = _strict_bool(raw)
        if val is None:
            return None
        values.append(val)
    return all(values)


def _extract_optional_cim_records(
    raw_value: Any,
) -> list[Mapping[str, Any]] | HostProbeFailure:
    if raw_value is None:
        return []
    if isinstance(raw_value, Mapping):
        return [raw_value]
    if isinstance(raw_value, Sequence) and not isinstance(raw_value, (str, bytes, bytearray)):
        if len(raw_value) > _MAX_OPTIONAL_CIM_RECORDS:
            return HostProbeFailure("malformed_output")
        if not all(isinstance(item, Mapping) for item in raw_value):
            return HostProbeFailure("malformed_output")
        return list(raw_value)
    return HostProbeFailure("malformed_output")


def parse_virtualization_output(
    raw_output: bytes | str,
    *,
    max_bytes: int = DEFAULT_PROBE_MAX_OUTPUT_BYTES,
) -> VirtualizationObservation | HostProbeFailure:
    """Strictly parses bounded JSON output from the read-only CIM virtualization query."""
    parsed = _parse_bounded_json_object(raw_output, max_bytes=max_bytes)
    if isinstance(parsed, HostProbeFailure):
        return parsed

    raw_procs = parsed.get("processors")
    if isinstance(raw_procs, Mapping):
        proc_list: list[Mapping[str, Any]] = [raw_procs]
    elif isinstance(raw_procs, Sequence) and not isinstance(raw_procs, (str, bytes, bytearray)):
        if not raw_procs or len(raw_procs) > MAX_PROCESSOR_SOCKETS:
            return HostProbeFailure("malformed_output")
        if not all(isinstance(item, Mapping) for item in raw_procs):
            return HostProbeFailure("malformed_output")
        proc_list = list(raw_procs)
    else:
        return HostProbeFailure("malformed_output")

    raw_cs = parsed.get("computer_system")
    if isinstance(raw_cs, Sequence) and not isinstance(raw_cs, (str, bytes, bytearray)):
        if len(raw_cs) != 1 or not isinstance(raw_cs[0], Mapping):
            return HostProbeFailure("malformed_output")
        cs_map: Mapping[str, Any] = raw_cs[0]
    elif isinstance(raw_cs, Mapping):
        cs_map = raw_cs
    else:
        return HostProbeFailure("malformed_output")

    bios_records = _extract_optional_cim_records(parsed.get("bios"))
    if isinstance(bios_records, HostProbeFailure):
        return bios_records
    baseboard_records = _extract_optional_cim_records(parsed.get("baseboard"))
    if isinstance(baseboard_records, HostProbeFailure):
        return baseboard_records

    vm_mon = _aggregate_processor_bool(proc_list, "VMMonitorModeExtensions")
    slat = _aggregate_processor_bool(proc_list, "SecondLevelAddressTranslationExtensions")
    virt_fw = _aggregate_processor_bool(proc_list, "VirtualizationFirmwareEnabled")
    hypervisor = _strict_bool(cs_map.get("HypervisorPresent"))
    running_in_vm = _classify_vm_from_system_info(
        cs_map.get("Manufacturer"),
        cs_map.get("Model"),
        system_family=cs_map.get("SystemFamily"),
        bios_records=bios_records,
        baseboard_records=baseboard_records,
        hypervisor_present=hypervisor,
    )

    return VirtualizationObservation(
        vm_monitor_mode_extensions=vm_mon,
        slat_extensions=slat,
        virtualization_firmware_enabled=virt_fw,
        hypervisor_present=hypervisor,
        running_in_vm=running_in_vm,
        nested_virtualization_verified=None,
    )


def _normalize_architecture(raw_arch: Any) -> str | None:
    if not isinstance(raw_arch, str):
        return None
    cleaned = raw_arch.strip().lower()
    mapping = {
        "amd64": "AMD64",
        "x64": "AMD64",
        "x86_64": "AMD64",
        "arm64": "ARM64",
        "aarch64": "ARM64",
        "x86": "x86",
        "i386": "x86",
        "i686": "x86",
        "ia64": "IA64",
    }
    return mapping.get(cleaned)


def _sanitize_short_tag(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned if _SAFE_TAG_RE.fullmatch(cleaned) else None


def _sanitize_edition_id(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned if _SAFE_EDITION_ID_RE.fullmatch(cleaned) else None


def _evaluate_os_record(
    platform: HostPlatformObservation,
    os_obs: OsResult,
) -> tuple[CapabilityRecord, WindowsOsObservation | None]:
    expected = {
        "os_family": "windows",
        "product_family": "windows_11",
        "minimum_build": WINDOWS_11_MIN_BUILD,
        "sandbox_platform_minimum_build": WINDOWS_SANDBOX_PLATFORM_MIN_BUILD,
    }

    if not platform.is_windows:
        record = CapabilityRecord(
            id=CAPABILITY_OS_SUPPORTED,
            name="Supported Windows 11 host OS",
            state=CapabilityState.UNAVAILABLE,
            required=True,
            message=(
                f"Host operating system '{platform.os_family}' is not Windows; "
                "UpgradeProof Windows Sandbox requires a supported Windows 11 host."
            ),
            expected=expected,
            observed={
                "os_family": platform.os_family,
                "meets_product_policy": False,
                "meets_sandbox_platform_minimum": False,
            },
        )
        return record, None

    if isinstance(os_obs, HostProbeFailure):
        return (
            CapabilityRecord(
                id=CAPABILITY_OS_SUPPORTED,
                name="Supported Windows 11 host OS",
                state=CapabilityState.UNKNOWN,
                required=True,
                message=f"Could not verify Windows OS version and build ({os_obs.sanitized_message})",
                expected=expected,
                observed={"os_family": "windows", "error": os_obs.reason_code},
            ),
            None,
        )

    if not isinstance(os_obs, WindowsOsObservation):
        return (
            CapabilityRecord(
                id=CAPABILITY_OS_SUPPORTED,
                name="Supported Windows 11 host OS",
                state=CapabilityState.UNKNOWN,
                required=True,
                message="Windows OS version and build were not reported.",
                expected=expected,
                observed={"os_family": "windows"},
            ),
            None,
        )

    major = _strict_int(os_obs.major_version)
    minor = _strict_int(os_obs.minor_version)
    build = _strict_int(os_obs.build_number)
    display_version = _sanitize_short_tag(os_obs.display_version)
    install_type = (
        os_obs.installation_type.strip().lower()
        if isinstance(os_obs.installation_type, str) and os_obs.installation_type.strip()
        else None
    )
    product_type = _strict_int(os_obs.product_type)

    if major is None or build is None or major < 0 or build < 0:
        return (
            CapabilityRecord(
                id=CAPABILITY_OS_SUPPORTED,
                name="Supported Windows 11 host OS",
                state=CapabilityState.UNKNOWN,
                required=True,
                message="Windows version or build number could not be verified.",
                expected=expected,
                observed={"os_family": "windows"},
            ),
            None,
        )

    minor_val = minor if minor is not None and minor >= 0 else 0
    version_str = f"{major}.{minor_val}.{build}"
    is_server = (install_type is not None and install_type != "client") or (
        product_type is not None and product_type != 1
    )

    if is_server:
        observed: dict[str, Any] = {
            "os_family": "windows",
            "product_family": "windows_server",
            "version": version_str,
            "build": build,
            "meets_product_policy": False,
            "meets_sandbox_platform_minimum": False,
        }
        if display_version is not None:
            observed["display_version"] = display_version
        return (
            CapabilityRecord(
                id=CAPABILITY_OS_SUPPORTED,
                name="Supported Windows 11 host OS",
                state=CapabilityState.UNAVAILABLE,
                required=True,
                message=(
                    f"Host is Windows Server (build {build}); "
                    "UpgradeProof supports Windows 11 client hosts only."
                ),
                expected=expected,
                observed=observed,
            ),
            os_obs,
        )

    meets_win11 = major > 10 or (major == 10 and build >= WINDOWS_11_MIN_BUILD)
    meets_sandbox_floor = major > 10 or (
        major == 10 and build >= WINDOWS_SANDBOX_PLATFORM_MIN_BUILD
    )

    if meets_win11:
        observed = {
            "os_family": "windows",
            "product_family": "windows_11",
            "version": version_str,
            "build": build,
            "meets_product_policy": True,
            "meets_sandbox_platform_minimum": True,
        }
        if display_version is not None:
            observed["display_version"] = display_version
        return (
            CapabilityRecord(
                id=CAPABILITY_OS_SUPPORTED,
                name="Supported Windows 11 host OS",
                state=CapabilityState.AVAILABLE,
                required=True,
                message=f"Windows 11 host verified (version {version_str}).",
                expected=expected,
                observed=observed,
            ),
            os_obs,
        )

    if meets_sandbox_floor:
        observed = {
            "os_family": "windows",
            "product_family": "windows_10",
            "version": version_str,
            "build": build,
            "meets_product_policy": False,
            "meets_sandbox_platform_minimum": True,
        }
        if display_version is not None:
            observed["display_version"] = display_version
        return (
            CapabilityRecord(
                id=CAPABILITY_OS_SUPPORTED,
                name="Supported Windows 11 host OS",
                state=CapabilityState.UNAVAILABLE,
                required=True,
                message=(
                    f"Host is Windows 10 (build {build}). Microsoft documents Windows Sandbox "
                    f"on Windows 10 1903+ (build {WINDOWS_SANDBOX_PLATFORM_MIN_BUILD}+), "
                    f"but UpgradeProof supports Windows 11 (build {WINDOWS_11_MIN_BUILD}+) only."
                ),
                expected=expected,
                observed=observed,
            ),
            os_obs,
        )

    observed = {
        "os_family": "windows",
        "product_family": "windows_legacy",
        "version": version_str,
        "build": build,
        "meets_product_policy": False,
        "meets_sandbox_platform_minimum": False,
    }
    if display_version is not None:
        observed["display_version"] = display_version
    return (
        CapabilityRecord(
            id=CAPABILITY_OS_SUPPORTED,
            name="Supported Windows 11 host OS",
            state=CapabilityState.UNAVAILABLE,
            required=True,
            message=(
                f"Host Windows version {version_str} is below both UpgradeProof's Windows 11 "
                f"policy (build {WINDOWS_11_MIN_BUILD}+) and Windows Sandbox's Windows 10 1903 "
                f"floor (build {WINDOWS_SANDBOX_PLATFORM_MIN_BUILD}+)."
            ),
            expected=expected,
            observed=observed,
        ),
        os_obs,
    )


def _not_queried_record(
    capability_id: str,
    name: str,
    *,
    required: bool,
    expected: Any,
) -> CapabilityRecord:
    return CapabilityRecord(
        id=capability_id,
        name=name,
        state=CapabilityState.UNKNOWN,
        required=required,
        message="Not queried because the host operating system is not Windows.",
        expected=expected,
        observed=None,
    )


def _classify_edition(
    obs: WindowsEditionObservation,
) -> tuple[CapabilityState, str | None, str | None, int | None, str]:
    clean_id = _sanitize_edition_id(obs.edition_id)
    sku = _strict_int(obs.product_sku)

    id_status: tuple[bool, str] | None = None
    if clean_id is not None:
        key = clean_id.lower()
        if key in _SUPPORTED_EDITION_IDS:
            id_status = (True, _SUPPORTED_EDITION_IDS[key])
        elif key in _UNSUPPORTED_EDITION_IDS:
            id_status = (False, _UNSUPPORTED_EDITION_IDS[key])
        elif key.startswith("server"):
            id_status = (False, "server")

    sku_status: tuple[bool, str] | None = None
    if sku is not None:
        if sku in _SUPPORTED_PRODUCT_SKUS:
            sku_status = (True, _SUPPORTED_PRODUCT_SKUS[sku])
        elif sku in _UNSUPPORTED_PRODUCT_SKUS:
            sku_status = (False, _UNSUPPORTED_PRODUCT_SKUS[sku])

    if id_status is not None and sku_status is not None and id_status[0] != sku_status[0]:
        return (
            CapabilityState.UNKNOWN,
            clean_id,
            None,
            sku,
            "Windows edition identifier and product SKU reported conflicting support states.",
        )

    resolved = id_status if id_status is not None else sku_status
    if resolved is None:
        return (
            CapabilityState.UNKNOWN,
            clean_id,
            None,
            sku,
            "Windows edition could not be classified as a known supported or unsupported edition.",
        )

    supported, family = resolved
    if supported:
        return (
            CapabilityState.AVAILABLE,
            clean_id,
            family,
            sku,
            f"Windows edition '{family}' supports Windows Sandbox.",
        )
    return (
        CapabilityState.UNAVAILABLE,
        clean_id,
        family,
        sku,
        f"Windows edition '{family}' does not support Windows Sandbox.",
    )


def _evaluate_edition_record(
    platform: HostPlatformObservation,
    edition_obs: EditionResult,
) -> CapabilityRecord:
    expected = {"supported_editions": ["pro", "enterprise", "pro_education", "se", "education"]}
    name = "Supported Windows edition"

    if not platform.is_windows:
        return _not_queried_record(CAPABILITY_EDITION_SUPPORTED, name, required=True, expected=expected)
    if isinstance(edition_obs, HostProbeFailure):
        return CapabilityRecord(
            id=CAPABILITY_EDITION_SUPPORTED,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=f"Could not verify Windows edition ({edition_obs.sanitized_message})",
            expected=expected,
            observed={"error": edition_obs.reason_code},
        )
    if not isinstance(edition_obs, WindowsEditionObservation):
        return CapabilityRecord(
            id=CAPABILITY_EDITION_SUPPORTED,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Windows edition was not reported.",
            expected=expected,
            observed=None,
        )

    state, clean_id, family, sku, message = _classify_edition(edition_obs)
    observed: dict[str, Any] = {
        "edition_id": clean_id,
        "normalized_edition": family,
        "product_sku": sku,
    }
    return CapabilityRecord(
        id=CAPABILITY_EDITION_SUPPORTED,
        name=name,
        state=state,
        required=True,
        message=message,
        expected=expected,
        observed=observed,
    )


def _evaluate_architecture_record(
    platform: HostPlatformObservation,
    arch_obs: ArchitectureResult,
    valid_os: WindowsOsObservation | None,
) -> CapabilityRecord:
    expected = {
        "supported_architectures": ["AMD64", "ARM64"],
        "arm64_minimum_build": WINDOWS_11_22H2_MIN_BUILD,
        "arm64_minimum_display_version": "22H2",
    }
    name = "Supported native CPU architecture"

    if not platform.is_windows:
        return _not_queried_record(
            CAPABILITY_ARCHITECTURE_SUPPORTED, name, required=True, expected=expected
        )
    if isinstance(arch_obs, HostProbeFailure):
        return CapabilityRecord(
            id=CAPABILITY_ARCHITECTURE_SUPPORTED,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=f"Could not verify native OS architecture ({arch_obs.sanitized_message})",
            expected=expected,
            observed={"error": arch_obs.reason_code},
        )
    if not isinstance(arch_obs, NativeArchitectureObservation):
        return CapabilityRecord(
            id=CAPABILITY_ARCHITECTURE_SUPPORTED,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Native OS architecture was not reported.",
            expected=expected,
            observed=None,
        )

    normalized_arch = _normalize_architecture(arch_obs.architecture)
    if normalized_arch is None:
        return CapabilityRecord(
            id=CAPABILITY_ARCHITECTURE_SUPPORTED,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Native OS architecture could not be recognized.",
            expected=expected,
            observed={"native_architecture": None},
        )

    if normalized_arch == "AMD64":
        return CapabilityRecord(
            id=CAPABILITY_ARCHITECTURE_SUPPORTED,
            name=name,
            state=CapabilityState.AVAILABLE,
            required=True,
            message="Native OS architecture AMD64 is supported by Windows Sandbox.",
            expected=expected,
            observed={"native_architecture": "AMD64"},
        )

    if normalized_arch == "ARM64":
        if valid_os is None:
            return CapabilityRecord(
                id=CAPABILITY_ARCHITECTURE_SUPPORTED,
                name=name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=(
                    "Native OS architecture is ARM64, but Windows build could not be verified "
                    f"to confirm the Windows 11 22H2 (build {WINDOWS_11_22H2_MIN_BUILD}+) baseline."
                ),
                expected=expected,
                observed={"native_architecture": "ARM64", "build": None, "meets_arm64_baseline": None},
            )
        major = _strict_int(valid_os.major_version)
        build = _strict_int(valid_os.build_number)
        install_type = (
            valid_os.installation_type.strip().lower()
            if isinstance(valid_os.installation_type, str) and valid_os.installation_type.strip()
            else None
        )
        product_type = _strict_int(valid_os.product_type)
        is_server = (install_type is not None and install_type != "client") or (
            product_type is not None and product_type != 1
        )
        if major is None or build is None:
            return CapabilityRecord(
                id=CAPABILITY_ARCHITECTURE_SUPPORTED,
                name=name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=(
                    "Native OS architecture is ARM64, but Windows build could not be verified "
                    f"for the Windows 11 22H2 (build {WINDOWS_11_22H2_MIN_BUILD}+) baseline."
                ),
                expected=expected,
                observed={"native_architecture": "ARM64", "build": None, "meets_arm64_baseline": None},
            )
        meets_22h2 = (not is_server) and (
            major > 10 or (major == 10 and build >= WINDOWS_11_22H2_MIN_BUILD)
        )
        if meets_22h2:
            return CapabilityRecord(
                id=CAPABILITY_ARCHITECTURE_SUPPORTED,
                name=name,
                state=CapabilityState.AVAILABLE,
                required=True,
                message=(
                    f"Native OS architecture ARM64 on build {build} satisfies the "
                    f"Windows 11 22H2 (build {WINDOWS_11_22H2_MIN_BUILD}+) baseline."
                ),
                expected=expected,
                observed={
                    "native_architecture": "ARM64",
                    "build": build,
                    "meets_arm64_baseline": True,
                },
            )
        return CapabilityRecord(
            id=CAPABILITY_ARCHITECTURE_SUPPORTED,
            name=name,
            state=CapabilityState.UNAVAILABLE,
            required=True,
            message=(
                f"Native OS architecture ARM64 on build {build} does not meet the "
                f"Windows 11 22H2 (build {WINDOWS_11_22H2_MIN_BUILD}+) baseline for Windows Sandbox."
            ),
            expected=expected,
            observed={
                "native_architecture": "ARM64",
                "build": build,
                "meets_arm64_baseline": False,
            },
        )

    return CapabilityRecord(
        id=CAPABILITY_ARCHITECTURE_SUPPORTED,
        name=name,
        state=CapabilityState.UNAVAILABLE,
        required=True,
        message=(
            f"Native OS architecture '{normalized_arch}' is unsupported; "
            "Windows Sandbox requires AMD64 or Windows 11 22H2+ ARM64."
        ),
        expected=expected,
        observed={"native_architecture": normalized_arch},
    )


def _evaluate_sandbox_feature_record(
    platform: HostPlatformObservation,
    feature_obs: FeatureResult,
) -> CapabilityRecord:
    expected = {"feature_name": WINDOWS_SANDBOX_FEATURE_NAME, "state": "Enabled"}
    name = "Windows Sandbox optional feature"

    if not platform.is_windows:
        return _not_queried_record(CAPABILITY_SANDBOX_FEATURE, name, required=True, expected=expected)
    if isinstance(feature_obs, HostProbeFailure):
        return CapabilityRecord(
            id=CAPABILITY_SANDBOX_FEATURE,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=(
                f"Could not determine '{WINDOWS_SANDBOX_FEATURE_NAME}' state "
                f"({feature_obs.sanitized_message})"
            ),
            expected=expected,
            observed={"feature_name": WINDOWS_SANDBOX_FEATURE_NAME, "error": feature_obs.reason_code},
        )
    if not isinstance(feature_obs, SandboxFeatureObservation):
        return CapabilityRecord(
            id=CAPABILITY_SANDBOX_FEATURE,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=f"Optional feature '{WINDOWS_SANDBOX_FEATURE_NAME}' state was not reported.",
            expected=expected,
            observed={"feature_name": WINDOWS_SANDBOX_FEATURE_NAME},
        )

    if feature_obs.feature_name != WINDOWS_SANDBOX_FEATURE_NAME:
        return CapabilityRecord(
            id=CAPABILITY_SANDBOX_FEATURE,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Optional feature query returned an unexpected feature identifier.",
            expected=expected,
            observed={"feature_name": WINDOWS_SANDBOX_FEATURE_NAME, "error": "malformed_output"},
        )

    if feature_obs.source == "win32_optional_feature":
        install_state = _strict_int(feature_obs.install_state)
        state_label_map = {1: "Enabled", 2: "Disabled", 3: "Absent", 4: "Unknown"}
        state_label = state_label_map.get(install_state) if install_state is not None else None
        observed = {
            "feature_name": WINDOWS_SANDBOX_FEATURE_NAME,
            "source": "win32_optional_feature",
            "install_state": install_state,
            "state": state_label,
        }
        if install_state == 1:
            return CapabilityRecord(
                id=CAPABILITY_SANDBOX_FEATURE,
                name=name,
                state=CapabilityState.AVAILABLE,
                required=True,
                message=f"Windows Sandbox feature '{WINDOWS_SANDBOX_FEATURE_NAME}' is enabled.",
                expected=expected,
                observed=observed,
            )
        if install_state == 2:
            return CapabilityRecord(
                id=CAPABILITY_SANDBOX_FEATURE,
                name=name,
                state=CapabilityState.UNAVAILABLE,
                required=True,
                message=(
                    f"Windows Sandbox feature '{WINDOWS_SANDBOX_FEATURE_NAME}' is disabled "
                    "(read-only check; UpgradeProof will not enable it automatically)."
                ),
                expected=expected,
                observed=observed,
            )
        return CapabilityRecord(
            id=CAPABILITY_SANDBOX_FEATURE,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=(
                f"Windows Sandbox feature '{WINDOWS_SANDBOX_FEATURE_NAME}' state is "
                "absent, missing, or unknown and could not be confirmed."
            ),
            expected=expected,
            observed=observed,
        )

    raw_state = _sanitize_short_tag(feature_obs.state)
    state_key = raw_state.lower() if raw_state is not None else None
    observed = {
        "feature_name": WINDOWS_SANDBOX_FEATURE_NAME,
        "source": "dism_optional_feature",
        "state": raw_state if state_key in (
            _FEATURE_STATES_AVAILABLE | _FEATURE_STATES_UNAVAILABLE | _FEATURE_STATES_PENDING_OR_UNKNOWN
        ) else ("unrecognized" if feature_obs.state is not None else None),
    }

    if state_key in _FEATURE_STATES_AVAILABLE:
        return CapabilityRecord(
            id=CAPABILITY_SANDBOX_FEATURE,
            name=name,
            state=CapabilityState.AVAILABLE,
            required=True,
            message=f"Windows Sandbox feature '{WINDOWS_SANDBOX_FEATURE_NAME}' is enabled.",
            expected=expected,
            observed=observed,
        )
    if state_key in _FEATURE_STATES_UNAVAILABLE:
        return CapabilityRecord(
            id=CAPABILITY_SANDBOX_FEATURE,
            name=name,
            state=CapabilityState.UNAVAILABLE,
            required=True,
            message=(
                f"Windows Sandbox feature '{WINDOWS_SANDBOX_FEATURE_NAME}' is disabled "
                f"({raw_state}); UpgradeProof will not enable it automatically."
            ),
            expected=expected,
            observed=observed,
        )
    if state_key in _FEATURE_STATES_PENDING_OR_UNKNOWN:
        return CapabilityRecord(
            id=CAPABILITY_SANDBOX_FEATURE,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=(
                f"Windows Sandbox feature '{WINDOWS_SANDBOX_FEATURE_NAME}' is in state "
                f"'{raw_state}' (pending restart or indeterminate) and is not ready."
            ),
            expected=expected,
            observed=observed,
        )
    return CapabilityRecord(
        id=CAPABILITY_SANDBOX_FEATURE,
        name=name,
        state=CapabilityState.UNKNOWN,
        required=True,
        message=(
            f"Windows Sandbox feature '{WINDOWS_SANDBOX_FEATURE_NAME}' state is missing "
            "or unrecognized."
        ),
        expected=expected,
        observed=observed,
    )


def _evaluate_virtualization_records(
    platform: HostPlatformObservation,
    virt_obs: VirtualizationResult,
) -> tuple[CapabilityRecord, CapabilityRecord]:
    ext_expected = {
        "vm_monitor_mode_extensions": True,
        "second_level_address_translation_extensions": True,
    }
    fw_expected = {
        "virtualization_firmware_enabled": True,
        "nested_virtualization_verified_if_vm": True,
    }
    ext_name = "Processor virtualization extensions"
    fw_name = "Firmware virtualization support"

    if not platform.is_windows:
        return (
            _not_queried_record(
                CAPABILITY_VIRTUALIZATION_EXTENSIONS, ext_name, required=True, expected=ext_expected
            ),
            _not_queried_record(
                CAPABILITY_VIRTUALIZATION_FIRMWARE, fw_name, required=True, expected=fw_expected
            ),
        )

    if isinstance(virt_obs, HostProbeFailure):
        err_obs = {"error": virt_obs.reason_code}
        return (
            CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_EXTENSIONS,
                name=ext_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=f"Could not verify processor virtualization extensions ({virt_obs.sanitized_message})",
                expected=ext_expected,
                observed=err_obs,
            ),
            CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
                name=fw_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=f"Could not verify firmware virtualization ({virt_obs.sanitized_message})",
                expected=fw_expected,
                observed=err_obs,
            ),
        )

    if not isinstance(virt_obs, VirtualizationObservation):
        return (
            CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_EXTENSIONS,
                name=ext_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message="Processor virtualization extension properties were not reported.",
                expected=ext_expected,
                observed=None,
            ),
            CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
                name=fw_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message="Firmware virtualization properties were not reported.",
                expected=fw_expected,
                observed=None,
            ),
        )

    vm_mon = _strict_bool(virt_obs.vm_monitor_mode_extensions)
    slat = _strict_bool(virt_obs.slat_extensions)
    virt_fw = _strict_bool(virt_obs.virtualization_firmware_enabled)
    hypervisor = _strict_bool(virt_obs.hypervisor_present)
    running_in_vm = _strict_bool(virt_obs.running_in_vm)
    nested_verified = _strict_bool(virt_obs.nested_virtualization_verified)

    ext_observed = {
        "vm_monitor_mode_extensions": vm_mon,
        "second_level_address_translation_extensions": slat,
        "hypervisor_present": hypervisor,
    }
    fw_observed = {
        "virtualization_firmware_enabled": virt_fw,
        "hypervisor_present": hypervisor,
        "running_in_vm": running_in_vm,
        "nested_virtualization_verified": nested_verified,
    }

    # Evaluate processor virtualization extensions (VT-x/AMD-V + SLAT).
    if vm_mon is None or slat is None:
        ext_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_EXTENSIONS,
            name=ext_name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Processor virtualization extension properties (VM monitor mode / SLAT) could not be read.",
            expected=ext_expected,
            observed=ext_observed,
        )
    elif vm_mon and slat:
        ext_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_EXTENSIONS,
            name=ext_name,
            state=CapabilityState.AVAILABLE,
            required=True,
            message="Processor supports VM monitor mode and SLAT virtualization extensions.",
            expected=ext_expected,
            observed=ext_observed,
        )
    elif hypervisor is True or hypervisor is None:
        ext_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_EXTENSIONS,
            name=ext_name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=(
                "Processor virtualization extension flags reported false while a hypervisor is "
                "present or hypervisor presence is unknown; capabilities cannot be confirmed reliably."
            ),
            expected=ext_expected,
            observed=ext_observed,
        )
    else:
        ext_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_EXTENSIONS,
            name=ext_name,
            state=CapabilityState.UNAVAILABLE,
            required=True,
            message="Processor lacks required VM monitor mode or SLAT virtualization extensions.",
            expected=ext_expected,
            observed=ext_observed,
        )

    # Evaluate firmware virtualization & VM nested virtualization safety.
    if running_in_vm is True:
        if (
            nested_verified is True
            and hypervisor is True
            and virt_fw is True
            and vm_mon is True
            and slat is True
        ):
            fw_record = CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
                name=fw_name,
                state=CapabilityState.AVAILABLE,
                required=True,
                message="Host is inside a VM with verified nested virtualization enabled.",
                expected=fw_expected,
                observed=fw_observed,
            )
        else:
            fw_record = CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
                name=fw_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=(
                    "Host appears to be running inside a VM and nested virtualization cannot be "
                    "verified reliably via read-only WMI queries."
                ),
                expected=fw_expected,
                observed=fw_observed,
            )
    elif virt_fw is None:
        fw_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
            name=fw_name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Firmware virtualization enablement property could not be verified.",
            expected=fw_expected,
            observed=fw_observed,
        )
    elif virt_fw is True:
        if running_in_vm is False or hypervisor is False:
            fw_record = CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
                name=fw_name,
                state=CapabilityState.AVAILABLE,
                required=True,
                message="Hardware virtualization is enabled in host firmware.",
                expected=fw_expected,
                observed=fw_observed,
            )
        elif nested_verified is True and hypervisor is True and vm_mon is True and slat is True:
            fw_record = CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
                name=fw_name,
                state=CapabilityState.AVAILABLE,
                required=True,
                message="Hardware virtualization is enabled with verified nested virtualization support.",
                expected=fw_expected,
                observed=fw_observed,
            )
        else:
            fw_record = CapabilityRecord(
                id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
                name=fw_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=(
                    "VirtualizationFirmwareEnabled is true while host VM status is indeterminate "
                    "and a hypervisor is present or unknown; cannot verify bare-metal firmware or "
                    "nested virtualization reliably."
                ),
                expected=fw_expected,
                observed=fw_observed,
            )
    elif hypervisor is True:
        fw_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
            name=fw_name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=(
                "HypervisorPresent is true while VirtualizationFirmwareEnabled is false; "
                "firmware or nested virtualization cannot be verified reliably from HypervisorPresent alone."
            ),
            expected=fw_expected,
            observed=fw_observed,
        )
    elif hypervisor is None:
        fw_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
            name=fw_name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=(
                "VirtualizationFirmwareEnabled is false while HypervisorPresent is unknown; "
                "cannot distinguish disabled firmware virtualization from hypervisor masking."
            ),
            expected=fw_expected,
            observed=fw_observed,
        )
    else:
        fw_record = CapabilityRecord(
            id=CAPABILITY_VIRTUALIZATION_FIRMWARE,
            name=fw_name,
            state=CapabilityState.UNAVAILABLE,
            required=True,
            message="Hardware virtualization is disabled in host BIOS/UEFI firmware.",
            expected=fw_expected,
            observed=fw_observed,
        )

    return ext_record, fw_record


def _evaluate_memory_records(
    platform: HostPlatformObservation,
    memory_obs: MemoryResult,
) -> tuple[CapabilityRecord, CapabilityRecord]:
    min_expected = {"minimum_bytes": MIN_MEMORY_BYTES}
    rec_expected = {"recommended_bytes": RECOMMENDED_MEMORY_BYTES}
    min_name = "Minimum physical memory (4 GiB)"
    rec_name = "Recommended physical memory (8 GiB)"

    if not platform.is_windows:
        return (
            _not_queried_record(CAPABILITY_MEMORY_MINIMUM, min_name, required=True, expected=min_expected),
            _not_queried_record(
                CAPABILITY_MEMORY_RECOMMENDED, rec_name, required=False, expected=rec_expected
            ),
        )

    if isinstance(memory_obs, HostProbeFailure):
        err_obs = {"error": memory_obs.reason_code}
        return (
            CapabilityRecord(
                id=CAPABILITY_MEMORY_MINIMUM,
                name=min_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=f"Could not verify physical memory ({memory_obs.sanitized_message})",
                expected=min_expected,
                observed=err_obs,
            ),
            CapabilityRecord(
                id=CAPABILITY_MEMORY_RECOMMENDED,
                name=rec_name,
                state=CapabilityState.UNKNOWN,
                required=False,
                message=f"Could not verify recommended physical memory ({memory_obs.sanitized_message})",
                expected=rec_expected,
                observed=err_obs,
            ),
        )

    total_bytes = (
        _strict_int(memory_obs.total_physical_bytes)
        if isinstance(memory_obs, MemoryObservation)
        else None
    )
    if total_bytes is None or total_bytes < 0:
        return (
            CapabilityRecord(
                id=CAPABILITY_MEMORY_MINIMUM,
                name=min_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message="Physical memory size could not be verified.",
                expected=min_expected,
                observed=None,
            ),
            CapabilityRecord(
                id=CAPABILITY_MEMORY_RECOMMENDED,
                name=rec_name,
                state=CapabilityState.UNKNOWN,
                required=False,
                message="Recommended physical memory size could not be verified.",
                expected=rec_expected,
                observed=None,
            ),
        )

    observed = {"total_physical_bytes": total_bytes}
    min_ok = total_bytes >= MIN_MEMORY_BYTES
    rec_ok = total_bytes >= RECOMMENDED_MEMORY_BYTES

    min_record = CapabilityRecord(
        id=CAPABILITY_MEMORY_MINIMUM,
        name=min_name,
        state=CapabilityState.AVAILABLE if min_ok else CapabilityState.UNAVAILABLE,
        required=True,
        message=(
            f"Physical memory ({total_bytes} bytes) meets the 4 GiB minimum ({MIN_MEMORY_BYTES} bytes)."
            if min_ok
            else f"Physical memory ({total_bytes} bytes) is below the 4 GiB minimum ({MIN_MEMORY_BYTES} bytes)."
        ),
        expected=min_expected,
        observed=observed,
    )
    rec_record = CapabilityRecord(
        id=CAPABILITY_MEMORY_RECOMMENDED,
        name=rec_name,
        state=CapabilityState.AVAILABLE if rec_ok else CapabilityState.UNAVAILABLE,
        required=False,
        message=(
            f"Physical memory ({total_bytes} bytes) meets the 8 GiB recommendation ({RECOMMENDED_MEMORY_BYTES} bytes)."
            if rec_ok
            else f"Physical memory ({total_bytes} bytes) is below the 8 GiB recommendation ({RECOMMENDED_MEMORY_BYTES} bytes)."
        ),
        expected=rec_expected,
        observed=observed,
    )
    return min_record, rec_record


def _evaluate_cpu_records(
    platform: HostPlatformObservation,
    cpu_obs: CpuResult,
) -> tuple[CapabilityRecord, CapabilityRecord]:
    min_expected = {"minimum_physical_cores": MIN_CPU_PHYSICAL_CORES}
    rec_expected = {
        "recommended_physical_cores": RECOMMENDED_CPU_PHYSICAL_CORES,
        "requires_hyper_threading": True,
        "minimum_logical_processors": RECOMMENDED_CPU_LOGICAL_PROCESSORS,
    }
    min_name = "Minimum CPU physical cores (2)"
    rec_name = "Recommended CPU cores with hyper-threading (4+)"

    if not platform.is_windows:
        return (
            _not_queried_record(CAPABILITY_CPU_MINIMUM, min_name, required=True, expected=min_expected),
            _not_queried_record(
                CAPABILITY_CPU_RECOMMENDED, rec_name, required=False, expected=rec_expected
            ),
        )

    if isinstance(cpu_obs, HostProbeFailure):
        err_obs = {"error": cpu_obs.reason_code}
        return (
            CapabilityRecord(
                id=CAPABILITY_CPU_MINIMUM,
                name=min_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message=f"Could not verify CPU core count ({cpu_obs.sanitized_message})",
                expected=min_expected,
                observed=err_obs,
            ),
            CapabilityRecord(
                id=CAPABILITY_CPU_RECOMMENDED,
                name=rec_name,
                state=CapabilityState.UNKNOWN,
                required=False,
                message=f"Could not verify recommended CPU topology ({cpu_obs.sanitized_message})",
                expected=rec_expected,
                observed=err_obs,
            ),
        )

    phys = _strict_int(cpu_obs.physical_cores) if isinstance(cpu_obs, CpuObservation) else None
    logical = (
        _strict_int(cpu_obs.logical_processors) if isinstance(cpu_obs, CpuObservation) else None
    )
    if phys is not None and phys <= 0:
        phys = None
    if logical is not None and logical <= 0:
        logical = None

    if phys is None:
        return (
            CapabilityRecord(
                id=CAPABILITY_CPU_MINIMUM,
                name=min_name,
                state=CapabilityState.UNKNOWN,
                required=True,
                message="Physical CPU core count could not be verified.",
                expected=min_expected,
                observed={"physical_cores": None, "logical_processors": logical},
            ),
            CapabilityRecord(
                id=CAPABILITY_CPU_RECOMMENDED,
                name=rec_name,
                state=CapabilityState.UNKNOWN,
                required=False,
                message="Recommended CPU topology could not be verified.",
                expected=rec_expected,
                observed={
                    "physical_cores": None,
                    "logical_processors": logical,
                    "hyper_threading_detected": None,
                },
            ),
        )

    min_ok = phys >= MIN_CPU_PHYSICAL_CORES
    min_record = CapabilityRecord(
        id=CAPABILITY_CPU_MINIMUM,
        name=min_name,
        state=CapabilityState.AVAILABLE if min_ok else CapabilityState.UNAVAILABLE,
        required=True,
        message=(
            f"Host provides {phys} physical CPU core(s), meeting the minimum of {MIN_CPU_PHYSICAL_CORES}."
            if min_ok
            else f"Host provides {phys} physical CPU core(s), below the minimum of {MIN_CPU_PHYSICAL_CORES}."
        ),
        expected=min_expected,
        observed={"physical_cores": phys, "logical_processors": logical},
    )

    if logical is None:
        ht_detected: bool | None = None
        rec_state = CapabilityState.UNKNOWN if phys >= RECOMMENDED_CPU_PHYSICAL_CORES else CapabilityState.UNAVAILABLE
        rec_msg = (
            f"Host provides {phys} physical CPU core(s), but hyper-threading could not be verified."
            if phys >= RECOMMENDED_CPU_PHYSICAL_CORES
            else f"Host provides {phys} physical CPU core(s), below the recommended {RECOMMENDED_CPU_PHYSICAL_CORES} cores with hyper-threading."
        )
    else:
        ht_detected = logical > phys
        rec_ok = (
            phys >= RECOMMENDED_CPU_PHYSICAL_CORES
            and ht_detected
            and logical >= RECOMMENDED_CPU_LOGICAL_PROCESSORS
        )
        rec_state = CapabilityState.AVAILABLE if rec_ok else CapabilityState.UNAVAILABLE
        rec_msg = (
            f"Host provides {phys} physical cores and {logical} logical processors with hyper-threading."
            if rec_ok
            else f"Host provides {phys} physical core(s) and {logical} logical processor(s), below the recommendation of {RECOMMENDED_CPU_PHYSICAL_CORES} cores with hyper-threading."
        )

    rec_record = CapabilityRecord(
        id=CAPABILITY_CPU_RECOMMENDED,
        name=rec_name,
        state=rec_state,
        required=False,
        message=rec_msg,
        expected=rec_expected,
        observed={
            "physical_cores": phys,
            "logical_processors": logical,
            "hyper_threading_detected": ht_detected,
        },
    )
    return min_record, rec_record


def _evaluate_storage_record(
    platform: HostPlatformObservation,
    storage_obs: StorageResult,
) -> CapabilityRecord:
    expected = {"minimum_available_bytes": MIN_DISK_BYTES}
    name = "Minimum free staging disk space (1 GiB)"

    if not platform.is_windows:
        return _not_queried_record(
            CAPABILITY_STORAGE_MINIMUM, name, required=True, expected=expected
        )
    if isinstance(storage_obs, HostProbeFailure):
        return CapabilityRecord(
            id=CAPABILITY_STORAGE_MINIMUM,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message=f"Could not verify free space on the local UpgradeProof data volume ({storage_obs.sanitized_message})",
            expected=expected,
            observed={"error": storage_obs.reason_code},
        )
    available = (
        _strict_int(storage_obs.available_bytes)
        if isinstance(storage_obs, StorageObservation)
        else None
    )
    if available is None or available < 0:
        return CapabilityRecord(
            id=CAPABILITY_STORAGE_MINIMUM,
            name=name,
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Available disk space on the local UpgradeProof data volume could not be verified.",
            expected=expected,
            observed=None,
        )

    ok = available >= MIN_DISK_BYTES
    return CapabilityRecord(
        id=CAPABILITY_STORAGE_MINIMUM,
        name=name,
        state=CapabilityState.AVAILABLE if ok else CapabilityState.UNAVAILABLE,
        required=True,
        message=(
            f"Local UpgradeProof data volume has {available} free bytes, meeting the {MIN_DISK_BYTES}-byte minimum."
            if ok
            else f"Local UpgradeProof data volume has {available} free bytes, below the {MIN_DISK_BYTES}-byte minimum."
        ),
        expected=expected,
        observed={"available_bytes": available},
    )


def evaluate_windows_host_snapshot(
    snapshot: WindowsHostSnapshot,
    *,
    evaluated_at: datetime | str | None = None,
) -> PreflightResult:
    """Purely evaluates a `WindowsHostSnapshot` into an immutable `PreflightResult`."""
    platform = snapshot.platform
    os_record, valid_os = _evaluate_os_record(platform, snapshot.windows_os)
    edition_record = _evaluate_edition_record(platform, snapshot.edition)
    arch_record = _evaluate_architecture_record(platform, snapshot.architecture, valid_os)
    feature_record = _evaluate_sandbox_feature_record(platform, snapshot.sandbox_feature)
    ext_record, fw_record = _evaluate_virtualization_records(platform, snapshot.virtualization)
    mem_min_record, mem_rec_record = _evaluate_memory_records(platform, snapshot.memory)
    cpu_min_record, cpu_rec_record = _evaluate_cpu_records(platform, snapshot.cpu)
    storage_record = _evaluate_storage_record(platform, snapshot.storage)

    records = (
        os_record,
        edition_record,
        arch_record,
        feature_record,
        ext_record,
        fw_record,
        mem_min_record,
        cpu_min_record,
        storage_record,
        mem_rec_record,
        cpu_rec_record,
    )
    return evaluate_preflight(records, evaluated_at=evaluated_at)


def _default_command_runner(
    argv: Sequence[str],
    *,
    timeout: float,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=False,
        timeout=timeout,
        shell=False,
        check=False,
    )


def _resolve_powershell_executable() -> str:
    if sys.platform == "win32":
        system_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
        if system_root:
            candidate = Path(system_root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
            if candidate.is_file():
                return str(candidate)
    return "powershell.exe"


def _query_registry_values(
    subkey: str,
    names: Sequence[str],
) -> dict[str, Any]:
    if winreg is None:
        raise HostProbeError("os_error")
    access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0)
    try:
        with winreg.OpenKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, access) as key:
            values: dict[str, Any] = {}
            for name in names:
                try:
                    val, _ = winreg.QueryValueEx(key, name)
                    values[name] = val
                except FileNotFoundError:
                    continue
            return values
    except PermissionError as exc:
        raise HostProbeError("permission_denied") from exc
    except OSError as exc:
        raise HostProbeError("os_error") from exc


def _query_native_arch_win32() -> str | None:
    if sys.platform != "win32":
        return None
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    kernel32 = win_dll("kernel32", use_last_error=True)
    get_current_process = kernel32.GetCurrentProcess
    get_current_process.restype = wintypes.HANDLE
    is_wow64_process2 = getattr(kernel32, "IsWow64Process2", None)
    if is_wow64_process2 is not None:
        is_wow64_process2.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.USHORT),
            ctypes.POINTER(wintypes.USHORT),
        ]
        is_wow64_process2.restype = wintypes.BOOL
        proc_machine = wintypes.USHORT()
        native_machine = wintypes.USHORT()
        if is_wow64_process2(get_current_process(), ctypes.byref(proc_machine), ctypes.byref(native_machine)):
            mapped = _IMAGE_FILE_MACHINE_TO_ARCH.get(native_machine.value)
            if mapped is not None:
                return mapped

    class _SystemInfo(ctypes.Structure):
        _fields_ = [
            ("wProcessorArchitecture", wintypes.WORD),
            ("wReserved", wintypes.WORD),
            ("dwPageSize", wintypes.DWORD),
            ("lpMinimumApplicationAddress", ctypes.c_void_p),
            ("lpMaximumApplicationAddress", ctypes.c_void_p),
            ("dwActiveProcessorMask", ctypes.c_size_t),
            ("dwNumberOfProcessors", wintypes.DWORD),
            ("dwProcessorType", wintypes.DWORD),
            ("dwAllocationGranularity", wintypes.DWORD),
            ("wProcessorLevel", wintypes.WORD),
            ("wProcessorRevision", wintypes.WORD),
        ]

    get_native_system_info = getattr(kernel32, "GetNativeSystemInfo", None)
    if get_native_system_info is not None:
        sys_info = _SystemInfo()
        get_native_system_info.argtypes = [ctypes.POINTER(_SystemInfo)]
        get_native_system_info.restype = None
        get_native_system_info(ctypes.byref(sys_info))
        return _PROCESSOR_ARCH_CODE_TO_NAME.get(sys_info.wProcessorArchitecture)
    return None


def _query_product_sku_win32(major: int, minor: int) -> int | None:
    if sys.platform != "win32":
        return None
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    kernel32 = win_dll("kernel32", use_last_error=True)
    get_product_info = getattr(kernel32, "GetProductInfo", None)
    if get_product_info is None:
        return None
    get_product_info.argtypes = [
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    get_product_info.restype = wintypes.BOOL
    product_type = wintypes.DWORD()
    if get_product_info(major, minor, 0, 0, ctypes.byref(product_type)):
        return int(product_type.value)
    return None


def _query_local_appdata_known_folder() -> Path | None:
    if sys.platform != "win32":
        return None

    class _Guid(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    # FOLDERID_LocalAppData = {F1B32785-6FBA-4FCF-9D55-7B8E7F157091}
    folder_id = _Guid(
        0xF1B32785,
        0x6FBA,
        0x4FCF,
        (ctypes.c_ubyte * 8)(0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91),
    )
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return None
    shell32 = win_dll("shell32", use_last_error=True)
    ole32 = win_dll("ole32", use_last_error=True)
    sh_get_known_folder = getattr(shell32, "SHGetKnownFolderPath", None)
    co_task_mem_free = getattr(ole32, "CoTaskMemFree", None)
    if sh_get_known_folder is None or co_task_mem_free is None:
        return None
    sh_get_known_folder.argtypes = [
        ctypes.POINTER(_Guid),
        wintypes.DWORD,
        wintypes.HANDLE,
        ctypes.POINTER(ctypes.c_wchar_p),
    ]
    sh_get_known_folder.restype = ctypes.c_long
    co_task_mem_free.argtypes = [ctypes.c_void_p]
    co_task_mem_free.restype = None

    path_ptr = ctypes.c_wchar_p()
    hr = sh_get_known_folder(ctypes.byref(folder_id), 0, None, ctypes.byref(path_ptr))
    if hr != 0 or not path_ptr.value:
        return None
    try:
        return Path(path_ptr.value)
    finally:
        co_task_mem_free(path_ptr)


class SystemWindowsHostProbe:
    """Read-only Windows host probe implementation using Win32 APIs, Registry, and fixed PowerShell queries."""

    def __init__(
        self,
        *,
        command_runner: CommandRunner | None = None,
        timeout_seconds: float = DEFAULT_PROBE_TIMEOUT_SECONDS,
        max_output_bytes: int = DEFAULT_PROBE_MAX_OUTPUT_BYTES,
        local_app_data_dir: Path | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if max_output_bytes < 512:
            raise ValueError("max_output_bytes must be >= 512")
        self._command_runner: CommandRunner = command_runner or _default_command_runner
        self._timeout_seconds = float(timeout_seconds)
        self._max_output_bytes = int(max_output_bytes)
        self._local_app_data_dir = local_app_data_dir

    def _run_readonly_powershell(self, script: str) -> bytes | HostProbeFailure:
        executable = _resolve_powershell_executable()
        argv = (
            executable,
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        )
        try:
            completed = self._command_runner(argv, timeout=self._timeout_seconds)
        except FileNotFoundError:
            return HostProbeFailure("tool_missing")
        except PermissionError:
            return HostProbeFailure("permission_denied")
        except (subprocess.TimeoutExpired, TimeoutError):
            return HostProbeFailure("timeout")
        except OSError:
            return HostProbeFailure("os_error")

        raw_stdout = completed.stdout if completed.stdout is not None else b""
        raw_stderr = completed.stderr if completed.stderr is not None else b""
        stdout_bytes = (
            raw_stdout.encode("utf-8", errors="surrogatepass")
            if isinstance(raw_stdout, str)
            else bytes(raw_stdout)
        )
        stderr_bytes = (
            raw_stderr.encode("utf-8", errors="surrogatepass")
            if isinstance(raw_stderr, str)
            else bytes(raw_stderr)
        )

        if len(stdout_bytes) > self._max_output_bytes or len(stderr_bytes) > self._max_output_bytes:
            return HostProbeFailure("oversized_output")

        if completed.returncode != 0:
            stderr_lower = stderr_bytes.decode("utf-8", errors="replace").lower()
            if any(
                marker in stderr_lower
                for marker in ("not recognized", "commandnotfoundexception", "could not be found")
            ):
                return HostProbeFailure("tool_missing")
            if any(
                marker in stderr_lower
                for marker in ("access is denied", "unauthorized", "requires elevation", "privilege")
            ):
                return HostProbeFailure("permission_denied")
            return HostProbeFailure("query_failed")

        return stdout_bytes

    def probe_platform(self) -> HostPlatformObservation:
        if sys.platform == "win32":
            return HostPlatformObservation(os_family="windows")
        return HostPlatformObservation(os_family=sys.platform)

    def probe_windows_os(self) -> WindowsOsObservation | HostProbeFailure:
        try:
            reg_values = _query_registry_values(
                _CURRENT_VERSION_REG_PATH,
                (
                    "CurrentMajorVersionNumber",
                    "CurrentMinorVersionNumber",
                    "CurrentBuildNumber",
                    "DisplayVersion",
                    "ReleaseId",
                    "InstallationType",
                ),
            )
        except HostProbeError as exc:
            reg_values = {}
            reg_failure: HostProbeFailure | None = HostProbeFailure(exc.reason_code)
        else:
            reg_failure = None

        major = _strict_int(reg_values.get("CurrentMajorVersionNumber"))
        minor = _strict_int(reg_values.get("CurrentMinorVersionNumber"))
        raw_build = reg_values.get("CurrentBuildNumber")
        build: int | None = None
        if isinstance(raw_build, int) and not isinstance(raw_build, bool):
            build = raw_build
        elif isinstance(raw_build, str) and raw_build.strip().isdigit():
            build = int(raw_build.strip())

        product_type: int | None = None
        get_win_ver = getattr(sys, "getwindowsversion", None)
        if callable(get_win_ver):
            try:
                win_ver = get_win_ver()
                product_type = _strict_int(getattr(win_ver, "product_type", None))
                if major is None:
                    major = _strict_int(getattr(win_ver, "major", None))
                if minor is None:
                    minor = _strict_int(getattr(win_ver, "minor", None))
                if build is None:
                    build = _strict_int(getattr(win_ver, "build", None))
            except OSError:
                pass

        if reg_failure is not None and (major is None or build is None):
            return reg_failure

        display_version = reg_values.get("DisplayVersion") or reg_values.get("ReleaseId")
        installation_type = reg_values.get("InstallationType")
        return WindowsOsObservation(
            major_version=major,
            minor_version=minor,
            build_number=build,
            display_version=display_version if isinstance(display_version, str) else None,
            installation_type=installation_type if isinstance(installation_type, str) else None,
            product_type=product_type,
        )

    def probe_windows_edition(self) -> WindowsEditionObservation | HostProbeFailure:
        edition_id: str | None = None
        reg_failure: HostProbeFailure | None = None
        major = 10
        minor = 0

        try:
            reg_values = _query_registry_values(
                _CURRENT_VERSION_REG_PATH,
                ("EditionID", "CurrentMajorVersionNumber", "CurrentMinorVersionNumber"),
            )
            raw_edition = reg_values.get("EditionID")
            if isinstance(raw_edition, str) and raw_edition.strip():
                edition_id = raw_edition.strip()
            reg_major = _strict_int(reg_values.get("CurrentMajorVersionNumber"))
            reg_minor = _strict_int(reg_values.get("CurrentMinorVersionNumber"))
            if reg_major is not None:
                major = reg_major
            if reg_minor is not None:
                minor = reg_minor
        except HostProbeError as exc:
            reg_failure = HostProbeFailure(exc.reason_code)

        product_sku: int | None = None
        try:
            product_sku = _query_product_sku_win32(major, minor)
        except OSError:
            product_sku = None

        if edition_id is None and product_sku is None:
            return reg_failure or HostProbeFailure("query_failed")
        return WindowsEditionObservation(edition_id=edition_id, product_sku=product_sku)

    def probe_native_architecture(self) -> NativeArchitectureObservation | HostProbeFailure:
        arch: str | None = None
        try:
            arch = _query_native_arch_win32()
        except OSError:
            arch = None

        if arch is None:
            try:
                reg_values = _query_registry_values(_SYSTEM_ENV_REG_PATH, ("PROCESSOR_ARCHITECTURE",))
                raw_arch = reg_values.get("PROCESSOR_ARCHITECTURE")
                arch = _normalize_architecture(raw_arch)
            except HostProbeError as exc:
                return HostProbeFailure(exc.reason_code)

        if arch is None:
            return HostProbeFailure("query_failed")
        return NativeArchitectureObservation(architecture=arch)

    def probe_sandbox_feature(self) -> SandboxFeatureObservation | HostProbeFailure:
        result = self._run_readonly_powershell(_SANDBOX_FEATURE_QUERY_SCRIPT)
        if isinstance(result, HostProbeFailure):
            return result
        return parse_sandbox_feature_output(result, max_bytes=self._max_output_bytes)

    def probe_virtualization(self) -> VirtualizationObservation | HostProbeFailure:
        result = self._run_readonly_powershell(_VIRTUALIZATION_QUERY_SCRIPT)
        if isinstance(result, HostProbeFailure):
            return result
        return parse_virtualization_output(result, max_bytes=self._max_output_bytes)

    def probe_memory(self) -> MemoryObservation | HostProbeFailure:
        if sys.platform != "win32":
            return HostProbeFailure("os_error")

        class _MemoryStatusEx(ctypes.Structure):
            _fields_ = [
                ("dwLength", wintypes.DWORD),
                ("dwMemoryLoad", wintypes.DWORD),
                ("ullTotalPhys", ctypes.c_uint64),
                ("ullAvailPhys", ctypes.c_uint64),
                ("ullTotalPageFile", ctypes.c_uint64),
                ("ullAvailPageFile", ctypes.c_uint64),
                ("ullTotalVirtual", ctypes.c_uint64),
                ("ullAvailVirtual", ctypes.c_uint64),
                ("ullAvailExtendedVirtual", ctypes.c_uint64),
            ]

        try:
            win_dll = getattr(ctypes, "WinDLL", None)
            if win_dll is None:
                return HostProbeFailure("os_error")
            kernel32 = win_dll("kernel32", use_last_error=True)
            global_memory_status_ex = kernel32.GlobalMemoryStatusEx
            global_memory_status_ex.argtypes = [ctypes.POINTER(_MemoryStatusEx)]
            global_memory_status_ex.restype = wintypes.BOOL
            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if not global_memory_status_ex(ctypes.byref(status)):
                return HostProbeFailure("os_error")
            return MemoryObservation(total_physical_bytes=int(status.ullTotalPhys))
        except OSError:
            return HostProbeFailure("os_error")

    def probe_cpu(self) -> CpuObservation | HostProbeFailure:
        if sys.platform != "win32":
            return HostProbeFailure("os_error")

        class _GroupAffinity(ctypes.Structure):
            _fields_ = [
                ("Mask", ctypes.c_size_t),
                ("Group", wintypes.WORD),
                ("Reserved", wintypes.WORD * 3),
            ]

        group_affinity_size = ctypes.sizeof(_GroupAffinity)
        rel_header_offset = 8 + 1 + 1 + 20 + 2  # RELATIONSHIP/Size + Flags + EfficiencyClass + Reserved[20] + GroupCount

        try:
            win_dll = getattr(ctypes, "WinDLL", None)
            if win_dll is None:
                return HostProbeFailure("os_error")
            kernel32 = win_dll("kernel32", use_last_error=True)
            get_proc_info = kernel32.GetLogicalProcessorInformationEx
            get_proc_info.argtypes = [
                wintypes.DWORD,
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.DWORD),
            ]
            get_proc_info.restype = wintypes.BOOL

            buf_size = wintypes.DWORD(0)
            get_proc_info(0, None, ctypes.byref(buf_size))
            if buf_size.value <= 0:
                return HostProbeFailure("os_error")

            buf = ctypes.create_string_buffer(buf_size.value)
            if not get_proc_info(0, buf, ctypes.byref(buf_size)):
                return HostProbeFailure("os_error")

            raw = buf.raw[: buf_size.value]
            offset = 0
            physical_cores = 0
            logical_processors = 0
            while offset + 8 <= len(raw):
                relationship, entry_size = struct.unpack_from("<II", raw, offset)
                if entry_size < 8 or offset + entry_size > len(raw):
                    return HostProbeFailure("malformed_output")
                if relationship == 0 and offset + rel_header_offset <= len(raw):
                    physical_cores += 1
                    group_count = struct.unpack_from("<H", raw, offset + 30)[0]
                    mask_fmt = "<Q" if ctypes.sizeof(ctypes.c_size_t) == 8 else "<I"
                    for idx in range(group_count):
                        entry_off = offset + rel_header_offset + idx * group_affinity_size
                        if entry_off + ctypes.sizeof(ctypes.c_size_t) > offset + entry_size:
                            break
                        mask = struct.unpack_from(mask_fmt, raw, entry_off)[0]
                        logical_processors += int(mask).bit_count()
                offset += entry_size

            if physical_cores <= 0:
                return HostProbeFailure("query_failed")
            return CpuObservation(
                physical_cores=physical_cores,
                logical_processors=logical_processors if logical_processors > 0 else None,
            )
        except OSError:
            return HostProbeFailure("os_error")

    def probe_storage(self) -> StorageObservation | HostProbeFailure:
        if self._local_app_data_dir is not None:
            base_dir = self._local_app_data_dir
        else:
            env_local = os.environ.get("LOCALAPPDATA")
            if env_local and env_local.strip():
                base_dir = Path(env_local.strip())
            else:
                known = _query_local_appdata_known_folder()
                if known is None:
                    return HostProbeFailure("os_error")
                base_dir = known

        # Inspect intended local UpgradeProof data volume without creating any directories.
        intended_dir = base_dir / "UpgradeProof"
        probe_target: Path | None = None
        for candidate in (intended_dir, *intended_dir.parents):
            try:
                if candidate.exists():
                    if candidate.is_dir():
                        probe_target = candidate
                        break
                    return HostProbeFailure("os_error")
            except OSError:
                return HostProbeFailure("os_error")

        if probe_target is None:
            return HostProbeFailure("os_error")

        try:
            usage = shutil.disk_usage(probe_target)
            return StorageObservation(available_bytes=int(usage.free))
        except PermissionError:
            return HostProbeFailure("permission_denied")
        except OSError:
            return HostProbeFailure("os_error")


def _safe_invoke(fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except HostProbeError as exc:
        return HostProbeFailure(exc.reason_code)
    except PermissionError:
        return HostProbeFailure("permission_denied")
    except FileNotFoundError:
        return HostProbeFailure("tool_missing")
    except (subprocess.TimeoutExpired, TimeoutError):
        return HostProbeFailure("timeout")
    except OSError:
        return HostProbeFailure("os_error")
    except Exception:
        return HostProbeFailure("query_failed")


class WindowsPreflightDetector:
    """Explicit, read-only detector producing `PreflightResult` for Windows Sandbox prerequisites."""

    def __init__(self, probe: WindowsHostProbe | None = None) -> None:
        self._probe: WindowsHostProbe = probe if probe is not None else SystemWindowsHostProbe()

    def collect_snapshot(self) -> WindowsHostSnapshot:
        """Runs read-only platform check first and invokes Windows probes only on Windows hosts."""
        try:
            platform = self._probe.probe_platform()
            if not isinstance(platform, HostPlatformObservation):
                platform = HostPlatformObservation(os_family="unknown")
        except Exception:
            platform = HostPlatformObservation(os_family="unknown")

        if not platform.is_windows:
            return WindowsHostSnapshot(platform=platform)

        return WindowsHostSnapshot(
            platform=platform,
            windows_os=_safe_invoke(self._probe.probe_windows_os),
            edition=_safe_invoke(self._probe.probe_windows_edition),
            architecture=_safe_invoke(self._probe.probe_native_architecture),
            sandbox_feature=_safe_invoke(self._probe.probe_sandbox_feature),
            virtualization=_safe_invoke(self._probe.probe_virtualization),
            memory=_safe_invoke(self._probe.probe_memory),
            cpu=_safe_invoke(self._probe.probe_cpu),
            storage=_safe_invoke(self._probe.probe_storage),
        )

    def inspect(self, *, evaluated_at: datetime | str | None = None) -> PreflightResult:
        """Collects read-only host facts and evaluates them into an immutable `PreflightResult`."""
        snapshot = self.collect_snapshot()
        return evaluate_windows_host_snapshot(snapshot, evaluated_at=evaluated_at)


def inspect_windows_preflight(
    *,
    probe: WindowsHostProbe | None = None,
    evaluated_at: datetime | str | None = None,
) -> PreflightResult:
    """Inspects the current host read-only for Windows Sandbox readiness (UP-023)."""
    return WindowsPreflightDetector(probe=probe).inspect(evaluated_at=evaluated_at)
