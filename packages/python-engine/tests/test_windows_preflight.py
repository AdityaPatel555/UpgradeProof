"""Deterministic, cross-platform tests for UP-023 read-only Windows preflight detection."""

from __future__ import annotations

import importlib
import inspect
import json
import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from upgradeproof.preflight import (
    CapabilityState,
    PreflightResult,
    PreflightStatus,
    SystemWindowsHostProbe,
    WindowsHostSnapshot,
    WindowsPreflightDetector,
    evaluate_windows_host_snapshot,
    inspect_windows_preflight,
)
from upgradeproof.preflight import windows as windows_mod
from upgradeproof.preflight.windows import (
    CAPABILITY_ARCHITECTURE_SUPPORTED,
    CAPABILITY_CPU_MINIMUM,
    CAPABILITY_CPU_RECOMMENDED,
    CAPABILITY_EDITION_SUPPORTED,
    CAPABILITY_IDS,
    CAPABILITY_MEMORY_MINIMUM,
    CAPABILITY_MEMORY_RECOMMENDED,
    CAPABILITY_OS_SUPPORTED,
    CAPABILITY_SANDBOX_FEATURE,
    CAPABILITY_STORAGE_MINIMUM,
    CAPABILITY_VIRTUALIZATION_EXTENSIONS,
    CAPABILITY_VIRTUALIZATION_FIRMWARE,
    MIN_DISK_BYTES,
    MIN_MEMORY_BYTES,
    RECOMMENDED_MEMORY_BYTES,
    WINDOWS_SANDBOX_FEATURE_NAME,
    CpuObservation,
    HostPlatformObservation,
    HostProbeFailure,
    MemoryObservation,
    NativeArchitectureObservation,
    SandboxFeatureObservation,
    StorageObservation,
    VirtualizationObservation,
    WindowsEditionObservation,
    WindowsOsObservation,
    _classify_vm_from_system_info,
    parse_sandbox_feature_output,
    parse_virtualization_output,
)

UTC = timezone.utc
T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)


@dataclass
class _FakeProbe:
    """Deterministic injectable host probe for testing without touching host hardware."""

    platform_obs: HostPlatformObservation = HostPlatformObservation("windows")
    os_obs: WindowsOsObservation | HostProbeFailure | Exception = WindowsOsObservation(
        major_version=10,
        minor_version=0,
        build_number=26100,
        display_version="24H2",
        installation_type="Client",
        product_type=1,
    )
    edition_obs: WindowsEditionObservation | HostProbeFailure | Exception = WindowsEditionObservation(
        edition_id="Professional",
        product_sku=48,
    )
    arch_obs: NativeArchitectureObservation | HostProbeFailure | Exception = (
        NativeArchitectureObservation(architecture="AMD64")
    )
    feature_obs: SandboxFeatureObservation | HostProbeFailure | Exception = (
        SandboxFeatureObservation(
            feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
            source="dism_optional_feature",
            state="Enabled",
        )
    )
    virt_obs: VirtualizationObservation | HostProbeFailure | Exception = VirtualizationObservation(
        vm_monitor_mode_extensions=True,
        slat_extensions=True,
        virtualization_firmware_enabled=True,
        hypervisor_present=False,
        running_in_vm=False,
    )
    memory_obs: MemoryObservation | HostProbeFailure | Exception = MemoryObservation(
        total_physical_bytes=16 * 1024**3
    )
    cpu_obs: CpuObservation | HostProbeFailure | Exception = CpuObservation(
        physical_cores=8,
        logical_processors=16,
    )
    storage_obs: StorageObservation | HostProbeFailure | Exception = StorageObservation(
        available_bytes=20 * 1024**3
    )

    def _resolve(self, value: Any) -> Any:
        if isinstance(value, Exception):
            raise value
        return value

    def probe_platform(self) -> HostPlatformObservation:
        return self.platform_obs

    def probe_windows_os(self) -> WindowsOsObservation | HostProbeFailure:
        return self._resolve(self.os_obs)

    def probe_windows_edition(self) -> WindowsEditionObservation | HostProbeFailure:
        return self._resolve(self.edition_obs)

    def probe_native_architecture(self) -> NativeArchitectureObservation | HostProbeFailure:
        return self._resolve(self.arch_obs)

    def probe_sandbox_feature(self) -> SandboxFeatureObservation | HostProbeFailure:
        return self._resolve(self.feature_obs)

    def probe_virtualization(self) -> VirtualizationObservation | HostProbeFailure:
        return self._resolve(self.virt_obs)

    def probe_memory(self) -> MemoryObservation | HostProbeFailure:
        return self._resolve(self.memory_obs)

    def probe_cpu(self) -> CpuObservation | HostProbeFailure:
        return self._resolve(self.cpu_obs)

    def probe_storage(self) -> StorageObservation | HostProbeFailure:
        return self._resolve(self.storage_obs)


def _cap_state(result: PreflightResult, cap_id: str) -> CapabilityState:
    cap = result.get_capability(cap_id)
    assert cap is not None, f"missing capability {cap_id!r}"
    return cap.state


def test_ready_windows_11_pro_host() -> None:
    result = inspect_windows_preflight(probe=_FakeProbe(), evaluated_at=T0)
    assert result.status is PreflightStatus.READY
    assert result.can_execute is True
    assert result.blocking_capabilities == ()
    assert result.degraded_capabilities == ()
    assert tuple(cap.id for cap in result.capabilities) == CAPABILITY_IDS
    assert all(cap.state is CapabilityState.AVAILABLE for cap in result.capabilities)

    # Hybrid CPU (e.g., 10 physical / 16 logical P+E cores) also satisfies HT recommendation.
    hybrid = inspect_windows_preflight(
        probe=_FakeProbe(cpu_obs=CpuObservation(physical_cores=10, logical_processors=16)),
        evaluated_at=T0,
    )
    assert hybrid.status is PreflightStatus.READY
    assert _cap_state(hybrid, CAPABILITY_CPU_RECOMMENDED) is CapabilityState.AVAILABLE


@pytest.mark.parametrize(
    ("edition_id", "sku", "expected_family"),
    [
        ("Professional", 48, "pro"),
        ("ProfessionalN", 49, "pro"),
        ("ProfessionalWorkstation", 161, "pro"),
        ("Enterprise", 4, "enterprise"),
        ("EnterpriseN", 27, "enterprise"),
        ("ProfessionalEducation", 164, "pro_education"),
        ("CloudEdition", None, "se"),
        ("CloudEdition", 203, "se"),
        ("CloudEditionN", None, "se"),
        ("CloudEditionN", 202, "se"),
        ("Education", 121, "education"),
        ("EducationN", 122, "education"),
        (None, 48, "pro"),
        (None, 203, "se"),
        (None, 202, "se"),
    ],
)
def test_supported_editions_with_recommendations_unavailable_yields_degraded(
    edition_id: str | None,
    sku: int | None,
    expected_family: str,
) -> None:
    probe = _FakeProbe(
        edition_obs=WindowsEditionObservation(edition_id=edition_id, product_sku=sku),
        memory_obs=MemoryObservation(total_physical_bytes=MIN_MEMORY_BYTES),
        cpu_obs=CpuObservation(physical_cores=2, logical_processors=4),
    )
    result = inspect_windows_preflight(probe=probe, evaluated_at=T0)

    assert result.status is PreflightStatus.DEGRADED
    assert result.can_execute is True
    assert result.blocking_capabilities == ()
    edition_cap = result.get_capability(CAPABILITY_EDITION_SUPPORTED)
    assert edition_cap is not None
    assert edition_cap.state is CapabilityState.AVAILABLE
    assert edition_cap.observed["normalized_edition"] == expected_family
    assert [c.id for c in result.degraded_capabilities] == [
        CAPABILITY_MEMORY_RECOMMENDED,
        CAPABILITY_CPU_RECOMMENDED,
    ]


@pytest.mark.parametrize(
    ("edition_id", "sku", "expected_state"),
    [
        ("Core", 101, CapabilityState.UNAVAILABLE),
        ("CoreN", 98, CapabilityState.UNAVAILABLE),
        ("CoreSingleLanguage", 100, CapabilityState.UNAVAILABLE),
        ("CoreCountrySpecific", 99, CapabilityState.UNAVAILABLE),
        ("Home", None, CapabilityState.UNAVAILABLE),
        ("Cloud", None, CapabilityState.UNAVAILABLE),
        ("Cloud", 178, CapabilityState.UNAVAILABLE),
        ("CloudN", 179, CapabilityState.UNAVAILABLE),
        (None, 178, CapabilityState.UNAVAILABLE),
        (None, 179, CapabilityState.UNAVAILABLE),
        ("Starter", None, CapabilityState.UNAVAILABLE),
        ("ServerStandard", None, CapabilityState.UNAVAILABLE),
        (None, 101, CapabilityState.UNAVAILABLE),
        ("Windows 11 Home Promotional Edition", None, CapabilityState.UNKNOWN),
        ("UnknownOEM", None, CapabilityState.UNKNOWN),
        ("Professional", 101, CapabilityState.UNKNOWN),  # conflicting ID vs SKU
        ("CloudEdition", 178, CapabilityState.UNKNOWN),  # SE vs Windows 10 S/Cloud SKU
        ("CloudEditionN", 179, CapabilityState.UNKNOWN),  # SE N vs Cloud N SKU
        ("Cloud", 203, CapabilityState.UNKNOWN),  # S-mode ID vs Windows 11 SE SKU
        ("CloudN", 202, CapabilityState.UNKNOWN),  # S-mode N ID vs Windows 11 SE N SKU
        ("CloudEdition", 101, CapabilityState.UNKNOWN),  # SE ID vs Home SKU
        ("Core", 203, CapabilityState.UNKNOWN),  # Home ID vs SE SKU
    ],
)
def test_home_unsupported_and_unrecognized_editions_blocked(
    edition_id: str | None,
    sku: int | None,
    expected_state: CapabilityState,
) -> None:
    result = inspect_windows_preflight(
        probe=_FakeProbe(edition_obs=WindowsEditionObservation(edition_id=edition_id, product_sku=sku)),
        evaluated_at=T0,
    )
    assert result.status is PreflightStatus.BLOCKED
    assert result.can_execute is False
    assert _cap_state(result, CAPABILITY_EDITION_SUPPORTED) is expected_state


@pytest.mark.parametrize(
    ("sku", "expected_state", "expected_family", "expected_preflight_status"),
    [
        (203, CapabilityState.AVAILABLE, "se", PreflightStatus.READY),
        (202, CapabilityState.AVAILABLE, "se", PreflightStatus.READY),
        (178, CapabilityState.UNAVAILABLE, "s_mode", PreflightStatus.BLOCKED),
        (179, CapabilityState.UNAVAILABLE, "s_mode", PreflightStatus.BLOCKED),
    ],
)
def test_windows_11_se_sku_fallback_and_s_mode_distinction(
    monkeypatch: pytest.MonkeyPatch,
    sku: int,
    expected_state: CapabilityState,
    expected_family: str,
    expected_preflight_status: PreflightStatus,
) -> None:
    def _no_edition_reg(_path: str, _names: tuple[str, ...]) -> dict[str, Any]:
        return {"CurrentMajorVersionNumber": 10, "CurrentMinorVersionNumber": 0}

    monkeypatch.setattr(windows_mod, "_query_registry_values", _no_edition_reg)
    monkeypatch.setattr(windows_mod, "_query_product_sku_win32", lambda _maj, _min: sku)

    edition_obs = SystemWindowsHostProbe().probe_windows_edition()
    assert edition_obs == WindowsEditionObservation(edition_id=None, product_sku=sku)

    result = inspect_windows_preflight(
        probe=_FakeProbe(edition_obs=edition_obs),
        evaluated_at=T0,
    )
    assert result.status is expected_preflight_status
    cap = result.get_capability(CAPABILITY_EDITION_SUPPORTED)
    assert cap is not None
    assert cap.state is expected_state
    assert dict(cap.observed) == {
        "edition_id": None,
        "normalized_edition": expected_family,
        "product_sku": sku,
    }

    # Also verify registry HostProbeError falls back cleanly to GetProductInfo SKU.
    def _deny_edition_reg(_path: str, _names: tuple[str, ...]) -> dict[str, Any]:
        raise windows_mod.HostProbeError("permission_denied")

    monkeypatch.setattr(windows_mod, "_query_registry_values", _deny_edition_reg)
    reg_err_obs = SystemWindowsHostProbe().probe_windows_edition()
    assert reg_err_obs == WindowsEditionObservation(edition_id=None, product_sku=sku)
    reg_err_res = inspect_windows_preflight(
        probe=_FakeProbe(edition_obs=reg_err_obs),
        evaluated_at=T0,
    )
    assert reg_err_res.status is expected_preflight_status
    assert _cap_state(reg_err_res, CAPABILITY_EDITION_SUPPORTED) is expected_state


def test_unsupported_os_distinguishes_windows_10_platform_from_product_policy() -> None:
    win10_1903_plus = inspect_windows_preflight(
        probe=_FakeProbe(
            os_obs=WindowsOsObservation(
                major_version=10,
                minor_version=0,
                build_number=19045,
                display_version="22H2",
                installation_type="Client",
                product_type=1,
            )
        ),
        evaluated_at=T0,
    )
    assert win10_1903_plus.status is PreflightStatus.BLOCKED
    assert win10_1903_plus.can_execute is False
    os_cap = win10_1903_plus.get_capability(CAPABILITY_OS_SUPPORTED)
    assert os_cap is not None
    assert os_cap.state is CapabilityState.UNAVAILABLE
    assert os_cap.observed["product_family"] == "windows_10"
    assert os_cap.observed["meets_sandbox_platform_minimum"] is True
    assert os_cap.observed["meets_product_policy"] is False
    assert "Windows 10" in os_cap.message and "Windows 11" in os_cap.message

    win10_legacy = inspect_windows_preflight(
        probe=_FakeProbe(
            os_obs=WindowsOsObservation(
                major_version=10,
                minor_version=0,
                build_number=17763,
                installation_type="Client",
                product_type=1,
            )
        ),
        evaluated_at=T0,
    )
    legacy_cap = win10_legacy.get_capability(CAPABILITY_OS_SUPPORTED)
    assert legacy_cap is not None
    assert legacy_cap.state is CapabilityState.UNAVAILABLE
    assert legacy_cap.observed["meets_sandbox_platform_minimum"] is False
    assert legacy_cap.observed["meets_product_policy"] is False

    win_server = inspect_windows_preflight(
        probe=_FakeProbe(
            os_obs=WindowsOsObservation(
                major_version=10,
                minor_version=0,
                build_number=26100,
                installation_type="Server",
                product_type=3,
            )
        ),
        evaluated_at=T0,
    )
    assert win_server.status is PreflightStatus.BLOCKED
    assert _cap_state(win_server, CAPABILITY_OS_SUPPORTED) is CapabilityState.UNAVAILABLE


def test_architecture_rules_and_arm64_22h2_baseline() -> None:
    x86_result = inspect_windows_preflight(
        probe=_FakeProbe(arch_obs=NativeArchitectureObservation(architecture="x86")),
        evaluated_at=T0,
    )
    assert x86_result.status is PreflightStatus.BLOCKED
    assert _cap_state(x86_result, CAPABILITY_ARCHITECTURE_SUPPORTED) is CapabilityState.UNAVAILABLE

    unknown_arch = inspect_windows_preflight(
        probe=_FakeProbe(arch_obs=NativeArchitectureObservation(architecture="MIPS")),
        evaluated_at=T0,
    )
    assert unknown_arch.status is PreflightStatus.BLOCKED
    assert _cap_state(unknown_arch, CAPABILITY_ARCHITECTURE_SUPPORTED) is CapabilityState.UNKNOWN

    # ARM64 below 22H2 (Windows 11 21H2 build 22000 and 22620) -> UNAVAILABLE & BLOCKED
    for old_build in (19045, 22000, 22620):
        arm64_old = inspect_windows_preflight(
            probe=_FakeProbe(
                os_obs=WindowsOsObservation(
                    major_version=10,
                    minor_version=0,
                    build_number=old_build,
                    installation_type="Client",
                    product_type=1,
                ),
                arch_obs=NativeArchitectureObservation(architecture="ARM64"),
            ),
            evaluated_at=T0,
        )
        assert arm64_old.status is PreflightStatus.BLOCKED
        assert _cap_state(arm64_old, CAPABILITY_ARCHITECTURE_SUPPORTED) is CapabilityState.UNAVAILABLE

    # ARM64 at exact 22H2 baseline (build 22621) -> AVAILABLE & READY
    arm64_22h2 = inspect_windows_preflight(
        probe=_FakeProbe(
            os_obs=WindowsOsObservation(
                major_version=10,
                minor_version=0,
                build_number=22621,
                display_version="22H2",
                installation_type="Client",
                product_type=1,
            ),
            arch_obs=NativeArchitectureObservation(architecture="ARM64"),
        ),
        evaluated_at=T0,
    )
    assert arm64_22h2.status is PreflightStatus.READY
    assert _cap_state(arm64_22h2, CAPABILITY_ARCHITECTURE_SUPPORTED) is CapabilityState.AVAILABLE

    # ARM64 when OS build cannot be verified -> UNKNOWN & BLOCKED
    arm64_unknown_build = inspect_windows_preflight(
        probe=_FakeProbe(
            os_obs=HostProbeFailure("os_error"),
            arch_obs=NativeArchitectureObservation(architecture="ARM64"),
        ),
        evaluated_at=T0,
    )
    assert arm64_unknown_build.status is PreflightStatus.BLOCKED
    assert _cap_state(arm64_unknown_build, CAPABILITY_ARCHITECTURE_SUPPORTED) is CapabilityState.UNKNOWN


def test_native_architecture_ignores_python_process_architecture_under_wow64(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(platform, "machine", lambda: "x86")
    monkeypatch.setattr(platform, "architecture", lambda: ("32bit", "WindowsPE"))
    monkeypatch.setenv("PROCESSOR_ARCHITECTURE", "x86")
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(windows_mod, "_query_native_arch_win32", lambda: None)
    monkeypatch.setattr(
        windows_mod,
        "_query_registry_values",
        lambda subkey, names: {"PROCESSOR_ARCHITECTURE": "ARM64"},
    )

    obs = SystemWindowsHostProbe().probe_native_architecture()
    assert obs == NativeArchitectureObservation(architecture="ARM64")


@pytest.mark.parametrize(
    ("feature_obs", "expected_state", "expected_status"),
    [
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="dism_optional_feature",
                state="Enabled",
            ),
            CapabilityState.AVAILABLE,
            PreflightStatus.READY,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="win32_optional_feature",
                install_state=1,
            ),
            CapabilityState.AVAILABLE,
            PreflightStatus.READY,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="dism_optional_feature",
                state="Disabled",
            ),
            CapabilityState.UNAVAILABLE,
            PreflightStatus.BLOCKED,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="dism_optional_feature",
                state="DisabledWithPayloadRemoved",
            ),
            CapabilityState.UNAVAILABLE,
            PreflightStatus.BLOCKED,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="win32_optional_feature",
                install_state=2,
            ),
            CapabilityState.UNAVAILABLE,
            PreflightStatus.BLOCKED,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="dism_optional_feature",
                state="EnablePending",
            ),
            CapabilityState.UNKNOWN,
            PreflightStatus.BLOCKED,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="dism_optional_feature",
                state="DisablePending",
            ),
            CapabilityState.UNKNOWN,
            PreflightStatus.BLOCKED,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="dism_optional_feature",
                state=None,
            ),
            CapabilityState.UNKNOWN,
            PreflightStatus.BLOCKED,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="win32_optional_feature",
                install_state=3,
            ),
            CapabilityState.UNKNOWN,
            PreflightStatus.BLOCKED,
        ),
        (
            SandboxFeatureObservation(
                feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
                source="dism_optional_feature",
                state="CustomUnexpectedState",
            ),
            CapabilityState.UNKNOWN,
            PreflightStatus.BLOCKED,
        ),
        (
            HostProbeFailure("query_failed"),
            CapabilityState.UNKNOWN,
            PreflightStatus.BLOCKED,
        ),
    ],
)
def test_sandbox_feature_state_classification(
    feature_obs: SandboxFeatureObservation | HostProbeFailure,
    expected_state: CapabilityState,
    expected_status: PreflightStatus,
) -> None:
    result = inspect_windows_preflight(
        probe=_FakeProbe(feature_obs=feature_obs),
        evaluated_at=T0,
    )
    assert _cap_state(result, CAPABILITY_SANDBOX_FEATURE) is expected_state
    assert result.status is expected_status


def test_virtualization_extensions_firmware_hypervisor_and_vm_cases() -> None:
    # 11. Virtualization extensions unavailable (no hypervisor masking)
    no_ext = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=False,
                virtualization_firmware_enabled=True,
                hypervisor_present=False,
                running_in_vm=False,
            )
        ),
        evaluated_at=T0,
    )
    assert no_ext.status is PreflightStatus.BLOCKED
    assert _cap_state(no_ext, CAPABILITY_VIRTUALIZATION_EXTENSIONS) is CapabilityState.UNAVAILABLE
    assert _cap_state(no_ext, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.AVAILABLE

    # 12. Firmware virtualization disabled (no hypervisor masking)
    fw_disabled = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=False,
                hypervisor_present=False,
                running_in_vm=False,
            )
        ),
        evaluated_at=T0,
    )
    assert fw_disabled.status is PreflightStatus.BLOCKED
    assert _cap_state(fw_disabled, CAPABILITY_VIRTUALIZATION_EXTENSIONS) is CapabilityState.AVAILABLE
    assert _cap_state(fw_disabled, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNAVAILABLE

    # 13. Virtualization properties unknown
    virt_unknown = inspect_windows_preflight(
        probe=_FakeProbe(virt_obs=VirtualizationObservation()),
        evaluated_at=T0,
    )
    assert virt_unknown.status is PreflightStatus.BLOCKED
    assert _cap_state(virt_unknown, CAPABILITY_VIRTUALIZATION_EXTENSIONS) is CapabilityState.UNKNOWN
    assert _cap_state(virt_unknown, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNKNOWN

    # 14. HypervisorPresent=True alone is NOT proof of firmware or nested virtualization
    hypervisor_unverified = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=False,
                slat_extensions=False,
                virtualization_firmware_enabled=False,
                hypervisor_present=True,
                running_in_vm=False,
            )
        ),
        evaluated_at=T0,
    )
    assert hypervisor_unverified.status is PreflightStatus.BLOCKED
    assert (
        _cap_state(hypervisor_unverified, CAPABILITY_VIRTUALIZATION_EXTENSIONS)
        is CapabilityState.UNKNOWN
    )
    assert (
        _cap_state(hypervisor_unverified, CAPABILITY_VIRTUALIZATION_FIRMWARE)
        is CapabilityState.UNKNOWN
    )

    # 14b. Running inside VM without verified nested virtualization -> UNKNOWN, never AVAILABLE
    vm_unverified = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=True,
                hypervisor_present=True,
                running_in_vm=True,
                nested_virtualization_verified=None,
            )
        ),
        evaluated_at=T0,
    )
    assert vm_unverified.status is PreflightStatus.BLOCKED
    assert _cap_state(vm_unverified, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNKNOWN

    # 14c. CIM parser keeps unrecognized OEM strings indeterminate (None) rather than bare metal (False)
    surface_parsed = parse_virtualization_output(
        json.dumps(
            {
                "processors": [
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    },
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    },
                ],
                "computer_system": {
                    "HypervisorPresent": True,
                    "Manufacturer": "Microsoft Corporation",
                    "Model": "Surface Laptop 5",
                },
            }
        )
    )
    assert surface_parsed == VirtualizationObservation(
        vm_monitor_mode_extensions=True,
        slat_extensions=True,
        virtualization_firmware_enabled=True,
        hypervisor_present=True,
        running_in_vm=None,
    )
    surface_result = inspect_windows_preflight(
        probe=_FakeProbe(virt_obs=surface_parsed),
        evaluated_at=T0,
    )
    assert surface_result.status is PreflightStatus.BLOCKED
    assert _cap_state(surface_result, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNKNOWN
    hyperv_vm_parsed = parse_virtualization_output(
        json.dumps(
            {
                "processors": [
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    }
                ],
                "computer_system": {
                    "HypervisorPresent": True,
                    "Manufacturer": "Microsoft Corporation",
                    "Model": "Virtual Machine",
                },
            }
        )
    )
    assert hyperv_vm_parsed == VirtualizationObservation(
        vm_monitor_mode_extensions=True,
        slat_extensions=True,
        virtualization_firmware_enabled=True,
        hypervisor_present=True,
        running_in_vm=True,
    )


@pytest.mark.parametrize(
    ("manufacturer", "model"),
    [
        ("Dell Inc.", "XPS 15"),
        ("Microsoft Corporation", "Surface Laptop 5"),
        ("HP", "Victus by HP Gaming Laptop 15-fa2xxx"),
        ("Amazon EC2", "c5.metal"),
        ("PrivateCorpOEM", "CustomWorkstation-01"),
        ("Nexen Corp", "Xenon Pro"),
        ("", ""),
        ("   ", "   "),
        (None, None),
        (123, ["unexpected"]),
    ],
)
def test_classify_vm_from_system_info_never_classifies_unknown_as_bare_metal(
    manufacturer: Any,
    model: Any,
) -> None:
    assert _classify_vm_from_system_info(manufacturer, model) is None

    parsed = parse_virtualization_output(
        json.dumps(
            {
                "processors": [
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    }
                ],
                "computer_system": {
                    "HypervisorPresent": False,
                    "Manufacturer": manufacturer,
                    "Model": model,
                },
            }
        )
    )
    assert isinstance(parsed, VirtualizationObservation)
    assert parsed.running_in_vm is None


def test_vm_detection_across_system_family_bios_and_baseboard_boundaries() -> None:
    # Unambiguous Win32_ComputerSystem markers establish running_in_vm=True.
    for cs in (
        {"Manufacturer": "VMware, Inc.", "Model": "Custom", "HypervisorPresent": True},
        {"Manufacturer": "QEMU", "Model": "Standard PC (Q35 + ICH9, 2009)", "HypervisorPresent": True},
        {"Manufacturer": "innotek GmbH", "Model": "Custom", "HypervisorPresent": True},
        {"Manufacturer": "Custom", "Model": "VMware7,1", "HypervisorPresent": True},
        {"Manufacturer": "Custom", "Model": "Google Compute Engine", "HypervisorPresent": True},
        {"Manufacturer": "Custom", "Model": "Custom", "SystemFamily": "Virtual Machine", "HypervisorPresent": False},
    ):
        obs = parse_virtualization_output(
            json.dumps(
                {
                    "processors": [
                        {
                            "VMMonitorModeExtensions": True,
                            "SecondLevelAddressTranslationExtensions": True,
                            "VirtualizationFirmwareEnabled": True,
                        }
                    ],
                    "computer_system": cs,
                }
            )
        )
        assert isinstance(obs, VirtualizationObservation)
        assert obs.running_in_vm is True

    # Single ambiguous BIOS/BaseBoard strings MUST NOT establish running_in_vm=True.
    ambiguous_cases: list[dict[str, Any]] = [
        {"bios": [{"Manufacturer": "AMI", "SMBIOSBIOSVersion": "F.08", "Version": "ALASKA - 1072009"}], "hp": False},
        {"bios": [{"Manufacturer": "SeaBIOS", "SMBIOSBIOSVersion": "rel-1.16.0", "Version": "SeaBIOS"}], "hp": True},
        {"bios": [{"Manufacturer": "EDK II", "SMBIOSBIOSVersion": "OVMF", "Version": "OVMF"}], "hp": True},
        {"bios": [{"Manufacturer": "Phoenix Technologies LTD", "SMBIOSBIOSVersion": "VBOX200"}], "hp": True},
        {"baseboard": [{"Manufacturer": "Oracle Corporation", "Product": "Server X8-2"}], "hp": True},
        {"baseboard": [{"Manufacturer": "Microsoft Corporation", "Product": "Surface Laptop 5"}], "hp": True},
        {"baseboard": [{"Manufacturer": "Intel Corporation", "Product": "440BX"}], "hp": True},
        # Single unambiguous BIOS/BaseBoard VM marker contradicted by HypervisorPresent=False or missing hypervisor.
        {"bios": [{"Version": "VBOX   - 1"}], "hp": False},
        {"bios": [{"Version": "VBOX   - 1"}], "hp": None},
        {"baseboard": [{"Product": "440BX Desktop Reference Platform"}], "hp": False},
        {"baseboard": [{"Product": "440BX Desktop Reference Platform"}], "hp": None},
    ]
    for case in ambiguous_cases:
        obs = parse_virtualization_output(
            json.dumps(
                {
                    "processors": [
                        {
                            "VMMonitorModeExtensions": True,
                            "SecondLevelAddressTranslationExtensions": True,
                            "VirtualizationFirmwareEnabled": True,
                        }
                    ],
                    "computer_system": {
                        "HypervisorPresent": case["hp"],
                        "Manufacturer": "Dell Inc.",
                        "Model": "Precision 5570",
                    },
                    "bios": case.get("bios"),
                    "baseboard": case.get("baseboard"),
                }
            )
        )
        assert isinstance(obs, VirtualizationObservation)
        assert obs.running_in_vm is None

    # Corroborated BIOS + BaseBoard OR unambiguous BIOS/BaseBoard + HypervisorPresent=True establishes VM=True.
    corroborated_dmi = parse_virtualization_output(
        json.dumps(
            {
                "processors": [
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    }
                ],
                "computer_system": {
                    "HypervisorPresent": False,
                    "Manufacturer": "CustomOEM",
                    "Model": "Workstation",
                },
                "bios": [{"Version": "VBOX   - 1"}],
                "baseboard": [{"Manufacturer": "Oracle Corporation", "Product": "VirtualBox"}],
            }
        )
    )
    assert isinstance(corroborated_dmi, VirtualizationObservation)
    assert corroborated_dmi.running_in_vm is True

    corroborated_hypervisor = parse_virtualization_output(
        json.dumps(
            {
                "processors": [
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    }
                ],
                "computer_system": {
                    "HypervisorPresent": True,
                    "Manufacturer": "CustomOEM",
                    "Model": "Workstation",
                },
                "bios": [{"Version": "VRTUAL - 4001228"}],
                "baseboard": [],
            }
        )
    )
    assert isinstance(corroborated_hypervisor, VirtualizationObservation)
    assert corroborated_hypervisor.running_in_vm is True


def test_virtualization_contradictory_incomplete_and_ambiguous_evidence() -> None:
    # Indeterminate VM status + HypervisorPresent=True + VirtualizationFirmwareEnabled=True -> UNKNOWN (BLOCKED)
    oem_masked_vm = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=True,
                hypervisor_present=True,
                running_in_vm=None,
                nested_virtualization_verified=None,
            )
        ),
        evaluated_at=T0,
    )
    assert oem_masked_vm.status is PreflightStatus.BLOCKED
    assert _cap_state(oem_masked_vm, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNKNOWN

    # Indeterminate VM status + incomplete HypervisorPresent=None + VirtualizationFirmwareEnabled=True -> UNKNOWN
    incomplete_hypervisor = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=True,
                hypervisor_present=None,
                running_in_vm=None,
            )
        ),
        evaluated_at=T0,
    )
    assert incomplete_hypervisor.status is PreflightStatus.BLOCKED
    assert _cap_state(incomplete_hypervisor, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNKNOWN

    # Indeterminate VM status + HypervisorPresent=False + VirtualizationFirmwareEnabled=True -> AVAILABLE
    bare_metal_no_hypervisor = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=True,
                hypervisor_present=False,
                running_in_vm=None,
            )
        ),
        evaluated_at=T0,
    )
    assert bare_metal_no_hypervisor.status is PreflightStatus.READY
    fw_cap = bare_metal_no_hypervisor.get_capability(CAPABILITY_VIRTUALIZATION_FIRMWARE)
    assert fw_cap is not None
    assert fw_cap.state is CapabilityState.AVAILABLE
    assert fw_cap.observed["running_in_vm"] is None

    # Indeterminate VM status + HypervisorPresent=False + VirtualizationFirmwareEnabled=False -> UNAVAILABLE
    bare_metal_fw_disabled = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=False,
                hypervisor_present=False,
                running_in_vm=None,
            )
        ),
        evaluated_at=T0,
    )
    assert bare_metal_fw_disabled.status is PreflightStatus.BLOCKED
    assert _cap_state(bare_metal_fw_disabled, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNAVAILABLE

    # Contradictory: confirmed VM + HypervisorPresent=False (even if VirtFW=True or nested_verified=True) -> UNKNOWN
    contradictory_stealthed_vm = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=True,
                hypervisor_present=False,
                running_in_vm=True,
                nested_virtualization_verified=True,
            )
        ),
        evaluated_at=T0,
    )
    assert contradictory_stealthed_vm.status is PreflightStatus.BLOCKED
    assert _cap_state(contradictory_stealthed_vm, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNKNOWN

    # Validated nested virtualization inside VM -> AVAILABLE
    verified_nested_vm = inspect_windows_preflight(
        probe=_FakeProbe(
            virt_obs=VirtualizationObservation(
                vm_monitor_mode_extensions=True,
                slat_extensions=True,
                virtualization_firmware_enabled=True,
                hypervisor_present=True,
                running_in_vm=True,
                nested_virtualization_verified=True,
            )
        ),
        evaluated_at=T0,
    )
    assert verified_nested_vm.status is PreflightStatus.READY
    assert _cap_state(verified_nested_vm, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.AVAILABLE

    # Multi-socket contradictory / incomplete processor flags fail closed.
    multi_socket_disabled = parse_virtualization_output(
        json.dumps(
            {
                "processors": [
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    },
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": False,
                    },
                ],
                "computer_system": {
                    "HypervisorPresent": False,
                    "Manufacturer": "Dell Inc.",
                    "Model": "Precision",
                },
            }
        )
    )
    assert isinstance(multi_socket_disabled, VirtualizationObservation)
    multi_disabled_res = inspect_windows_preflight(
        probe=_FakeProbe(virt_obs=multi_socket_disabled),
        evaluated_at=T0,
    )
    assert multi_disabled_res.status is PreflightStatus.BLOCKED
    assert _cap_state(multi_disabled_res, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNAVAILABLE

    multi_socket_incomplete = parse_virtualization_output(
        json.dumps(
            {
                "processors": [
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": True,
                    },
                    {
                        "VMMonitorModeExtensions": True,
                        "SecondLevelAddressTranslationExtensions": True,
                        "VirtualizationFirmwareEnabled": None,
                    },
                ],
                "computer_system": {
                    "HypervisorPresent": False,
                    "Manufacturer": "Dell Inc.",
                    "Model": "Precision",
                },
            }
        )
    )
    assert isinstance(multi_socket_incomplete, VirtualizationObservation)
    multi_incomplete_res = inspect_windows_preflight(
        probe=_FakeProbe(virt_obs=multi_socket_incomplete),
        evaluated_at=T0,
    )
    assert multi_incomplete_res.status is PreflightStatus.BLOCKED
    assert _cap_state(multi_incomplete_res, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.UNKNOWN

    # Malformed optional bios / baseboard shapes fail closed.
    base_payload = {
        "processors": [
            {
                "VMMonitorModeExtensions": True,
                "SecondLevelAddressTranslationExtensions": True,
                "VirtualizationFirmwareEnabled": True,
            }
        ],
        "computer_system": {
            "HypervisorPresent": False,
            "Manufacturer": "Dell Inc.",
            "Model": "XPS 15",
        },
    }
    for bad_key, bad_val in (
        ("bios", "VMware"),
        ("bios", 123),
        ("bios", ["not-a-mapping"]),
        ("baseboard", ["not-a-mapping"]),
        ("baseboard", [{"Product": "x"}] * 17),
    ):
        malformed = dict(base_payload, **{bad_key: bad_val})
        assert parse_virtualization_output(json.dumps(malformed)) == HostProbeFailure("malformed_output")


def test_resource_thresholds_exact_minimums_and_below_minimums() -> None:
    # Exact minimums: 4 GiB RAM, 2 physical cores, 1 GiB free disk -> required AVAILABLE, optional UNAVAILABLE -> DEGRADED
    exact_min = inspect_windows_preflight(
        probe=_FakeProbe(
            memory_obs=MemoryObservation(total_physical_bytes=MIN_MEMORY_BYTES),
            cpu_obs=CpuObservation(physical_cores=2, logical_processors=2),
            storage_obs=StorageObservation(available_bytes=MIN_DISK_BYTES),
        ),
        evaluated_at=T0,
    )
    assert exact_min.status is PreflightStatus.DEGRADED
    assert exact_min.can_execute is True
    assert _cap_state(exact_min, CAPABILITY_MEMORY_MINIMUM) is CapabilityState.AVAILABLE
    assert _cap_state(exact_min, CAPABILITY_CPU_MINIMUM) is CapabilityState.AVAILABLE
    assert _cap_state(exact_min, CAPABILITY_STORAGE_MINIMUM) is CapabilityState.AVAILABLE
    assert _cap_state(exact_min, CAPABILITY_MEMORY_RECOMMENDED) is CapabilityState.UNAVAILABLE
    assert _cap_state(exact_min, CAPABILITY_CPU_RECOMMENDED) is CapabilityState.UNAVAILABLE

    # Exact recommended thresholds: 8 GiB RAM, 4 cores / 8 threads, 1 GiB disk -> READY
    exact_rec = inspect_windows_preflight(
        probe=_FakeProbe(
            memory_obs=MemoryObservation(total_physical_bytes=RECOMMENDED_MEMORY_BYTES),
            cpu_obs=CpuObservation(physical_cores=4, logical_processors=8),
            storage_obs=StorageObservation(available_bytes=MIN_DISK_BYTES),
        ),
        evaluated_at=T0,
    )
    assert exact_rec.status is PreflightStatus.READY

    # 4 cores without hyper-threading (4 logical) -> minimum OK, recommended unavailable -> DEGRADED
    no_ht = inspect_windows_preflight(
        probe=_FakeProbe(
            memory_obs=MemoryObservation(total_physical_bytes=RECOMMENDED_MEMORY_BYTES),
            cpu_obs=CpuObservation(physical_cores=4, logical_processors=4),
        ),
        evaluated_at=T0,
    )
    assert no_ht.status is PreflightStatus.DEGRADED
    assert _cap_state(no_ht, CAPABILITY_CPU_MINIMUM) is CapabilityState.AVAILABLE
    assert _cap_state(no_ht, CAPABILITY_CPU_RECOMMENDED) is CapabilityState.UNAVAILABLE

    # Below minimum values -> UNAVAILABLE & BLOCKED
    below_mem = inspect_windows_preflight(
        probe=_FakeProbe(memory_obs=MemoryObservation(total_physical_bytes=MIN_MEMORY_BYTES - 1)),
        evaluated_at=T0,
    )
    assert below_mem.status is PreflightStatus.BLOCKED
    assert _cap_state(below_mem, CAPABILITY_MEMORY_MINIMUM) is CapabilityState.UNAVAILABLE

    below_cpu = inspect_windows_preflight(
        probe=_FakeProbe(cpu_obs=CpuObservation(physical_cores=1, logical_processors=2)),
        evaluated_at=T0,
    )
    assert below_cpu.status is PreflightStatus.BLOCKED
    assert _cap_state(below_cpu, CAPABILITY_CPU_MINIMUM) is CapabilityState.UNAVAILABLE

    below_disk = inspect_windows_preflight(
        probe=_FakeProbe(storage_obs=StorageObservation(available_bytes=MIN_DISK_BYTES - 1)),
        evaluated_at=T0,
    )
    assert below_disk.status is PreflightStatus.BLOCKED
    assert _cap_state(below_disk, CAPABILITY_STORAGE_MINIMUM) is CapabilityState.UNAVAILABLE


def test_storage_probe_never_creates_directories_and_handles_disk_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_local = tmp_path / "AliceSecretUser" / "AppData" / "Local"
    secret_local.mkdir(parents=True)
    intended_dir = secret_local / "UpgradeProof"
    assert not intended_dir.exists()

    probe = SystemWindowsHostProbe(local_app_data_dir=secret_local)
    obs = probe.probe_storage()
    assert isinstance(obs, StorageObservation)
    assert isinstance(obs.available_bytes, int) and obs.available_bytes >= 0
    assert not intended_dir.exists()

    # Check exported capability record never reveals the path or username
    snapshot = WindowsHostSnapshot(
        platform=HostPlatformObservation("windows"),
        windows_os=_FakeProbe.os_obs,
        edition=_FakeProbe.edition_obs,
        architecture=_FakeProbe.arch_obs,
        sandbox_feature=_FakeProbe.feature_obs,
        virtualization=_FakeProbe.virt_obs,
        memory=_FakeProbe.memory_obs,
        cpu=_FakeProbe.cpu_obs,
        storage=obs,
    )
    result = evaluate_windows_host_snapshot(snapshot, evaluated_at=T0)
    serialized = result.to_json()
    assert "AliceSecretUser" not in serialized
    assert str(secret_local) not in serialized
    storage_cap = result.get_capability(CAPABILITY_STORAGE_MINIMUM)
    assert storage_cap is not None
    assert dict(storage_cap.observed) == {"available_bytes": obs.available_bytes}

    # Disk query failures -> permission_denied / os_error -> UNKNOWN (preserving other results)
    def _fail_disk_perm(_path: Path) -> Any:
        raise PermissionError(13, f"denied on {secret_local}")

    monkeypatch.setattr(shutil, "disk_usage", _fail_disk_perm)
    failed_perm = probe.probe_storage()
    assert failed_perm == HostProbeFailure("permission_denied")

    def _fail_disk_io(_path: Path) -> Any:
        raise OSError(5, f"io error on {secret_local}")

    monkeypatch.setattr(shutil, "disk_usage", _fail_disk_io)
    failed_obs = probe.probe_storage()
    assert failed_obs == HostProbeFailure("os_error")

    partial_result = inspect_windows_preflight(
        probe=_FakeProbe(storage_obs=failed_obs),
        evaluated_at=T0,
    )
    assert partial_result.status is PreflightStatus.BLOCKED
    assert _cap_state(partial_result, CAPABILITY_STORAGE_MINIMUM) is CapabilityState.UNKNOWN
    assert _cap_state(partial_result, CAPABILITY_OS_SUPPORTED) is CapabilityState.AVAILABLE
    assert "AliceSecretUser" not in partial_result.to_json()


def test_subprocess_policy_powershell_missing_timeout_and_malformed_outputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_calls: list[dict[str, Any]] = []

    def _recording_runner(
        argv: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: float,
        shell: bool,
        check: bool,
    ) -> subprocess.CompletedProcess[bytes]:
        recorded_calls.append(
            {
                "argv": list(argv),
                "capture_output": capture_output,
                "text": text,
                "timeout": timeout,
                "shell": shell,
                "check": check,
            }
        )
        script_arg = argv[-1]
        if "Containers-DisposableClientVM" in script_arg:
            payload = json.dumps(
                {
                    "source": "dism_optional_feature",
                    "feature_name": WINDOWS_SANDBOX_FEATURE_NAME,
                    "state": "Enabled",
                }
            ).encode("utf-8")
        else:
            payload = json.dumps(
                {
                    "processors": [
                        {
                            "VMMonitorModeExtensions": True,
                            "SecondLevelAddressTranslationExtensions": True,
                            "VirtualizationFirmwareEnabled": True,
                        }
                    ],
                    "computer_system": {
                        "HypervisorPresent": False,
                        "Manufacturer": "Dell Inc.",
                        "Model": "XPS 15",
                    },
                }
            ).encode("utf-8")
        return subprocess.CompletedProcess(argv, 0, stdout=payload, stderr=b"")

    monkeypatch.setattr(subprocess, "run", _recording_runner)
    sys_probe = SystemWindowsHostProbe(timeout_seconds=7.5, max_output_bytes=4096)
    feat = sys_probe.probe_sandbox_feature()
    virt = sys_probe.probe_virtualization()

    assert feat == SandboxFeatureObservation(
        feature_name=WINDOWS_SANDBOX_FEATURE_NAME,
        source="dism_optional_feature",
        state="Enabled",
    )
    assert virt == VirtualizationObservation(
        vm_monitor_mode_extensions=True,
        slat_extensions=True,
        virtualization_firmware_enabled=True,
        hypervisor_present=False,
        running_in_vm=None,
    )
    bare_metal_eval = inspect_windows_preflight(
        probe=_FakeProbe(virt_obs=virt),
        evaluated_at=T0,
    )
    assert bare_metal_eval.status is PreflightStatus.READY
    assert _cap_state(bare_metal_eval, CAPABILITY_VIRTUALIZATION_FIRMWARE) is CapabilityState.AVAILABLE
    assert len(recorded_calls) == 2
    for call in recorded_calls:
        assert call["shell"] is False
        assert call["text"] is False
        assert call["capture_output"] is True
        assert call["check"] is False
        assert call["timeout"] == 7.5
        argv = call["argv"]
        assert Path(argv[0]).name.lower() == "powershell.exe"
        assert argv[1:-1] == ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command"]

    # 18. PowerShell / DISM missing -> UNKNOWN (not UNAVAILABLE)
    def _missing_ps(*args: Any, **kwargs: Any) -> Any:
        raise FileNotFoundError("powershell.exe not found")

    missing_probe = SystemWindowsHostProbe(command_runner=_missing_ps)
    assert missing_probe.probe_sandbox_feature() == HostProbeFailure("tool_missing")
    assert missing_probe.probe_virtualization() == HostProbeFailure("tool_missing")

    # 19. Timeout -> UNKNOWN
    def _timeout_ps(argv: Any, *, timeout: float) -> Any:
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout)

    timeout_probe = SystemWindowsHostProbe(command_runner=_timeout_ps, timeout_seconds=3.0)
    assert timeout_probe.probe_sandbox_feature() == HostProbeFailure("timeout")
    assert timeout_probe.probe_virtualization() == HostProbeFailure("timeout")

    # 20a. Oversized stdout / stderr -> UNKNOWN
    def _oversized_runner(argv: Any, *, timeout: float) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(argv, 0, stdout=b"{" + b"x" * 1024, stderr=b"")

    oversized_probe = SystemWindowsHostProbe(command_runner=_oversized_runner, max_output_bytes=512)
    assert oversized_probe.probe_sandbox_feature() == HostProbeFailure("oversized_output")

    def _oversized_stderr_runner(argv: Any, *, timeout: float) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"e" * 1024)

    oversized_err_probe = SystemWindowsHostProbe(
        command_runner=_oversized_stderr_runner, max_output_bytes=512
    )
    assert oversized_err_probe.probe_virtualization() == HostProbeFailure("oversized_output")

    # 20b. Malformed outputs (invalid UTF-8, invalid JSON, duplicate keys, NaN, non-object, wrong feature)
    for bad_payload in (
        b"",
        b"   ",
        b"\xff\xfe\xfd",
        b"{bad",
        b"[]",
        b'{"source":"dism_optional_feature","source":"dism_optional_feature","state":"Enabled"}',
        b'{"source":"dism_optional_feature","state":NaN}',
        b'{"source":"dism_optional_feature","feature_name":"OtherFeature","state":"Enabled"}',
        b'{"source":"unknown_source","state":"Enabled"}',
    ):
        assert isinstance(parse_sandbox_feature_output(bad_payload), HostProbeFailure)
        assert isinstance(parse_virtualization_output(bad_payload), HostProbeFailure)


def test_non_windows_execution_does_not_invoke_windows_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _SpyNonWindowsProbe:
        def probe_platform(self) -> HostPlatformObservation:
            return HostPlatformObservation("linux")

        def _fail(self) -> Any:
            raise AssertionError("Windows probe must not be invoked on a non-Windows host")

        probe_windows_os = _fail
        probe_windows_edition = _fail
        probe_native_architecture = _fail
        probe_sandbox_feature = _fail
        probe_virtualization = _fail
        probe_memory = _fail
        probe_cpu = _fail
        probe_storage = _fail

    result = inspect_windows_preflight(probe=_SpyNonWindowsProbe(), evaluated_at=T0)
    assert result.status is PreflightStatus.BLOCKED
    assert result.can_execute is False
    assert _cap_state(result, CAPABILITY_OS_SUPPORTED) is CapabilityState.UNAVAILABLE
    for cap in result.capabilities:
        if cap.id != CAPABILITY_OS_SUPPORTED:
            assert cap.state is CapabilityState.UNKNOWN

    # Also verify SystemWindowsHostProbe under non-Windows sys.platform runs no subprocess/disk calls
    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Must not run OS queries on non-Windows")

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(shutil, "disk_usage", _forbid)
    non_win_result = inspect_windows_preflight(evaluated_at=T0)
    assert non_win_result.status is PreflightStatus.BLOCKED
    assert _cap_state(non_win_result, CAPABILITY_OS_SUPPORTED) is CapabilityState.UNAVAILABLE


@pytest.mark.parametrize(
    ("failing_field", "expected_unknown_ids"),
    [
        ("os_obs", (CAPABILITY_OS_SUPPORTED, CAPABILITY_ARCHITECTURE_SUPPORTED)),  # ARM64 needs OS; AMD64 stays AVAILABLE!
        ("edition_obs", (CAPABILITY_EDITION_SUPPORTED,)),
        ("arch_obs", (CAPABILITY_ARCHITECTURE_SUPPORTED,)),
        ("feature_obs", (CAPABILITY_SANDBOX_FEATURE,)),
        ("virt_obs", (CAPABILITY_VIRTUALIZATION_EXTENSIONS, CAPABILITY_VIRTUALIZATION_FIRMWARE)),
        ("memory_obs", (CAPABILITY_MEMORY_MINIMUM, CAPABILITY_MEMORY_RECOMMENDED)),
        ("cpu_obs", (CAPABILITY_CPU_MINIMUM, CAPABILITY_CPU_RECOMMENDED)),
        ("storage_obs", (CAPABILITY_STORAGE_MINIMUM,)),
    ],
)
def test_partial_probe_failures_preserve_unrelated_capabilities(
    failing_field: str,
    expected_unknown_ids: tuple[str, ...],
) -> None:
    kwargs: dict[str, Any] = {failing_field: RuntimeError("C:\\Users\\Alice\\secret\\failure")}
    if failing_field == "os_obs":
        # On AMD64, failing OS probe should keep architecture AVAILABLE
        expected_unknown_ids = (CAPABILITY_OS_SUPPORTED,)
    result = inspect_windows_preflight(probe=_FakeProbe(**kwargs), evaluated_at=T0)
    assert result.status is PreflightStatus.BLOCKED
    for cap in result.capabilities:
        if cap.id in expected_unknown_ids:
            assert cap.state is CapabilityState.UNKNOWN
        else:
            assert cap.state is CapabilityState.AVAILABLE


def test_determinism_and_round_trip_serialization() -> None:
    probe = _FakeProbe()
    first = inspect_windows_preflight(probe=probe, evaluated_at=T0)
    second = inspect_windows_preflight(probe=probe, evaluated_at=T0)

    assert [c.id for c in first.capabilities] == list(CAPABILITY_IDS)
    assert first.to_dict() == second.to_dict()
    assert first.to_json() == second.to_json()

    restored_from_json = PreflightResult.from_json(first.to_json())
    restored_from_dict = PreflightResult.from_dict(first.to_dict())
    assert restored_from_json == first
    assert restored_from_dict == first


def test_privacy_sanitization_no_paths_usernames_env_or_raw_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UPGRADEPROOF_SECRET_TOKEN", "super_secret_token_999")
    monkeypatch.setenv("USERNAME", "AlicePrivateUsername")
    monkeypatch.setenv("LOCALAPPDATA", r"C:\Users\AlicePrivateUsername\AppData\Local")

    def _noisy_runner(argv: Any, *, timeout: float) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(
            argv,
            1,
            stdout=b"",
            stderr=b"Access is denied for user AlicePrivateUsername token=super_secret_token_999",
        )

    probe = _FakeProbe(
        edition_obs=WindowsEditionObservation(edition_id="Custom\nSecret\x00AlicePrivateUsername"),
        feature_obs=SystemWindowsHostProbe(command_runner=_noisy_runner).probe_sandbox_feature(),
        virt_obs=parse_virtualization_output(
            json.dumps(
                {
                    "processors": [
                        {
                            "VMMonitorModeExtensions": True,
                            "SecondLevelAddressTranslationExtensions": True,
                            "VirtualizationFirmwareEnabled": False,
                        }
                    ],
                    "computer_system": {
                        "HypervisorPresent": True,
                        "Manufacturer": "PrivateCorpOEM",
                        "Model": "AlicePrivateLaptop-XYZ",
                        "SystemFamily": "AliceSecretFamily",
                    },
                    "bios": [{"Manufacturer": "AlicePrivateBIOS", "SMBIOSBIOSVersion": "AliceBIOSv1"}],
                    "baseboard": [{"Manufacturer": "AlicePrivateBoard", "Product": "AliceBoard-9"}],
                }
            )
        ),
        storage_obs=OSError(r"C:\Users\AlicePrivateUsername\AppData\Local\UpgradeProof failed"),
    )

    result = inspect_windows_preflight(probe=probe, evaluated_at=T0)
    exported = result.to_json()
    for sensitive in (
        "AlicePrivateUsername",
        "super_secret_token_999",
        "UPGRADEPROOF_SECRET_TOKEN",
        "PrivateCorpOEM",
        "AlicePrivateLaptop-XYZ",
        "AliceSecretFamily",
        "AlicePrivateBIOS",
        "AliceBIOSv1",
        "AlicePrivateBoard",
        "AliceBoard-9",
        r"C:\Users",
    ):
        assert sensitive not in exported


def test_read_only_command_policy_and_import_purity(monkeypatch: pytest.MonkeyPatch) -> None:
    source = inspect.getsource(windows_mod)
    forbidden_verbs = (
        "Enable-WindowsOptionalFeature",
        "Disable-WindowsOptionalFeature",
        "Set-VMProcessor",
        "bcdedit",
        "WindowsSandbox.exe",
        "Start-Process",
        "Invoke-WebRequest",
        "Invoke-RestMethod",
        "Restart-Computer",
        "Stop-Computer",
        "dism.exe /online /enable-feature",
        "dism.exe /online /disable-feature",
        "shell=True",
    )
    source_lower = source.lower()
    for verb in forbidden_verbs:
        assert verb.lower() not in source_lower

    # Importing preflight modules must not trigger OS probing or subprocess calls.
    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Importing upgradeproof.preflight must not probe the host")

    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(shutil, "disk_usage", _forbid)
    monkeypatch.setattr(os, "makedirs", _forbid)
    monkeypatch.delitem(sys.modules, "upgradeproof.preflight.windows", raising=False)
    monkeypatch.delitem(sys.modules, "upgradeproof.preflight", raising=False)
    importlib.import_module("upgradeproof.preflight.windows")
    importlib.import_module("upgradeproof.preflight")
