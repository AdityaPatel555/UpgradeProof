"""Testing utilities and deterministic non-executing adapters for UpgradeProof."""

from upgradeproof.testing.fake_adapters import (
    DEFAULT_SIMULATED_LIMITATIONS,
    SIMULATED_ADAPTER_ID,
    FakeAdapterIssue,
    FakeAdapterValidationError,
    FakeSandboxAdapter,
    SimulatedClock,
    SimulatedRunResult,
    run_simulated_execution,
)

__all__ = [
    "DEFAULT_SIMULATED_LIMITATIONS",
    "FakeAdapterIssue",
    "FakeAdapterValidationError",
    "FakeSandboxAdapter",
    "SIMULATED_ADAPTER_ID",
    "SimulatedClock",
    "SimulatedRunResult",
    "run_simulated_execution",
]
