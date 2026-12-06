"""Host preflight readiness domain models and deterministic aggregation (UP-022)."""

from upgradeproof.preflight.errors import PreflightValidationError
from upgradeproof.preflight.models import (
    MAX_CAPABILITY_MESSAGE_LENGTH,
    MAX_CAPABILITY_NAME_LENGTH,
    MAX_CAPABILITY_VALUE_DEPTH,
    MAX_CAPABILITY_VALUE_ITEMS,
    MAX_CAPABILITY_VALUE_JSON_BYTES,
    MAX_CAPABILITY_VALUE_KEY_LENGTH,
    MAX_CAPABILITY_VALUE_STR_LENGTH,
    MAX_PREFLIGHT_CAPABILITIES,
    MAX_PREFLIGHT_JSON_BYTES,
    MAX_PREFLIGHT_SUMMARY_LENGTH,
    CapabilityRecord,
    CapabilityState,
    PreflightResult,
    PreflightStatus,
    evaluate_preflight,
    evaluate_preflight_status,
)

__all__ = [
    "CapabilityRecord",
    "CapabilityState",
    "MAX_CAPABILITY_MESSAGE_LENGTH",
    "MAX_CAPABILITY_NAME_LENGTH",
    "MAX_CAPABILITY_VALUE_DEPTH",
    "MAX_CAPABILITY_VALUE_ITEMS",
    "MAX_CAPABILITY_VALUE_JSON_BYTES",
    "MAX_CAPABILITY_VALUE_KEY_LENGTH",
    "MAX_CAPABILITY_VALUE_STR_LENGTH",
    "MAX_PREFLIGHT_CAPABILITIES",
    "MAX_PREFLIGHT_JSON_BYTES",
    "MAX_PREFLIGHT_SUMMARY_LENGTH",
    "PreflightResult",
    "PreflightStatus",
    "PreflightValidationError",
    "evaluate_preflight",
    "evaluate_preflight_status",
]
