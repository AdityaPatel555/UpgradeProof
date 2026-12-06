"""Comprehensive unit, validation, immutability, and serialization tests for UP-022 preflight models."""

from __future__ import annotations

import json
import math
import subprocess
import sys
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from enum import Enum, IntEnum
from pathlib import Path

import pytest

from upgradeproof.contracts.models import PlatformOS
from upgradeproof.domain import DomainValidationError
from upgradeproof.domain.statuses import AssertionStatus
from upgradeproof.preflight import (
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
    PreflightValidationError,
    evaluate_preflight,
    evaluate_preflight_status,
)

UTC = timezone.utc
T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)


class _PlainEnum(Enum):
    ITEM = "item"


class _SampleIntEnum(IntEnum):
    ONE = 1


def _cap(
    cap_id: str,
    *,
    name: str | None = None,
    state: CapabilityState | str = CapabilityState.AVAILABLE,
    required: bool = True,
    message: str = "Capability checked.",
    expected: object = None,
    observed: object = None,
) -> CapabilityRecord:
    return CapabilityRecord(
        id=cap_id,
        name=name or f"Capability {cap_id}",
        state=state,  # type: ignore[arg-type]
        required=required,
        message=message,
        expected=expected,
        observed=observed,
    )


def test_aggregate_outcomes_and_can_execute_for_all_state_combinations() -> None:
    # All required + optional available -> READY
    ready_caps = (
        _cap("host.os", state=CapabilityState.AVAILABLE, required=True),
        _cap("windows.sandbox", state=CapabilityState.AVAILABLE, required=True),
        _cap("winapp.cli", state=CapabilityState.AVAILABLE, required=False),
    )
    ready_result = evaluate_preflight(ready_caps, evaluated_at=T0)
    assert ready_result.status is PreflightStatus.READY
    assert ready_result.can_execute is True
    assert PreflightStatus.READY.can_execute is True
    assert ready_result.blocking_capabilities == ()
    assert ready_result.degraded_capabilities == ()

    # Optional-only all available -> READY per deterministic Rule 4
    optional_only_ready = PreflightResult(
        evaluated_at=T0,
        capabilities=(_cap("winapp.cli", state=CapabilityState.AVAILABLE, required=False),),
    )
    assert optional_only_ready.status is PreflightStatus.READY
    assert optional_only_ready.can_execute is True

    # Optional capability unavailable -> DEGRADED (executable)
    degraded_unavail = PreflightResult(
        evaluated_at=T0,
        capabilities=(
            _cap("host.os", state=CapabilityState.AVAILABLE, required=True),
            _cap("winapp.cli", state=CapabilityState.UNAVAILABLE, required=False),
        ),
    )
    assert degraded_unavail.status is PreflightStatus.DEGRADED
    assert degraded_unavail.can_execute is True
    assert PreflightStatus.DEGRADED.can_execute is True
    assert degraded_unavail.blocking_capabilities == ()
    assert [c.id for c in degraded_unavail.degraded_capabilities] == ["winapp.cli"]

    # Optional capability unknown -> DEGRADED (never silently treated as available)
    degraded_unknown = PreflightResult(
        evaluated_at=T0,
        capabilities=(
            _cap("host.os", state=CapabilityState.AVAILABLE, required=True),
            _cap("winapp.cli", state=CapabilityState.UNKNOWN, required=False),
        ),
    )
    assert degraded_unknown.status is PreflightStatus.DEGRADED
    assert degraded_unknown.can_execute is True
    assert [c.id for c in degraded_unknown.degraded_capabilities] == ["winapp.cli"]

    # Required capability unavailable -> BLOCKED (non-executable)
    blocked_unavail = PreflightResult(
        evaluated_at=T0,
        capabilities=(
            _cap("host.os", state=CapabilityState.AVAILABLE, required=True),
            _cap("windows.sandbox", state=CapabilityState.UNAVAILABLE, required=True),
            _cap("winapp.cli", state=CapabilityState.AVAILABLE, required=False),
        ),
    )
    assert blocked_unavail.status is PreflightStatus.BLOCKED
    assert blocked_unavail.can_execute is False
    assert PreflightStatus.BLOCKED.can_execute is False
    assert [c.id for c in blocked_unavail.blocking_capabilities] == ["windows.sandbox"]
    assert blocked_unavail.degraded_capabilities == ()

    # Required capability unknown -> BLOCKED (never assumed available)
    blocked_unknown = PreflightResult(
        evaluated_at=T0,
        capabilities=(
            _cap("host.os", state=CapabilityState.AVAILABLE, required=True),
            _cap("hardware.virtualization", state=CapabilityState.UNKNOWN, required=True),
        ),
    )
    assert blocked_unknown.status is PreflightStatus.BLOCKED
    assert blocked_unknown.can_execute is False
    assert [c.id for c in blocked_unknown.blocking_capabilities] == ["hardware.virtualization"]

    # Required blocked takes precedence over optional degraded
    blocked_and_degraded = PreflightResult(
        evaluated_at=T0,
        capabilities=(
            _cap("windows.sandbox", state=CapabilityState.UNAVAILABLE, required=True),
            _cap("hardware.virtualization", state=CapabilityState.UNKNOWN, required=True),
            _cap("winapp.cli", state=CapabilityState.UNAVAILABLE, required=False),
        ),
    )
    assert blocked_and_degraded.status is PreflightStatus.BLOCKED
    assert blocked_and_degraded.can_execute is False
    assert [c.id for c in blocked_and_degraded.blocking_capabilities] == [
        "windows.sandbox",
        "hardware.virtualization",
    ]
    assert [c.id for c in blocked_and_degraded.degraded_capabilities] == ["winapp.cli"]


def test_empty_capability_collection_rejected_and_never_ready() -> None:
    with pytest.raises(PreflightValidationError) as exc_status:
        evaluate_preflight_status(())
    assert exc_status.value.field == "capabilities"

    with pytest.raises(PreflightValidationError):
        evaluate_preflight([], evaluated_at=T0)

    with pytest.raises(PreflightValidationError):
        PreflightResult(evaluated_at=T0, capabilities=())

    with pytest.raises(PreflightValidationError):
        PreflightResult.from_dict({"evaluated_at": "2026-12-06T12:00:00Z", "capabilities": []})

    for bad_collection in (None, "host.os", b"bytes", {"a": 1}, {_cap("host.os")}, 42):
        with pytest.raises(PreflightValidationError):
            evaluate_preflight_status(bad_collection)  # type: ignore[arg-type]

    with pytest.raises(PreflightValidationError):
        PreflightResult(evaluated_at=T0, capabilities=("not-a-capability",))  # type: ignore[arg-type]

    too_many = [_cap(f"cap.{idx:02d}") for idx in range(MAX_PREFLIGHT_CAPABILITIES + 1)]
    with pytest.raises(PreflightValidationError):
        PreflightResult(evaluated_at=T0, capabilities=too_many)


def test_duplicate_capability_identifiers_rejected() -> None:
    first = _cap("windows.sandbox", state=CapabilityState.AVAILABLE, required=True)
    exact_dup = _cap("windows.sandbox", state=CapabilityState.UNAVAILABLE, required=True)
    case_dup = _cap("WINDOWS.SANDBOX", state=CapabilityState.AVAILABLE, required=False)

    with pytest.raises(PreflightValidationError) as exc_exact:
        PreflightResult(evaluated_at=T0, capabilities=[first, exact_dup])
    assert exc_exact.value.field == "capabilities[1].id"
    assert isinstance(exc_exact.value, DomainValidationError)

    with pytest.raises(PreflightValidationError) as exc_case:
        evaluate_preflight_status([first, case_dup])
    assert exc_case.value.field == "capabilities[1].id"


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "   ",
        "x",
        "a" * 65,
        "..",
        "bad..id",
        ".leading-dot",
        "-leading-dash",
        "_leading-underscore",
        "has space",
        "has/slash",
        "has\\backslash",
        "has:colon",
        "bad\nid",
        123,
        None,
        True,
    ],
)
def test_invalid_or_malformed_capability_identifiers_rejected(bad_id: object) -> None:
    with pytest.raises(PreflightValidationError) as exc:
        CapabilityRecord(
            id=bad_id,  # type: ignore[arg-type]
            name="Valid Name",
            state=CapabilityState.AVAILABLE,
            required=True,
            message="Valid explanation.",
        )
    assert exc.value.field == "id"
    assert exc.value.to_error_dict()["code"] == "PREFLIGHT_VALIDATION_ERROR"


@pytest.mark.parametrize(
    "bad_state",
    [
        "available",
        "unavailable",
        "unknown",
        "PASS",
        "READY",
        "BLOCKED",
        "",
        "   ",
        None,
        1,
        True,
        AssertionStatus.BLOCKED,
        PreflightStatus.READY,
    ],
)
def test_invalid_capability_states_rejected(bad_state: object) -> None:
    with pytest.raises(PreflightValidationError) as exc:
        CapabilityRecord(
            id="host.os",
            name="Host OS",
            state=bad_state,  # type: ignore[arg-type]
            required=True,
            message="Check failed.",
        )
    assert exc.value.field == "state"


@pytest.mark.parametrize("bad_required", [1, 0, "true", "false", None, [], {}])
def test_invalid_required_flags_rejected_including_integers(bad_required: object) -> None:
    with pytest.raises(PreflightValidationError) as exc:
        CapabilityRecord(
            id="host.os",
            name="Host OS",
            state=CapabilityState.AVAILABLE,
            required=bad_required,  # type: ignore[arg-type]
            message="Check passed.",
        )
    assert exc.value.field == "required"

    payload = {
        "id": "host.os",
        "name": "Host OS",
        "state": "AVAILABLE",
        "required": bad_required,
        "message": "Check passed.",
    }
    with pytest.raises(PreflightValidationError):
        CapabilityRecord.from_dict(payload)


def test_timestamp_validation_and_utc_normalization() -> None:
    cap = _cap("host.os")

    # Offset-aware datetime and ISO string normalize to UTC
    ist = timezone(timedelta(hours=5, minutes=30))
    aware_dt = datetime(2026, 12, 6, 17, 30, 0, tzinfo=ist)
    from_aware = PreflightResult(evaluated_at=aware_dt, capabilities=(cap,))
    assert from_aware.evaluated_at == T0
    assert from_aware.evaluated_at.tzinfo is UTC
    assert from_aware.to_dict()["evaluated_at"] == "2026-12-06T12:00:00Z"

    from_iso_offset = PreflightResult(
        evaluated_at="2026-12-06T07:00:00-05:00",
        capabilities=(cap,),
    )
    assert from_iso_offset.evaluated_at == T0
    assert from_iso_offset.to_dict()["evaluated_at"] == "2026-12-06T12:00:00Z"

    for bad_ts in (
        datetime(2026, 12, 6, 12, 0, 0),  # naive datetime
        "2026-12-06T12:00:00",  # naive ISO string
        "2026-12-06",  # date only without tz
        "",
        "   ",
        "not-a-timestamp",
        1733486400,
        None,
        True,
    ):
        with pytest.raises(PreflightValidationError) as exc:
            PreflightResult(evaluated_at=bad_ts, capabilities=(cap,))  # type: ignore[arg-type]
        assert exc.value.field == "evaluated_at"


def test_invalid_expected_and_observed_json_values_rejected() -> None:
    circular_dict: dict[str, object] = {}
    circular_dict["self"] = circular_dict

    circular_list: list[object] = []
    circular_list.append(circular_list)

    deep_nested: dict[str, object] = {"val": 1}
    for _ in range(MAX_CAPABILITY_VALUE_DEPTH):
        deep_nested = {"nested": deep_nested}

    too_many_keys = {f"k{i}": i for i in range(MAX_CAPABILITY_VALUE_ITEMS + 1)}
    too_many_items = list(range(MAX_CAPABILITY_VALUE_ITEMS + 1))
    oversized_json = {f"k{i}": "x" * 100 for i in range(25)}

    invalid_values: list[object] = [
        math.nan,
        math.inf,
        -math.inf,
        {"nested": math.nan},
        [1, math.inf],
        {1: "non-string-key"},
        {True: "bool-key"},
        {"nested": {2: "non-string-key"}},
        {"": "empty-key"},
        {"k" * (MAX_CAPABILITY_VALUE_KEY_LENGTH + 1): "long-key"},
        {"bad\nkey": "control-key"},
        object(),
        {1, 2, 3},
        b"raw-bytes",
        Path("C:/Windows"),
        datetime(2026, 12, 6, tzinfo=UTC),
        _PlainEnum.ITEM,
        _SampleIntEnum.ONE,
        circular_dict,
        circular_list,
        deep_nested,
        too_many_keys,
        too_many_items,
        "x" * (MAX_CAPABILITY_VALUE_STR_LENGTH + 1),
        "control\x00char",
        "control\nnewline",
        oversized_json,
        10**5000,
    ]

    for bad_value in invalid_values:
        with pytest.raises(PreflightValidationError) as exc_exp:
            _cap("host.os", expected=bad_value)
        assert exc_exp.value.field.startswith("expected")

        with pytest.raises(PreflightValidationError) as exc_obs:
            _cap("host.os", observed=bad_value)
        assert exc_obs.value.field.startswith("observed")


def test_bounded_diagnostic_text_validation() -> None:
    # Exact max boundaries succeed
    max_name = "N" * MAX_CAPABILITY_NAME_LENGTH
    max_msg = "M" * MAX_CAPABILITY_MESSAGE_LENGTH
    max_sum = "S" * MAX_PREFLIGHT_SUMMARY_LENGTH
    rec = CapabilityRecord(
        id="host.os",
        name=max_name,
        state=CapabilityState.AVAILABLE,
        required=True,
        message=max_msg,
    )
    res = PreflightResult(evaluated_at=T0, capabilities=(rec,), summary=max_sum)
    assert len(res.summary) == MAX_PREFLIGHT_SUMMARY_LENGTH

    # Exceeding max bounds, empty/whitespace, and control chars fail
    for bad_name in ("", "   ", "N" * (MAX_CAPABILITY_NAME_LENGTH + 1), "bad\nname", "bad\x00name", 123):
        with pytest.raises(PreflightValidationError) as exc:
            CapabilityRecord(
                id="host.os",
                name=bad_name,  # type: ignore[arg-type]
                state=CapabilityState.AVAILABLE,
                required=True,
                message="ok",
            )
        assert exc.value.field == "name"

    for bad_msg in ("", "   ", "M" * (MAX_CAPABILITY_MESSAGE_LENGTH + 1), "bad\tmsg", "bad\x7fmsg", None):
        with pytest.raises(PreflightValidationError) as exc:
            CapabilityRecord(
                id="host.os",
                name="Host OS",
                state=CapabilityState.AVAILABLE,
                required=True,
                message=bad_msg,  # type: ignore[arg-type]
            )
        assert exc.value.field == "message"

    for bad_summary in ("", "   ", "S" * (MAX_PREFLIGHT_SUMMARY_LENGTH + 1), "bad\rsummary", 99):
        with pytest.raises(PreflightValidationError) as exc:
            PreflightResult(evaluated_at=T0, capabilities=(rec,), summary=bad_summary)  # type: ignore[arg-type]
        assert exc.value.field == "summary"

    # Auto-generated summary remains bounded even for many long capability IDs
    many_blocked = [
        _cap(f"{'c' * 50}_{idx:02d}", state=CapabilityState.UNAVAILABLE, required=True)
        for idx in range(MAX_PREFLIGHT_CAPABILITIES)
    ]
    auto_result = PreflightResult(evaluated_at=T0, capabilities=many_blocked)
    assert auto_result.status is PreflightStatus.BLOCKED
    assert 1 <= len(auto_result.summary) <= MAX_PREFLIGHT_SUMMARY_LENGTH
    assert "(+61 more)" in auto_result.summary


def test_immutability_of_records_results_and_nested_values() -> None:
    mutable_expected = {"editions": ["Pro", "Enterprise"], "meta": {"min_build": 22000}}
    mutable_observed = {"edition": "Home", "features": ["hypervisor"]}
    record = CapabilityRecord(
        id="windows.edition",
        name="Windows Edition",
        state=CapabilityState.UNAVAILABLE,
        required=True,
        message="Windows Home does not include Windows Sandbox.",
        expected=mutable_expected,
        observed=mutable_observed,
    )

    # Mutating caller-owned containers afterward cannot mutate frozen record
    mutable_expected["editions"].append("Home")  # type: ignore[attr-defined]
    mutable_expected["meta"]["min_build"] = 0  # type: ignore[index]
    mutable_observed["features"].append("sandbox")  # type: ignore[attr-defined]

    assert record.expected["editions"] == ("Pro", "Enterprise")
    assert record.expected["meta"]["min_build"] == 22000
    assert record.observed["features"] == ("hypervisor",)

    with pytest.raises(FrozenInstanceError):
        record.state = CapabilityState.AVAILABLE  # type: ignore[misc]
    with pytest.raises(TypeError):
        record.expected["editions"] = ()  # type: ignore[index]
    with pytest.raises(TypeError):
        record.expected["meta"]["min_build"] = 1  # type: ignore[index]

    mutable_list = [record]
    result = PreflightResult(evaluated_at=T0, capabilities=mutable_list)
    mutable_list.append(_cap("extra.cap"))

    assert len(result.capabilities) == 1
    assert isinstance(result.capabilities, tuple)
    with pytest.raises(FrozenInstanceError):
        result.summary = "Tampered"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        result.status = PreflightStatus.READY  # type: ignore[misc]

    # dataclasses.replace preserves derived status recomputation
    updated_record = replace(record, state=CapabilityState.AVAILABLE, message="Supported edition.")
    updated_result = replace(result, capabilities=(updated_record,), summary=None)
    assert updated_result.status is PreflightStatus.READY
    assert updated_result.can_execute is True


def test_deterministic_ordering_and_canonical_serialization() -> None:
    # Deliberately non-alphabetical, mixed required/optional ordering
    ordered_caps = (
        _cap("zeta.optional", state=CapabilityState.UNKNOWN, required=False, observed={"z": 1, "a": 2}),
        _cap("alpha.required", state=CapabilityState.AVAILABLE, required=True, expected={"b": 2, "a": 1}),
        _cap("middle.storage", state=CapabilityState.AVAILABLE, required=True),
    )
    res_a = PreflightResult(evaluated_at="2026-12-06T12:00:00Z", capabilities=ordered_caps)
    res_b = PreflightResult(
        evaluated_at="2026-12-06T17:30:00+05:30",
        capabilities=[
            _cap("zeta.optional", state="UNKNOWN", required=False, observed={"a": 2, "z": 1}),
            _cap("alpha.required", state="AVAILABLE", required=True, expected={"a": 1, "b": 2}),
            _cap("middle.storage", state="AVAILABLE", required=True),
        ],
    )

    assert [c.id for c in res_a.capabilities] == ["zeta.optional", "alpha.required", "middle.storage"]
    assert res_a.to_json() == res_b.to_json()
    assert res_a.get_capability("alpha.required") == ordered_caps[1]
    assert res_a.get_capability("missing.cap") is None

    # StrEnum values normalize to plain JSON strings while remaining immutable
    strenum_cap = _cap("host.os", expected=PlatformOS.WINDOWS, observed="windows")
    assert type(strenum_cap.expected) is str
    assert strenum_cap.expected == "windows"

    # Capability helper flags and exact-depth / edge scalar JSON values
    assert strenum_cap.is_available is True
    assert strenum_cap.blocks_execution is False
    assert strenum_cap.degrades_execution is False

    req_unknown = _cap("virt", state=CapabilityState.UNKNOWN, required=True)
    assert req_unknown.is_available is False
    assert req_unknown.blocks_execution is True
    assert req_unknown.degrades_execution is False

    opt_unknown = _cap("winapp", state=CapabilityState.UNKNOWN, required=False)
    assert opt_unknown.is_available is False
    assert opt_unknown.blocks_execution is False
    assert opt_unknown.degrades_execution is True

    # Max JSON depth boundary succeeds while empty string / False / 0 preserve exact values
    exact_depth: object = {"leaf": 1}
    for _ in range(MAX_CAPABILITY_VALUE_DEPTH - 1):
        exact_depth = {"level": exact_depth}
    edge_cap = _cap("edge.json", expected=exact_depth, observed={"zero": 0, "flag": False, "empty": ""})
    assert CapabilityRecord.from_json(edge_cap.to_json()) == edge_cap

    # Default evaluated_at uses UTC when omitted in evaluate_preflight
    auto_clock_result = evaluate_preflight((strenum_cap,))
    assert auto_clock_result.evaluated_at.tzinfo is UTC
    assert auto_clock_result.status is PreflightStatus.READY


def test_round_trip_serialization_and_deserialization() -> None:
    caps = (
        _cap(
            "host.os",
            name="Host Operating System",
            state=CapabilityState.AVAILABLE,
            required=True,
            message="Windows host detected.",
            expected="windows",
            observed="windows",
        ),
        _cap(
            "windows.edition_build",
            name="Windows Edition and Build",
            state=CapabilityState.AVAILABLE,
            required=True,
            message="Supported Windows 11 Pro build.",
            expected={"min_build": 22000, "editions": ["Pro", "Enterprise"]},
            observed={"edition": "Pro", "build": 26100},
        ),
        _cap(
            "windows.sandbox.feature",
            name="Windows Sandbox Feature",
            state=CapabilityState.UNAVAILABLE,
            required=True,
            message="Windows Sandbox optional feature is disabled.",
            expected=True,
            observed=False,
        ),
        _cap(
            "hardware.virtualization",
            name="Hardware Virtualization",
            state=CapabilityState.UNKNOWN,
            required=True,
            message="Hypervisor firmware status could not be verified.",
            expected=True,
            observed=None,
        ),
        _cap(
            "staging.storage",
            name="Staging Storage",
            state=CapabilityState.AVAILABLE,
            required=True,
            message="Sufficient free space for per-run staging.",
            expected={"min_bytes": 1_073_741_824},
            observed={"free_bytes": 21_474_836_480},
        ),
        _cap(
            "host.tooling.winapp_cli",
            name="Optional WinApp CLI",
            state=CapabilityState.UNAVAILABLE,
            required=False,
            message="Optional WinApp CLI is not installed.",
            expected=True,
            observed=False,
        ),
    )

    for cap in caps:
        assert CapabilityRecord.from_dict(cap.to_dict()) == cap
        assert CapabilityRecord.from_json(cap.to_json()) == cap

    result = evaluate_preflight(caps, evaluated_at=T0)
    assert result.status is PreflightStatus.BLOCKED
    assert result.can_execute is False

    as_dict = result.to_dict()
    assert as_dict["status"] == "BLOCKED"
    assert as_dict["can_execute"] is False
    assert as_dict["evaluated_at"] == "2026-12-06T12:00:00Z"
    assert [item["id"] for item in as_dict["capabilities"]] == [c.id for c in caps]

    assert PreflightResult.from_dict(as_dict) == result
    assert PreflightResult.from_json(result.to_json()) == result

    # Minimal dict omitting derived status/can_execute/summary still derives identically
    minimal_dict = {
        "evaluated_at": "2026-12-06T12:00:00Z",
        "capabilities": [c.to_dict() for c in caps],
    }
    reconstructed = PreflightResult.from_dict(minimal_dict)
    assert reconstructed == result


def test_aggregation_cannot_be_overridden_by_caller() -> None:
    blocked_cap = _cap("windows.sandbox", state=CapabilityState.UNAVAILABLE, required=True)
    degraded_cap = _cap("winapp.cli", state=CapabilityState.UNKNOWN, required=False)
    ready_cap = _cap("host.os", state=CapabilityState.AVAILABLE, required=True)

    # Direct constructor and factory do not accept caller-supplied status
    with pytest.raises(TypeError):
        PreflightResult(evaluated_at=T0, capabilities=(blocked_cap,), status=PreflightStatus.READY)  # type: ignore[call-arg]

    with pytest.raises(TypeError):
        evaluate_preflight((blocked_cap,), evaluated_at=T0, status=PreflightStatus.READY)  # type: ignore[call-arg]

    # Contradictory serialized status or can_execute is rejected on deserialization
    blocked_payload = PreflightResult(evaluated_at=T0, capabilities=(blocked_cap,)).to_dict()
    with pytest.raises(PreflightValidationError) as exc_status:
        PreflightResult.from_dict({**blocked_payload, "status": "READY"})
    assert exc_status.value.field == "status"

    with pytest.raises(PreflightValidationError) as exc_exec:
        PreflightResult.from_dict({**blocked_payload, "can_execute": True})
    assert exc_exec.value.field == "can_execute"

    degraded_payload = PreflightResult(evaluated_at=T0, capabilities=(ready_cap, degraded_cap)).to_dict()
    with pytest.raises(PreflightValidationError):
        PreflightResult.from_json(json.dumps({**degraded_payload, "status": "READY"}))
    with pytest.raises(PreflightValidationError):
        PreflightResult.from_json(json.dumps({**degraded_payload, "can_execute": False}))

    ready_payload = PreflightResult(evaluated_at=T0, capabilities=(ready_cap,)).to_dict()
    with pytest.raises(PreflightValidationError):
        PreflightResult.from_dict({**ready_payload, "status": "BLOCKED"})


def test_deserialization_rejects_malformed_json_unknown_keys_and_invalid_envelopes() -> None:
    cap = _cap("host.os")
    res = PreflightResult(evaluated_at=T0, capabilities=(cap,))

    # Unknown keys rejected (prevents arbitrary host environment dumps)
    with pytest.raises(PreflightValidationError) as exc_extra_cap:
        CapabilityRecord.from_dict({**cap.to_dict(), "env_dump": {"SECRET": "x"}})
    assert exc_extra_cap.value.field == "env_dump"

    with pytest.raises(PreflightValidationError) as exc_extra_res:
        PreflightResult.from_dict({**res.to_dict(), "host_env": {}})
    assert exc_extra_res.value.field == "host_env"

    # Missing required fields or explicit null on non-nullable fields
    cap_dict = cap.to_dict()
    del cap_dict["message"]
    with pytest.raises(PreflightValidationError) as exc_missing:
        CapabilityRecord.from_dict(cap_dict)
    assert exc_missing.value.field == "message"

    for nullable_key in ("summary", "status", "can_execute"):
        with pytest.raises(PreflightValidationError):
            PreflightResult.from_dict({**res.to_dict(), nullable_key: None})

    # Malformed JSON, NaN constants, duplicate JSON keys, non-object roots, oversized payloads
    for bad_json in (
        "",
        "   ",
        "{",
        "[]",
        '"just-a-string"',
        '{"id":"host.os","name":"A","state":"AVAILABLE","required":true,"message":"ok","expected":NaN}',
        '{"id":"host.os","id":"dup","name":"A","state":"AVAILABLE","required":true,"message":"ok"}',
    ):
        with pytest.raises(PreflightValidationError):
            CapabilityRecord.from_json(bad_json)
        with pytest.raises(PreflightValidationError):
            PreflightResult.from_json(bad_json)

    with pytest.raises(PreflightValidationError):
        PreflightResult.from_json("{" + '"a":1,' * 60000 + '"b":2}')

    with pytest.raises(PreflightValidationError):
        PreflightResult.from_dict("not-a-dict")  # type: ignore[arg-type]

    with pytest.raises(PreflightValidationError):
        PreflightResult.from_dict(
            {"evaluated_at": "2026-12-06T12:00:00Z", "capabilities": "host.os"}
        )

    with pytest.raises(PreflightValidationError) as exc_nested_err:
        PreflightResult.from_dict(
            {
                "evaluated_at": "2026-12-06T12:00:00Z",
                "capabilities": [{**cap.to_dict(), "state": "INVALID"}],
            }
        )
    assert exc_nested_err.value.field == "capabilities[0].state"


def test_preflight_package_performs_no_host_detection_or_subprocess_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid(*args: object, **kwargs: object) -> object:
        raise AssertionError("UP-022 preflight model must not invoke subprocesses or host probes")

    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(subprocess, "Popen", _forbid)

    result = evaluate_preflight(
        (
            _cap("host.os", state=CapabilityState.UNKNOWN, required=True),
            _cap("windows.sandbox", state=CapabilityState.UNAVAILABLE, required=True),
        ),
        evaluated_at=T0,
    )
    assert result.status is PreflightStatus.BLOCKED
    assert result.can_execute is False
    import upgradeproof.preflight.errors as preflight_errors
    import upgradeproof.preflight.models as preflight_models

    for mod in (preflight_models, preflight_errors):
        for forbidden in ("winreg", "subprocess", "platform", "ctypes", "shutil", "os"):
            assert not hasattr(mod, forbidden)
