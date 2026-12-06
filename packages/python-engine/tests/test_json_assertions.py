"""Unit, security, boundary, and integration tests for the UP-017 JSON assertion adapter."""

from __future__ import annotations

import getpass
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from upgradeproof.assertions import (
    DEFAULT_MAX_JSON_BYTES,
    JSON_ASSERTION_TYPES,
    MAX_JSON_PATH_LENGTH,
    AssertionAdapter,
    IndexSegment,
    JsonAssertionAdapter,
    JsonInputError,
    JsonParseError,
    JsonPathError,
    JsonPathMatch,
    JsonSizeLimitError,
    PropertySegment,
    UnsupportedAssertionTypeError,
    WildcardSegment,
    evaluate_json_assertion,
    evaluate_json_path,
    json_values_equal,
    load_confined_json_file,
    parse_json_path,
    parse_strict_json_bytes,
    parse_strict_json_text,
)
from upgradeproof.contracts import AssertionType, load_contract_json
from upgradeproof.domain import (
    AssertionResult,
    AssertionStatus,
    DomainValidationError,
    ExecutionMode,
    RunLifecycleStatus,
    RunSummary,
    TestRun,
    TestVerdict,
)
from upgradeproof.planning import (
    PlannedAssertion,
    PlanPhaseName,
    RunStateMachine,
    build_execution_plan,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_DIR = REPO_ROOT / "packages" / "contracts"


def _planned(
    assertion_id: str,
    assertion_type: AssertionType,
    *,
    required: bool = True,
    params: dict[str, Any],
) -> PlannedAssertion:
    return PlannedAssertion(
        id=assertion_id,
        type=assertion_type,
        required=required,
        depends_on_phases=(PlanPhaseName.INSTALL_TARGET, PlanPhaseName.VERIFY_POST_UPGRADE),
        referenced_paths=(),
        params=MappingProxyType(params),
    )


def _write_json(path: Path, payload: Any) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    path.write_bytes(raw)
    return raw


def _assert_no_host_leak(
    result: AssertionResult,
    *,
    staging_root: Path,
    extra_forbidden: tuple[str, ...] = (),
) -> None:
    serialized = result.to_json()
    forbidden = [
        str(staging_root),
        str(staging_root.resolve()) if staging_root.exists() else "",
        str(staging_root.parent),
        *extra_forbidden,
    ]
    user = getpass.getuser()
    if user and len(user) >= 4 and user in str(staging_root):
        forbidden.append(user)

    for marker in forbidden:
        if marker:
            assert marker not in result.message, f"leaked {marker!r} in message: {result.message!r}"
            assert marker not in serialized, f"leaked {marker!r} in serialized JSON: {serialized!r}"


# ---------------------------------------------------------------------------
# Standalone JSONPath parsing & resolution
# ---------------------------------------------------------------------------


def test_parse_json_path_valid_and_invalid_grammar() -> None:
    root = parse_json_path("$")
    assert root.raw == "$"
    assert root.segments == ()

    complex_path = parse_json_path("$.records[0].sub-items_2[*].title")
    assert complex_path.segments == (
        PropertySegment("records"),
        IndexSegment(0),
        PropertySegment("sub-items_2"),
        WildcardSegment(),
        PropertySegment("title"),
    )

    boundary_path = "$" + ".a" * 127
    assert len(boundary_path) == 255
    assert len(parse_json_path(boundary_path).segments) == 127

    for bad in (
        "",
        "records",
        ".records",
        "$.",
        "$..records",
        "$.*",
        "$[-1]",
        "$['records']",
        '$["records"]',
        "$[?(@.id==1)]",
        "$.a b",
        "$.a.b ",
        "$" + ".a" * 128,  # 257 chars > MAX_JSON_PATH_LENGTH (256)
    ):
        with pytest.raises(JsonPathError):
            parse_json_path(bad)

    with pytest.raises(JsonPathError):
        parse_json_path(123)  # type: ignore[arg-type]


def test_basic_json_path_resolution_variants() -> None:
    doc = {
        "schema_version": 2,
        "preferences": {"theme": "dark", "deleted_at": None},
        "records": [
            {"id": "rec_1", "tags": ["alpha", "beta"]},
            {"id": "rec_2", "tags": []},
        ],
        "scalar": "hello",
        "empty_list": [],
        "null_node": None,
    }

    assert evaluate_json_path(doc, "$") == (JsonPathMatch("$", doc),)
    assert evaluate_json_path(doc, "$.preferences.theme") == (
        JsonPathMatch("$.preferences.theme", "dark"),
    )
    assert evaluate_json_path(doc, "$.preferences.deleted_at") == (
        JsonPathMatch("$.preferences.deleted_at", None),
    )
    assert evaluate_json_path(doc, "$.records[1].id") == (
        JsonPathMatch("$.records[1].id", "rec_2"),
    )
    assert evaluate_json_path(doc, "$.records[*].id") == (
        JsonPathMatch("$.records[0].id", "rec_1"),
        JsonPathMatch("$.records[1].id", "rec_2"),
    )
    assert evaluate_json_path(doc, "$.records[*].tags[*]") == (
        JsonPathMatch("$.records[0].tags[0]", "alpha"),
        JsonPathMatch("$.records[0].tags[1]", "beta"),
    )

    # Missing property / out-of-bounds index / empty wildcard -> no match.
    assert evaluate_json_path(doc, "$.missing") == ()
    assert evaluate_json_path(doc, "$.preferences.missing.nested") == ()
    assert evaluate_json_path(doc, "$.records[99]") == ()
    assert evaluate_json_path(doc, "$.empty_list[*]") == ()

    # Traversal through incompatible container types -> no match.
    assert evaluate_json_path(doc, "$.scalar.prop") == ()
    assert evaluate_json_path(doc, "$.scalar[0]") == ()
    assert evaluate_json_path(doc, "$.scalar[*]") == ()
    assert evaluate_json_path(doc, "$.preferences[0]") == ()
    assert evaluate_json_path(doc, "$.preferences[*]") == ()
    assert evaluate_json_path(doc, "$.records.id") == ()
    assert evaluate_json_path(doc, "$.null_node.prop") == ()
    assert evaluate_json_path(doc, "$.null_node[*]") == ()

    # Root document as array or scalar.
    assert evaluate_json_path([10, 20], "$") == (JsonPathMatch("$", [10, 20]),)
    assert evaluate_json_path([10, 20], "$[1]") == (JsonPathMatch("$[1]", 20),)
    assert evaluate_json_path([10, 20], "$[*]") == (
        JsonPathMatch("$[0]", 10),
        JsonPathMatch("$[1]", 20),
    )
    for scalar in ("text", 42, 3.5, True, False, None):
        assert evaluate_json_path(scalar, "$") == (JsonPathMatch("$", scalar),)
        assert evaluate_json_path(scalar, "$.x") == ()
        assert evaluate_json_path(scalar, "$[0]") == ()
        assert evaluate_json_path(scalar, "$[*]") == ()


# ---------------------------------------------------------------------------
# Strict JSON parsing & deep JSON equality
# ---------------------------------------------------------------------------


def test_strict_json_parsing_rules() -> None:
    parsed = parse_strict_json_bytes(
        '{"name":"Café 🚀","nested":{"arr":[1,2.5,true,false,null]}}'.encode("utf-8")
    )
    assert parsed["name"] == "Café 🚀"
    assert parsed["nested"]["arr"] == [1, 2.5, True, False, None]

    # Invalid UTF-8.
    with pytest.raises(JsonParseError) as exc_utf8:
        parse_strict_json_bytes(b'{"k": "\xff\xfe"}')
    assert exc_utf8.value.error_type == "InvalidUtf8"

    # UTF-8 BOM is rejected under strict RFC 8259 JSON decoding.
    with pytest.raises(JsonParseError) as exc_bom:
        parse_strict_json_bytes(b"\xef\xbb\xbf{}")
    assert exc_bom.value.error_type == "JsonDecodeError"

    # Empty / whitespace / malformed JSON.
    for raw in ("", "   \n\t", "{bad", '{"a": [1, 2,]}', "{'a': 1}", '{"a": 1} trailing'):
        with pytest.raises(JsonParseError) as exc_mal:
            parse_strict_json_text(raw)
        assert exc_mal.value.error_type == "JsonDecodeError"

    # Non-standard constants & non-finite float overflow.
    for raw in ("NaN", "Infinity", "-Infinity", '{"x": NaN}', "[1, Infinity]"):
        with pytest.raises(JsonParseError) as exc_const:
            parse_strict_json_text(raw)
        assert exc_const.value.error_type == "InvalidJsonConstant"

    for raw in ("1e1000", "-1e1000", '{"v": 1e500}'):
        with pytest.raises(JsonParseError) as exc_inf:
            parse_strict_json_text(raw)
        assert exc_inf.value.error_type == "NonFiniteJsonNumber"

    # Duplicate keys at top-level, nested, inside arrays, and via \uXXXX escapes.
    for raw in (
        '{"a": 1, "a": 2}',
        '{"outer": {"k": 1, "k": 1}}',
        '[{"x": true, "x": false}]',
        '{"a": 1, "\\u0061": 2}',
    ):
        with pytest.raises(JsonParseError) as exc_dup:
            parse_strict_json_text(raw)
        assert exc_dup.value.error_type == "DuplicateJsonKey"

    # Excessive integer digits & excessive nesting depth are caught cleanly.
    with pytest.raises(JsonParseError) as exc_bigint:
        parse_strict_json_text("9" * 5000)
    assert exc_bigint.value.error_type == "JsonValueError"

    # Duplicate key with control chars / long name is sanitized and bounded.
    bad_key = "a\n\t" + ("x" * 200)
    encoded_key = json.dumps(bad_key)
    with pytest.raises(JsonParseError) as exc_ctrl_dup:
        parse_strict_json_text("{" + f"{encoded_key}: 1, {encoded_key}: 2" + "}")
    assert exc_ctrl_dup.value.error_type == "DuplicateJsonKey"
    assert "\n" not in exc_ctrl_dup.value.reason
    assert "\t" not in exc_ctrl_dup.value.reason

    deep_json = ("[" * 5000) + "1" + ("]" * 5000)
    with pytest.raises(JsonParseError) as exc_depth:
        parse_strict_json_text(deep_json)
    assert exc_depth.value.error_type == "JsonDepthExceeded"


def test_deep_json_equality_semantics() -> None:
    assert json_values_equal({"a": 1, "b": [2, 3]}, {"b": [2, 3], "a": 1}) is True
    assert json_values_equal([1, 2], [2, 1]) is False
    assert json_values_equal([1, 2], [1, 2, 3]) is False
    assert json_values_equal(None, None) is True
    assert json_values_equal(None, False) is False
    assert json_values_equal("1", 1) is False

    # Boolean vs number isolation.
    assert json_values_equal(True, 1) is False
    assert json_values_equal(1, True) is False
    assert json_values_equal(True, 1.0) is False
    assert json_values_equal(False, 0) is False
    assert json_values_equal(0, False) is False
    assert json_values_equal(False, 0.0) is False
    assert json_values_equal(True, True) is True
    assert json_values_equal(False, False) is True

    # Deeply nested JSON structures compare iteratively without RecursionError.
    deep_a: Any = 1
    deep_b: Any = 1.0
    for _ in range(1500):
        deep_a = [deep_a]
        deep_b = [deep_b]
    assert json_values_equal(deep_a, deep_b) is True

    # Documented int vs float mathematical equality with exact integer precision.
    assert json_values_equal(1, 1.0) is True
    assert json_values_equal(0, -0.0) is True
    assert json_values_equal(42.0, 42) is True
    assert json_values_equal(1, 1.5) is False
    assert json_values_equal(9007199254740993, 9007199254740992.0) is False
    assert json_values_equal(10**400, 1.0) is False


# ---------------------------------------------------------------------------
# JSON_PATH_EXISTS
# ---------------------------------------------------------------------------


def test_json_path_exists_cases(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    _write_json(
        staging / "state" / "after.json",
        {
            "preferences": {"default_sort": "updated_at", "deleted_at": None},
            "records": [
                {"id": "rec_1", "note": "first"},
                {"id": "rec_2", "note": None},
            ],
            "empty": [],
            "obj": {"a": 1},
        },
    )
    _write_json(staging / "state" / "root_null.json", None)

    # Existing property -> PASS.
    res_hit = evaluate_json_assertion(
        _planned(
            "chk-exists-hit",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "state/after.json", "json_path": "$.preferences.default_sort"},
        ),
        staging,
        "run_exists",
    )
    assert res_hit.status is AssertionStatus.PASS
    assert res_hit.observed["match_count"] == 1

    # Missing property -> FAIL.
    res_miss = evaluate_json_assertion(
        _planned(
            "chk-exists-miss",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "state/after.json", "json_path": "$.preferences.missing"},
        ),
        staging,
        "run_exists",
    )
    assert res_miss.status is AssertionStatus.FAIL
    assert res_miss.observed["match_count"] == 0

    # Explicit null property & root null -> PASS.
    res_null_prop = evaluate_json_assertion(
        _planned(
            "chk-exists-null",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "state/after.json", "json_path": "$.preferences.deleted_at"},
        ),
        staging,
        "run_exists",
    )
    assert res_null_prop.status is AssertionStatus.PASS

    res_root_null = evaluate_json_assertion(
        _planned(
            "chk-exists-root-null",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "state/root_null.json", "json_path": "$"},
        ),
        staging,
        "run_exists",
    )
    assert res_root_null.status is AssertionStatus.PASS

    # Wildcard with one match, multiple matches (including null), and zero matches.
    _write_json(
        staging / "state" / "partial.json",
        {"items": [{"only_first": "yes"}, {"other": 1}, {"other": 2}]},
    )
    res_wc_one = evaluate_json_assertion(
        _planned(
            "chk-wc-one",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "state/partial.json", "json_path": "$.items[*].only_first"},
        ),
        staging,
        "run_exists",
    )
    assert res_wc_one.status is AssertionStatus.PASS
    assert res_wc_one.observed["match_count"] == 1

    res_wc_many = evaluate_json_assertion(
        _planned(
            "chk-wc-many",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "state/after.json", "json_path": "$.records[*].note"},
        ),
        staging,
        "run_exists",
    )
    assert res_wc_many.status is AssertionStatus.PASS
    assert res_wc_many.observed["match_count"] == 2

    for path_no_match in ("$.empty[*]", "$.records[*].absent", "$.obj[*]"):
        res_wc_none = evaluate_json_assertion(
            _planned(
                "chk-wc-none",
                AssertionType.JSON_PATH_EXISTS,
                params={"input": "state/after.json", "json_path": path_no_match},
            ),
            staging,
            "run_exists",
        )
        assert res_wc_none.status is AssertionStatus.FAIL
        assert res_wc_none.observed["match_count"] == 0


# ---------------------------------------------------------------------------
# JSON_PATH_EQUALS
# ---------------------------------------------------------------------------


def test_json_path_equals_scalars_nested_ordering_and_wildcards(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    _write_json(
        staging / "state" / "data.json",
        {
            "title": "Sample Notes 🚀",
            "version": 2,
            "ratio": 2.0,
            "zero_float": -0.0,
            "enabled": True,
            "disabled": False,
            "deleted_at": None,
            "nested": {"b": [1, {"x": "ok", "y": None}], "a": "alpha"},
            "all_same": [{"status": "ok"}, {"status": "ok"}],
            "mixed": [{"status": "ok"}, {"status": "broken"}],
            "empty": [],
        },
    )

    # Matching scalar types & nested key-order-insensitive objects.
    passing_cases: list[tuple[str, Any]] = [
        ("$.title", "Sample Notes 🚀"),
        ("$.version", 2),
        ("$.version", 2.0),  # int vs float mathematical equality
        ("$.ratio", 2),
        ("$.zero_float", 0),
        ("$.enabled", True),
        ("$.disabled", False),
        ("$.deleted_at", None),
        ("$.nested", {"a": "alpha", "b": [1, {"y": None, "x": "ok"}]}),
        ("$.all_same[*].status", "ok"),
    ]
    for idx, (jpath, expected) in enumerate(passing_cases):
        res = evaluate_json_assertion(
            _planned(
                f"chk-eq-pass-{idx}",
                AssertionType.JSON_PATH_EQUALS,
                params={"input": "state/data.json", "json_path": jpath, "expected": expected},
            ),
            staging,
            "run_eq",
        )
        assert res.status is AssertionStatus.PASS, f"{jpath} failed: {res.message}"

    # Mismatches: scalar mismatch, array ordering, boolean vs int/float, partial wildcard fail, no match.
    failing_cases: list[tuple[str, Any]] = [
        ("$.title", "Other"),
        ("$.version", True),  # boolean must not match integer
        ("$.enabled", 1),  # boolean must not match integer
        ("$.enabled", 1.0),
        ("$.disabled", 0),
        ("$.disabled", 0.0),
        ("$.deleted_at", False),
        ("$.nested.b", [{"x": "ok", "y": None}, 1]),  # array order matters
        ("$.mixed[*].status", "ok"),  # one wildcard element differs
        ("$.empty[*]", "ok"),  # zero matches
        ("$.missing", None),  # missing property does not equal null
    ]
    for idx, (jpath, expected) in enumerate(failing_cases):
        res = evaluate_json_assertion(
            _planned(
                f"chk-eq-fail-{idx}",
                AssertionType.JSON_PATH_EQUALS,
                params={"input": "state/data.json", "json_path": jpath, "expected": expected},
            ),
            staging,
            "run_eq",
        )
        assert res.status is AssertionStatus.FAIL, f"{jpath} unexpectedly passed: {res.message}"


# ---------------------------------------------------------------------------
# JSON_ARRAY_COUNT_EQUALS
# ---------------------------------------------------------------------------


def test_json_array_count_equals_cases(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    _write_json(
        staging / "state" / "arrays.json",
        {
            "empty": [],
            "records": [{"id": 1}, {"id": 2}, {"id": 3}],
            "obj": {"a": 1},
            "text": "abc",
            "num": 3,
            "flag": True,
            "null_val": None,
            "groups_ok": [{"items": [1, 2]}, {"items": [3, 4]}],
            "groups_bad_count": [{"items": [1, 2]}, {"items": [3]}],
            "groups_non_array": [{"items": [1, 2]}, {"items": "not-array"}],
        },
    )

    assert (
        evaluate_json_assertion(
            _planned(
                "chk-cnt-0",
                AssertionType.JSON_ARRAY_COUNT_EQUALS,
                params={"input": "state/arrays.json", "json_path": "$.empty", "expected_count": 0},
            ),
            staging,
            "run_cnt",
        ).status
        is AssertionStatus.PASS
    )
    assert (
        evaluate_json_assertion(
            _planned(
                "chk-cnt-3",
                AssertionType.JSON_ARRAY_COUNT_EQUALS,
                params={"input": "state/arrays.json", "json_path": "$.records", "expected_count": 3},
            ),
            staging,
            "run_cnt",
        ).status
        is AssertionStatus.PASS
    )
    assert (
        evaluate_json_assertion(
            _planned(
                "chk-cnt-wc-ok",
                AssertionType.JSON_ARRAY_COUNT_EQUALS,
                params={
                    "input": "state/arrays.json",
                    "json_path": "$.groups_ok[*].items",
                    "expected_count": 2,
                },
            ),
            staging,
            "run_cnt",
        ).status
        is AssertionStatus.PASS
    )

    # Incorrect count, non-array targets, mixed wildcard failure, missing target -> FAIL.
    for idx, (jpath, count) in enumerate(
        [
            ("$.records", 2),
            ("$.obj", 1),
            ("$.text", 3),
            ("$.num", 3),
            ("$.flag", 1),
            ("$.null_val", 0),
            ("$.groups_bad_count[*].items", 2),
            ("$.groups_non_array[*].items", 2),
            ("$.missing", 0),
            ("$.empty[*]", 0),
        ]
    ):
        res = evaluate_json_assertion(
            _planned(
                f"chk-cnt-fail-{idx}",
                AssertionType.JSON_ARRAY_COUNT_EQUALS,
                params={"input": "state/arrays.json", "json_path": jpath, "expected_count": count},
            ),
            staging,
            "run_cnt",
        )
        assert res.status is AssertionStatus.FAIL, f"{jpath} unexpectedly gave {res.status}"

    # Invalid expected_count (negative, bool, float, string, None, missing) -> ERROR.
    for idx, bad_count in enumerate([-1, True, False, 2.0, "2", None]):
        res = evaluate_json_assertion(
            _planned(
                f"chk-cnt-bad-{idx}",
                AssertionType.JSON_ARRAY_COUNT_EQUALS,
                params={
                    "input": "state/arrays.json",
                    "json_path": "$.records",
                    "expected_count": bad_count,
                },
            ),
            staging,
            "run_cnt",
        )
        assert res.status is AssertionStatus.ERROR
        assert res.observed == {"error": True, "error_type": "InvalidParameter"}


# ---------------------------------------------------------------------------
# Parsing errors, resource limits & bounded reading
# ---------------------------------------------------------------------------


def test_file_parsing_errors_return_structured_error_without_host_paths(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()

    bad_files: list[tuple[str, bytes, str]] = [
        ("bad_utf8.json", b'{"k": "\xff\xfe"}', "InvalidUtf8"),
        ("malformed.json", b'{"a": [1, 2,]}', "JsonDecodeError"),
        ("empty.json", b"", "JsonDecodeError"),
        ("whitespace.json", b"   \n\t ", "JsonDecodeError"),
        ("bom.json", b"\xef\xbb\xbf{}", "JsonDecodeError"),
        ("nan.json", b'{"v": NaN}', "InvalidJsonConstant"),
        ("inf.json", b'{"v": Infinity}', "InvalidJsonConstant"),
        ("neg_inf.json", b'{"v": -Infinity}', "InvalidJsonConstant"),
        ("overflow.json", b'{"v": 1e1000}', "NonFiniteJsonNumber"),
        ("dup_top.json", b'{"a": 1, "a": 2}', "DuplicateJsonKey"),
        ("dup_nested.json", b'{"outer": {"x": 1, "x": 2}}', "DuplicateJsonKey"),
        ("dup_escape.json", b'{"a": 1, "\\u0061": 2}', "DuplicateJsonKey"),
    ]

    for name, raw_bytes, expected_err_type in bad_files:
        (staging / name).write_bytes(raw_bytes)
        for assertion_type, extra in (
            (AssertionType.JSON_PATH_EXISTS, {}),
            (AssertionType.JSON_PATH_EQUALS, {"expected": 1}),
            (AssertionType.JSON_ARRAY_COUNT_EQUALS, {"expected_count": 1}),
        ):
            res = evaluate_json_assertion(
                _planned(
                    f"chk-err-{name}",
                    assertion_type,
                    params={"input": name, "json_path": "$", **extra},
                ),
                staging,
                "run_parse_err",
            )
            assert res.status is AssertionStatus.ERROR
            assert res.observed == {"error": True, "error_type": expected_err_type}
            assert AssertionResult.from_json(res.to_json()) == res
            _assert_no_host_leak(res, staging_root=staging)


def test_size_limit_exact_boundary_over_limit_and_bounded_chunk_reading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()

    exact_payload = b'{"items":[1,2,3,4,5]}'
    exact_file = staging / "exact.json"
    exact_file.write_bytes(exact_payload)

    over_payload = b'{"items":[1,2,3,4,5,6]}'
    over_file = staging / "over.json"
    over_file.write_bytes(over_payload)

    adapter = JsonAssertionAdapter(max_json_bytes=len(exact_payload), read_chunk_size=8)
    assert adapter.max_json_bytes == len(exact_payload)
    assert adapter.read_chunk_size == 8

    # Exactly at configured limit -> PASS.
    res_exact = adapter.evaluate(
        _planned(
            "chk-limit-exact",
            AssertionType.JSON_ARRAY_COUNT_EQUALS,
            params={"input": "exact.json", "json_path": "$.items", "expected_count": 5},
        ),
        staging,
        "run_limit",
    )
    assert res_exact.status is AssertionStatus.PASS

    # 1 byte over configured limit -> BLOCKED (rejected at lstat before opening).
    res_over = adapter.evaluate(
        _planned(
            "chk-limit-over",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "over.json", "json_path": "$.items"},
        ),
        staging,
        "run_limit",
    )
    assert res_over.status is AssertionStatus.BLOCKED
    assert res_over.observed["blocked"] is True
    assert res_over.observed["reason_code"] == "JSON_SIZE_LIMIT_EXCEEDED"
    assert res_over.observed["max_bytes"] == len(exact_payload)
    assert res_over.observed["observed_bytes"] == len(over_payload)
    _assert_no_host_leak(res_over, staging_root=staging)

    # Verify bounded chunked reading (never read(-1) and aborts if stream exceeds limit
    # even when st_size is bypassed/spoofed).
    big_valid = staging / "big_valid.json"
    big_payload = json.dumps({"records": [{"i": i} for i in range(40)]}).encode("utf-8")
    big_valid.write_bytes(big_payload)

    chunk_sizes_requested: list[int] = []
    real_path_open = Path.open

    class CountingStream:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def fileno(self) -> int:
            return self._inner.fileno()

        def read(self, size: int = -1) -> bytes:
            chunk_sizes_requested.append(size)
            assert size > 0, "must never perform an unbounded whole-file read()"
            assert size <= 64, "chunk read exceeded configured chunk size"
            return self._inner.read(size)

        def __enter__(self) -> CountingStream:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

    def wrapped_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        inner = real_path_open(self, mode, *args, **kwargs)
        if self.resolve() == big_valid.resolve() and mode == "rb":
            return CountingStream(inner)
        return inner

    monkeypatch.setattr(Path, "open", wrapped_open)

    chunked_adapter = JsonAssertionAdapter(max_json_bytes=len(big_payload), read_chunk_size=64)
    res_big = chunked_adapter.evaluate(
        _planned(
            "chk-big-pass",
            AssertionType.JSON_ARRAY_COUNT_EQUALS,
            params={"input": "big_valid.json", "json_path": "$.records", "expected_count": 40},
        ),
        staging,
        "run_chunk",
    )
    assert res_big.status is AssertionStatus.PASS
    assert len(chunk_sizes_requested) > 5

    # Now bypass st_size check and ensure streaming stops right at max_json_bytes + 1
    # without calling JSON parser.
    parse_called = False

    def spy_parse(*args: Any, **kwargs: Any) -> Any:
        nonlocal parse_called
        parse_called = True
        return {}

    import upgradeproof.assertions.json as json_mod

    monkeypatch.setattr(json_mod, "parse_strict_json_bytes", spy_parse)

    class SpoofedSmallStream:
        def __init__(self) -> None:
            self.calls: list[int] = []
            self._offset = 0
            self._total = b'{"a":"' + (b"x" * 500) + b'"}'

        def read(self, size: int = -1) -> bytes:
            self.calls.append(size)
            assert size > 0
            chunk = self._total[self._offset : self._offset + size]
            self._offset += len(chunk)
            return chunk

        def __enter__(self) -> SpoofedSmallStream:
            return self

        def __exit__(self, *args: Any) -> bool:
            return False

    # Create a tiny on-disk file so lstat.st_size <= 50 passes, then stream yields 500+ bytes.
    tiny = staging / "spoofed.json"
    tiny.write_bytes(b"{}")

    stream_spy = SpoofedSmallStream()

    def spoofed_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        if self.resolve() == tiny.resolve() and mode == "rb":
            return stream_spy
        return real_path_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", spoofed_open)

    small_limit_adapter = JsonAssertionAdapter(max_json_bytes=50, read_chunk_size=20)
    res_stream_limit = small_limit_adapter.evaluate(
        _planned(
            "chk-stream-limit",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "spoofed.json", "json_path": "$"},
        ),
        staging,
        "run_stream_limit",
    )
    assert res_stream_limit.status is AssertionStatus.BLOCKED
    assert res_stream_limit.observed["reason_code"] == "JSON_SIZE_LIMIT_EXCEEDED"
    assert res_stream_limit.observed["observed_bytes"] == 51
    assert stream_spy.calls == [20, 20, 11]  # Stopped immediately at byte 51!
    assert parse_called is False


def test_bounded_observed_diagnostics_for_large_documents(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()

    huge_records = [
        {"id": f"rec_{i:04d}", "body": "payload-" + ("Z" * 200)}
        for i in range(250)
    ]
    raw = _write_json(staging / "large_state.json", {"records": huge_records})
    assert len(raw) > 50_000

    res = evaluate_json_assertion(
        _planned(
            "chk-large-diag",
            AssertionType.JSON_PATH_EQUALS,
            params={
                "input": "large_state.json",
                "json_path": "$.records[*].id",
                "expected": "rec_0000",
            },
        ),
        staging,
        "run_diag",
    )
    assert res.status is AssertionStatus.FAIL
    assert res.observed["match_count"] == 250
    assert res.observed["mismatch_count"] == 249
    assert len(res.observed["previews"]) == 5
    assert res.observed["previews_truncated"] is True
    assert len(res.to_json()) < 2500  # Bounded diagnostic, never embeds the 50KB document
    assert len(res.message) <= 2048
    assert (staging / "large_state.json").read_bytes() == raw  # Never modifies input file


# ---------------------------------------------------------------------------
# Filesystem, security, errors, and host-path isolation
# ---------------------------------------------------------------------------


def test_missing_directory_regular_parent_and_special_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "dir_target").mkdir()
    (staging / "regular.json").write_text('{"ok": true}', encoding="utf-8")

    # Missing file, missing parent, regular file used as parent, directory target -> FAIL.
    for idx, rel in enumerate(
        (
            "missing.json",
            "missing_dir/after.json",
            "regular.json/child.json",
            "dir_target",
        )
    ):
        for assertion_type, extra in (
            (AssertionType.JSON_PATH_EXISTS, {}),
            (AssertionType.JSON_PATH_EQUALS, {"expected": True}),
            (AssertionType.JSON_ARRAY_COUNT_EQUALS, {"expected_count": 0}),
        ):
            res = evaluate_json_assertion(
                _planned(
                    f"chk-fs-{idx}",
                    assertion_type,
                    params={"input": rel, "json_path": "$", **extra},
                ),
                staging,
                "run_fs",
            )
            assert res.status is AssertionStatus.FAIL
            if rel == "dir_target":
                assert res.observed["exists"] is True
                assert res.observed["object_type"] == "directory"
            else:
                assert res.observed["exists"] is False
                assert res.observed["object_type"] is None
            _assert_no_host_leak(res, staging_root=staging)

    # Special filesystem object (FIFO or simulated FIFO on Windows) -> FAIL without blocking open().
    if hasattr(os, "mkfifo"):
        os.mkfifo(staging / "pipe.json")
    else:
        fake_fifo = staging / "pipe.json"
        fake_fifo.write_bytes(b"{}")
        real_lstat = os.lstat

        class FakeFifoStat:
            st_mode = stat.S_IFIFO | 0o600
            st_size = 0
            st_file_attributes = 0

        monkeypatch.setattr(
            os,
            "lstat",
            lambda p: FakeFifoStat() if Path(p).resolve() == fake_fifo.resolve() else real_lstat(p),
        )

    res_fifo = evaluate_json_assertion(
        _planned(
            "chk-fifo",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "pipe.json", "json_path": "$"},
        ),
        staging,
        "run_fifo",
    )
    assert res_fifo.status is AssertionStatus.FAIL
    assert res_fifo.observed["object_type"] == "fifo"


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "../outside.json",
        "sub/../../outside.json",
        "/etc/passwd",
        "\\Windows\\win.ini",
        "C:\\Windows\\win.ini",
        "\\\\server\\share\\secret.json",
        "\\\\?\\C:\\Windows\\win.ini",
        "state.json:Zone.Identifier",
        "CON.json",
        "AUX",
        "sub/trailing-dot.",
        "sub/trailing-space ",
    ],
)
def test_unsafe_paths_are_blocked_without_reading_outside(
    tmp_path: Path,
    unsafe_path: str,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"secret": 1}', encoding="utf-8")

    for assertion_type, extra in (
        (AssertionType.JSON_PATH_EXISTS, {}),
        (AssertionType.JSON_PATH_EQUALS, {"expected": 1}),
        (AssertionType.JSON_ARRAY_COUNT_EQUALS, {"expected_count": 1}),
    ):
        res = evaluate_json_assertion(
            _planned(
                "chk-unsafe",
                assertion_type,
                params={"input": unsafe_path, "json_path": "$.secret", **extra},
            ),
            staging,
            "run_sec",
        )
        assert res.status is AssertionStatus.BLOCKED
        assert res.observed["blocked"] is True
        assert AssertionResult.from_json(res.to_json()) == res
        _assert_no_host_leak(res, staging_root=staging)


def test_absolute_host_path_and_invalid_json_path_do_not_leak(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside_secret" / "secret.json"
    outside.parent.mkdir()
    outside.write_text('{"token":"top-secret"}', encoding="utf-8")

    res = evaluate_json_assertion(
        _planned(
            "chk-abs-host",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": str(outside), "json_path": "$.token"},
        ),
        staging,
        "run_sec",
    )
    assert res.status is AssertionStatus.BLOCKED
    assert res.expected["input"] == "<rejected-unsafe-path>"
    _assert_no_host_leak(
        res,
        staging_root=staging,
        extra_forbidden=(str(outside), str(outside.parent), "outside_secret"),
    )

    # Host path injected into json_path must never leak in ERROR results either.
    (staging / "ok.json").write_text("{}", encoding="utf-8")
    res_bad_jpath = evaluate_json_assertion(
        _planned(
            "chk-bad-jpath-leak",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "ok.json", "json_path": str(outside)},
        ),
        staging,
        "run_sec",
    )
    assert res_bad_jpath.status is AssertionStatus.ERROR
    _assert_no_host_leak(
        res_bad_jpath,
        staging_root=staging,
        extra_forbidden=(str(outside), str(outside.parent), "outside_secret"),
    )


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS junction test")
def test_windows_ntfs_junction_is_blocked_for_all_json_assertions(tmp_path: Path) -> None:
    import _winapi

    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.json"
    secret.write_text('{"items":[1,2]}', encoding="utf-8")

    junction = staging / "linked_dir"
    _winapi.CreateJunction(str(outside), str(junction))

    for assertion_type, extra in (
        (AssertionType.JSON_PATH_EXISTS, {}),
        (AssertionType.JSON_PATH_EQUALS, {"expected": [1, 2]}),
        (AssertionType.JSON_ARRAY_COUNT_EQUALS, {"expected_count": 2}),
    ):
        res_existing = evaluate_json_assertion(
            _planned(
                "chk-junc-hit",
                assertion_type,
                params={"input": "linked_dir/secret.json", "json_path": "$.items", **extra},
            ),
            staging,
            "run_junc",
        )
        assert res_existing.status is AssertionStatus.BLOCKED
        assert res_existing.observed["reason_code"] == "SYMLINK_OR_REPARSE_POINT"
        _assert_no_host_leak(res_existing, staging_root=staging)

        res_missing = evaluate_json_assertion(
            _planned(
                "chk-junc-miss",
                assertion_type,
                params={"input": "linked_dir/missing.json", "json_path": "$.items", **extra},
            ),
            staging,
            "run_junc",
        )
        assert res_missing.status is AssertionStatus.BLOCKED
        _assert_no_host_leak(res_missing, staging_root=staging)

    # Junction at staging root itself -> BLOCKED.
    junction_root = tmp_path / "junction_root"
    _winapi.CreateJunction(str(outside), str(junction_root))
    res_root = evaluate_json_assertion(
        _planned(
            "chk-junc-root",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "secret.json", "json_path": "$.items"},
        ),
        junction_root,
        "run_junc",
    )
    assert res_root.status is AssertionStatus.BLOCKED


def test_real_symlinks_and_dangling_symlinks_are_blocked_when_supported(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_file = outside / "secret.json"
    outside_file.write_text('{"items":[1]}', encoding="utf-8")

    live_link = staging / "live_link.json"
    dangling_link = staging / "dangling_link.json"
    try:
        live_link.symlink_to(outside_file)
        dangling_link.symlink_to(outside / "does_not_exist.json")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation requires elevated/developer privilege on this host: {exc}")

    for assertion_type, extra in (
        (AssertionType.JSON_PATH_EXISTS, {}),
        (AssertionType.JSON_PATH_EQUALS, {"expected": [1]}),
        (AssertionType.JSON_ARRAY_COUNT_EQUALS, {"expected_count": 1}),
    ):
        res_live = evaluate_json_assertion(
            _planned(
                "chk-sym-live",
                assertion_type,
                params={"input": "live_link.json", "json_path": "$.items", **extra},
            ),
            staging,
            "run_sym",
        )
        assert res_live.status is AssertionStatus.BLOCKED

        res_dangling = evaluate_json_assertion(
            _planned(
                "chk-sym-dangling",
                assertion_type,
                params={"input": "dangling_link.json", "json_path": "$.items", **extra},
            ),
            staging,
            "run_sym",
        )
        assert res_dangling.status is AssertionStatus.BLOCKED


def test_simulated_symlink_reparse_and_root_escape_are_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "StageRoot"
    staging.mkdir()
    sibling = tmp_path / "StageRoot_evil"
    sibling.mkdir()
    secret = sibling / "secret.json"
    secret.write_text('{"v": 1}', encoding="utf-8")
    legit_dir = staging / "sub"
    legit_dir.mkdir()
    legit_file = legit_dir / "item.json"
    legit_file.write_text('{"v": 2}', encoding="utf-8")

    real_lstat = os.lstat

    class FakeSymlinkStat:
        st_mode = stat.S_IFLNK | 0o777
        st_size = 0
        st_file_attributes = 0

    monkeypatch.setattr(
        os,
        "lstat",
        lambda p: FakeSymlinkStat() if Path(p) == legit_file else real_lstat(p),
    )
    for assertion_type, extra in (
        (AssertionType.JSON_PATH_EXISTS, {}),
        (AssertionType.JSON_PATH_EQUALS, {"expected": 2}),
        (AssertionType.JSON_ARRAY_COUNT_EQUALS, {"expected_count": 0}),
    ):
        res_sym = evaluate_json_assertion(
            _planned(
                "chk-sim-sym",
                assertion_type,
                params={"input": "sub/item.json", "json_path": "$.v", **extra},
            ),
            staging,
            "run_sim_sym",
        )
        assert res_sym.status is AssertionStatus.BLOCKED
        assert res_sym.observed["reason_code"] == "SYMLINK_OR_REPARSE_POINT"

    monkeypatch.setattr(os, "lstat", real_lstat)
    real_realpath = os.path.realpath
    monkeypatch.setattr(
        os.path,
        "realpath",
        lambda p, strict=False: str(secret)
        if Path(p) == legit_file
        else real_realpath(p, strict=strict),
    )
    res_escape = evaluate_json_assertion(
        _planned(
            "chk-sim-esc",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "sub/item.json", "json_path": "$.v"},
        ),
        staging,
        "run_sim_esc",
    )
    assert res_escape.status is AssertionStatus.BLOCKED
    assert res_escape.observed["reason_code"] == "ROOT_CONFINEMENT_VIOLATION"
    _assert_no_host_leak(res_escape, staging_root=staging, extra_forbidden=(str(sibling),))

    if os.name == "nt":
        class FakeReparseStat:
            st_mode = stat.S_IFREG | 0o644
            st_size = 8
            st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

        monkeypatch.setattr(os.path, "realpath", real_realpath)
        monkeypatch.setattr(
            os,
            "lstat",
            lambda p: FakeReparseStat() if Path(p) == legit_file else real_lstat(p),
        )
        res_reparse = evaluate_json_assertion(
            _planned(
                "chk-sim-reparse",
                AssertionType.JSON_PATH_EXISTS,
                params={"input": "sub/item.json", "json_path": "$.v"},
            ),
            staging,
            "run_sim_rep",
        )
        assert res_reparse.status is AssertionStatus.BLOCKED
        assert res_reparse.observed["reason_code"] == "SYMLINK_OR_REPARSE_POINT"


def test_staging_root_and_os_read_failures_return_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_root = tmp_path / "does_not_exist"
    file_root = tmp_path / "not_a_dir.txt"
    file_root.write_text("file", encoding="utf-8")

    for bad_root in (missing_root, file_root, "", "   ", str(tmp_path / "bad\x00root")):
        res = evaluate_json_assertion(
            _planned(
                "chk-bad-root",
                AssertionType.JSON_PATH_EXISTS,
                params={"input": "state/after.json", "json_path": "$"},
            ),
            bad_root,
            "run_bad_root",
        )
        assert res.status is AssertionStatus.ERROR
        assert res.observed["error"] is True
        _assert_no_host_leak(res, staging_root=tmp_path)

    # Real OS read failure (Windows range lock / POSIX chmod 0o000).
    staging = tmp_path / "staging"
    staging.mkdir()
    locked_json = staging / "locked.json"
    locked_json.write_text('{"ok": true}', encoding="utf-8")

    if os.name == "nt":
        import msvcrt

        with locked_json.open("r+b") as holder:
            msvcrt.locking(holder.fileno(), msvcrt.LK_NBLCK, 6)
            try:
                res_locked = evaluate_json_assertion(
                    _planned(
                        "chk-os-locked",
                        AssertionType.JSON_PATH_EQUALS,
                        params={"input": "locked.json", "json_path": "$.ok", "expected": True},
                    ),
                    staging,
                    "run_locked",
                )
            finally:
                msvcrt.locking(holder.fileno(), msvcrt.LK_UNLCK, 6)
        assert res_locked.status is AssertionStatus.ERROR
        assert res_locked.observed == {"error": True, "error_type": "PermissionError"}
        _assert_no_host_leak(res_locked, staging_root=staging)
    elif hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("chmod 0o000 does not restrict root reads")
    else:
        locked_json.chmod(0o000)
        try:
            res_chmod = evaluate_json_assertion(
                _planned(
                    "chk-os-chmod",
                    AssertionType.JSON_PATH_EQUALS,
                    params={"input": "locked.json", "json_path": "$.ok", "expected": True},
                ),
                staging,
                "run_chmod",
            )
        finally:
            locked_json.chmod(0o644)
        assert res_chmod.status is AssertionStatus.ERROR
        assert res_chmod.observed == {"error": True, "error_type": "PermissionError"}
        _assert_no_host_leak(res_chmod, staging_root=staging)

    # Mocked PermissionError with embedded host path must not leak.
    def failing_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "open", failing_open)
    res_mock_err = evaluate_json_assertion(
        _planned(
            "chk-open-perm",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "locked.json", "json_path": "$.ok"},
        ),
        staging,
        "run_perm",
    )
    assert res_mock_err.status is AssertionStatus.ERROR
    assert res_mock_err.observed == {"error": True, "error_type": "PermissionError"}
    _assert_no_host_leak(res_mock_err, staging_root=staging)

    # PermissionError during lstat on target JSON file -> ERROR without host path.
    monkeypatch.undo()
    real_lstat = os.lstat

    def failing_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == locked_json.resolve():
            raise PermissionError(13, "Permission denied", str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", failing_lstat)
    res_lstat_err = evaluate_json_assertion(
        _planned(
            "chk-lstat-err",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "locked.json", "json_path": "$.ok"},
        ),
        staging,
        "run_lstat_err",
    )
    assert res_lstat_err.status is AssertionStatus.ERROR
    assert res_lstat_err.observed == {"error": True, "error_type": "PermissionError"}
    _assert_no_host_leak(res_lstat_err, staging_root=staging)


def test_malformed_parameters_return_error(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "data.json").write_text('{"a": [1]}', encoding="utf-8")

    bad_assertions = [
        _planned("chk-missing-input", AssertionType.JSON_PATH_EXISTS, params={"json_path": "$"}),
        _planned("chk-int-input", AssertionType.JSON_PATH_EXISTS, params={"input": 42, "json_path": "$"}),
        _planned("chk-missing-jp", AssertionType.JSON_PATH_EXISTS, params={"input": "data.json"}),
        _planned(
            "chk-int-jp",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "data.json", "json_path": 99},
        ),
        _planned(
            "chk-bad-jp",
            AssertionType.JSON_PATH_EXISTS,
            params={"input": "data.json", "json_path": "$['a']"},
        ),
        _planned(
            "chk-missing-exp",
            AssertionType.JSON_PATH_EQUALS,
            params={"input": "data.json", "json_path": "$.a"},
        ),
        _planned(
            "chk-nan-exp",
            AssertionType.JSON_PATH_EQUALS,
            params={"input": "data.json", "json_path": "$.a", "expected": float("nan")},
        ),
        _planned(
            "chk-missing-cnt",
            AssertionType.JSON_ARRAY_COUNT_EQUALS,
            params={"input": "data.json", "json_path": "$.a"},
        ),
        _planned(
            "chk-bool-cnt",
            AssertionType.JSON_ARRAY_COUNT_EQUALS,
            params={"input": "data.json", "json_path": "$.a", "expected_count": True},
        ),
        _planned(
            "chk-neg-cnt",
            AssertionType.JSON_ARRAY_COUNT_EQUALS,
            params={"input": "data.json", "json_path": "$.a", "expected_count": -1},
        ),
    ]
    for bad in bad_assertions:
        res = evaluate_json_assertion(bad, staging, "run_bad_params")
        assert res.status is AssertionStatus.ERROR
        assert res.observed["error"] is True
        assert AssertionResult.from_json(res.to_json()) == res
        _assert_no_host_leak(res, staging_root=staging)


# ---------------------------------------------------------------------------
# Protocol conformance, unsupported types, determinism & integration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unsupported_type",
    [
        AssertionType.FILE_EXISTS,
        AssertionType.FILE_NOT_EXISTS,
        AssertionType.FILE_SHA256_EQUALS,
        AssertionType.FILE_SIZE_WITHIN,
        AssertionType.JSON_RECORD_SET_PRESERVED,
        AssertionType.JSON_FIELD_TRANSFORMED,
        AssertionType.COMMAND_EXIT_CODE,
        AssertionType.PROCESS_LAUNCHES,
    ],
)
def test_unsupported_assertion_types_are_explicitly_rejected(
    tmp_path: Path,
    unsupported_type: AssertionType,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    adapter = JsonAssertionAdapter()
    assert isinstance(adapter, AssertionAdapter)
    assert adapter.supports(unsupported_type) is False

    assertion = _planned("chk-other", unsupported_type, params={"input": "state/after.json"})
    with pytest.raises(UnsupportedAssertionTypeError) as exc_info:
        adapter.evaluate(assertion, staging, "run_unsupported")
    assert unsupported_type.value in str(exc_info.value)


def test_deterministic_ids_loader_separation_and_adapter_validation(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    _write_json(staging / "state.json", {"ok": True})

    loaded = load_confined_json_file(staging, "state.json")
    assert loaded.relative_path == "state.json"
    assert loaded.document == {"ok": True}

    max_run = "r" * 64
    max_assertion = "a" * 64
    a1 = _planned(
        max_assertion,
        AssertionType.JSON_PATH_EXISTS,
        required=False,
        params={"input": "state.json", "json_path": "$.ok"},
    )
    res_1 = evaluate_json_assertion(a1, staging, max_run)
    res_2 = evaluate_json_assertion(a1, staging, max_run)
    res_other_run = evaluate_json_assertion(a1, staging, "r2" * 32)
    res_other_assertion = evaluate_json_assertion(
        _planned(
            "b" * 64,
            AssertionType.JSON_PATH_EXISTS,
            required=True,
            params={"input": "state.json", "json_path": "$.ok"},
        ),
        staging,
        max_run,
    )

    assert res_1 == res_2
    assert len(res_1.id) <= 64
    assert res_1.required is False
    assert res_other_assertion.required is True
    assert res_1.id != res_other_run.id
    assert res_1.id != res_other_assertion.id
    assert res_1.evidence_ids == ()
    assert AssertionResult.from_json(res_1.to_json()) == res_1

    with pytest.raises(DomainValidationError):
        JsonAssertionAdapter(max_json_bytes=0)
    with pytest.raises(DomainValidationError):
        JsonAssertionAdapter(max_json_bytes=True)
    with pytest.raises(DomainValidationError):
        JsonAssertionAdapter(read_chunk_size=0)
    with pytest.raises(TypeError):
        evaluate_json_assertion("not-a-planned-assertion", staging, "run_01")  # type: ignore[arg-type]
    with pytest.raises(DomainValidationError):
        evaluate_json_assertion(a1, staging, "../bad_run_id")

    # Verify default constant is conservative and documented (>0, 4 MiB).
    assert DEFAULT_MAX_JSON_BYTES == 4_194_304
    assert MAX_JSON_PATH_LENGTH == 256
    assert isinstance(JsonInputError("io fail"), Exception)
    assert isinstance(JsonSizeLimitError(observed_bytes=2, max_bytes=1), Exception)

    # Root array, root scalar, str staging_root, and array count truncation (>16 matches).
    _write_json(staging / "root_array.json", [10, 20, 30])
    _write_json(staging / "root_scalar.json", "hello")
    assert (
        evaluate_json_assertion(
            _planned(
                "chk-root-arr",
                AssertionType.JSON_ARRAY_COUNT_EQUALS,
                params={"input": "root_array.json", "json_path": "$", "expected_count": 3},
            ),
            str(staging),
            "run.str.root",
        ).status
        is AssertionStatus.PASS
    )
    assert (
        evaluate_json_assertion(
            _planned(
                "chk-root-scalar",
                AssertionType.JSON_PATH_EQUALS,
                params={"input": "root_scalar.json", "json_path": "$", "expected": "hello"},
            ),
            str(staging),
            "run.str.root",
        ).status
        is AssertionStatus.PASS
    )

    _write_json(
        staging / "many_arrays.json",
        {"groups": [{"items": [1, 2]} for _ in range(20)]},
    )
    res_many_cnt = evaluate_json_assertion(
        _planned(
            "chk-many-cnt",
            AssertionType.JSON_ARRAY_COUNT_EQUALS,
            params={"input": "many_arrays.json", "json_path": "$.groups[*].items", "expected_count": 2},
        ),
        staging,
        "run_many_cnt",
    )
    assert res_many_cnt.status is AssertionStatus.PASS
    assert res_many_cnt.observed["match_count"] == 20
    assert len(res_many_cnt.observed["observed_counts"]) == 16
    assert res_many_cnt.observed["counts_truncated"] is True
    assert res_many_cnt.observed["previews_truncated"] is True


def test_integration_with_planner_all_json_assertions_and_run_summary(tmp_path: Path) -> None:
    contract_dict = json.loads(
        (CONTRACTS_DIR / "fixtures" / "valid" / "all-assertion-types.json").read_text(encoding="utf-8")
    )
    loaded = load_contract_json(json.dumps(contract_dict))
    plan = build_execution_plan(loaded, run_id="run_json_slice")

    staging = tmp_path / "staging"
    _write_json(
        staging / "state" / "after.json",
        {
            "schema_version": 2,
            "preferences": {"default_sort": "updated_at"},
            "records": [{"id": f"r{i}"} for i in range(8)],
        },
    )

    adapter = JsonAssertionAdapter()
    json_assertions = [a for a in plan.assertions if adapter.supports(a.type)]
    assert {a.type for a in json_assertions} == JSON_ASSERTION_TYPES

    results = [adapter.evaluate(a, staging, plan.run_id) for a in json_assertions]
    assert all(r.status is AssertionStatus.PASS for r in results)

    summary = RunSummary.from_assertion_results(results)
    assert summary.total_assertions == 3
    assert summary.required_passed == 3
    assert summary.required_failed == 0
    assert summary.required_blocked == 0
    assert summary.required_error == 0


def test_integration_with_run_state_machine_json_only_plan(tmp_path: Path) -> None:
    contract_dict = json.loads(
        (CONTRACTS_DIR / "fixtures" / "valid" / "minimal-three-steps.json").read_text(encoding="utf-8")
    )
    contract_dict["assertions"] = [
        {
            "id": "j-exists",
            "type": "json_path_exists",
            "required": True,
            "input": "state/app.json",
            "json_path": "$.meta.migrated_at",
        },
        {
            "id": "j-eq",
            "type": "json_path_equals",
            "required": True,
            "input": "state/app.json",
            "json_path": "$.preferences",
            "expected": {"theme": "dark", "autosave": True, "tags": ["a", "b"]},
        },
        {
            "id": "j-opt-count",
            "type": "json_array_count_equals",
            "required": False,
            "input": "state/app.json",
            "json_path": "$.records",
            "expected_count": 99,
        },
    ]
    loaded = load_contract_json(json.dumps(contract_dict))
    plan = build_execution_plan(loaded, run_id="run_json_e2e_sm")

    staging = tmp_path / "staging"
    _write_json(
        staging / "state" / "app.json",
        {
            "meta": {"migrated_at": None},
            "preferences": {"autosave": True, "tags": ["a", "b"], "theme": "dark"},
            "records": [{"id": "rec_1"}],
        },
    )

    results = [evaluate_json_assertion(a, staging, plan.run_id) for a in plan.assertions]
    assert [r.status for r in results] == [
        AssertionStatus.PASS,
        AssertionStatus.PASS,
        AssertionStatus.FAIL,
    ]

    t0 = datetime(2026, 12, 6, 9, 0, 0, tzinfo=timezone.utc)
    run = TestRun.create_initial(
        id=plan.run_id,
        project_id="proj_minimal",
        contract_snapshot_id="cnt_1",
        from_release_id="rel_1",
        to_release_id="rel_2",
        execution_mode=ExecutionMode.SANDBOX,
        started_at=t0,
    )
    sm = RunStateMachine(run, plan=plan)
    phases = [
        RunLifecycleStatus.VALIDATING,
        RunLifecycleStatus.STAGING,
        RunLifecycleStatus.STARTING_SANDBOX,
        RunLifecycleStatus.GUEST_BOOTSTRAP,
        RunLifecycleStatus.INSTALLING_BASELINE,
        RunLifecycleStatus.UPGRADING,
        RunLifecycleStatus.VERIFYING,
        RunLifecycleStatus.COLLECTING_EVIDENCE,
    ]
    for idx, status in enumerate(phases, start=1):
        sm.transition(status, occurred_at=t0 + timedelta(seconds=idx))

    finalized = sm.complete_with_assertions(results, occurred_at=t0 + timedelta(seconds=20))
    assert finalized.status is RunLifecycleStatus.PASSED
    assert finalized.verdict is TestVerdict.PASS
    assert sm.summary is not None
    assert sm.summary.required_passed == 2
    assert sm.summary.optional_failed == 1


def test_integration_with_run_state_machine_fail_blocked_and_error(tmp_path: Path) -> None:
    base_contract = json.loads(
        (CONTRACTS_DIR / "fixtures" / "valid" / "minimal-three-steps.json").read_text(encoding="utf-8")
    )
    base_contract["assertions"] = [
        {
            "id": "req-eq",
            "type": "json_path_equals",
            "required": True,
            "input": "state/app.json",
            "json_path": "$.schema_version",
            "expected": 2,
        }
    ]
    loaded = load_contract_json(json.dumps(base_contract))
    t0 = datetime(2026, 12, 6, 9, 30, 0, tzinfo=timezone.utc)

    def _run_case(run_id: str, adapter: JsonAssertionAdapter, staging_dir: Path) -> tuple[TestRun, RunStateMachine]:
        plan = build_execution_plan(loaded, run_id=run_id)
        results = [adapter.evaluate(a, staging_dir, plan.run_id) for a in plan.assertions]
        run = TestRun.create_initial(
            id=plan.run_id,
            project_id="proj_minimal",
            contract_snapshot_id="cnt_1",
            from_release_id="rel_1",
            to_release_id="rel_2",
            execution_mode=ExecutionMode.SANDBOX,
            started_at=t0,
        )
        sm = RunStateMachine(run, plan=plan)
        for idx, status in enumerate(
            (
                RunLifecycleStatus.VALIDATING,
                RunLifecycleStatus.STAGING,
                RunLifecycleStatus.STARTING_SANDBOX,
                RunLifecycleStatus.GUEST_BOOTSTRAP,
                RunLifecycleStatus.INSTALLING_BASELINE,
                RunLifecycleStatus.UPGRADING,
                RunLifecycleStatus.VERIFYING,
                RunLifecycleStatus.COLLECTING_EVIDENCE,
            ),
            start=1,
        ):
            sm.transition(status, occurred_at=t0 + timedelta(seconds=idx))
        finalized = sm.complete_with_assertions(results, occurred_at=t0 + timedelta(seconds=20))
        return finalized, sm

    # 1) Required FAIL -> FAILED / FAIL.
    s_fail = tmp_path / "s_fail"
    _write_json(s_fail / "state" / "app.json", {"schema_version": 1})
    fin_fail, sm_fail = _run_case("run_json_fail", JsonAssertionAdapter(), s_fail)
    assert fin_fail.status is RunLifecycleStatus.FAILED
    assert fin_fail.verdict is TestVerdict.FAIL
    assert sm_fail.summary is not None and sm_fail.summary.required_failed == 1

    # 2) Required BLOCKED (exceeds max_json_bytes) -> BLOCKED / BLOCKED.
    s_blocked = tmp_path / "s_blocked"
    _write_json(s_blocked / "state" / "app.json", {"schema_version": 2, "pad": "x" * 100})
    fin_blocked, sm_blocked = _run_case("run_json_blocked", JsonAssertionAdapter(max_json_bytes=20), s_blocked)
    assert fin_blocked.status is RunLifecycleStatus.BLOCKED
    assert fin_blocked.verdict is TestVerdict.BLOCKED
    assert sm_blocked.summary is not None and sm_blocked.summary.required_blocked == 1

    # 3) Required ERROR (malformed JSON) -> INFRASTRUCTURE_ERROR / ERROR.
    s_err = tmp_path / "s_err"
    (s_err / "state").mkdir(parents=True)
    (s_err / "state" / "app.json").write_bytes(b'{"schema_version": ')
    fin_err, sm_err = _run_case("run_json_error", JsonAssertionAdapter(), s_err)
    assert fin_err.status is RunLifecycleStatus.INFRASTRUCTURE_ERROR
    assert fin_err.verdict is TestVerdict.ERROR
    assert sm_err.summary is not None and sm_err.summary.required_error == 1
