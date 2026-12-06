"""Unit, security, and boundary tests for the UP-016 file assertion adapter."""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from upgradeproof.assertions import (
    FILE_ASSERTION_TYPES,
    FileAssertionAdapter,
    FileObjectKind,
    UnsupportedAssertionTypeError,
    evaluate_file_assertion,
    inspect_confined_file,
    sanitize_assertion_message,
)
from upgradeproof.contracts import AssertionType, ContractValidationError, load_contract_json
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
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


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


def _sha256(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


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
    if user and len(user) >= 4:
        # Guard against leaking local user profile segment in host temp paths.
        if user in str(staging_root):
            forbidden.append(user)

    for marker in forbidden:
        if marker:
            assert marker not in result.message, f"leaked {marker!r} in message: {result.message!r}"
            assert marker not in serialized, f"leaked {marker!r} in serialized JSON: {serialized!r}"


# ---------------------------------------------------------------------------
# FILE_EXISTS
# ---------------------------------------------------------------------------


def test_file_exists_regular_file_missing_and_directory(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "state").mkdir()
    target = staging / "state" / "after.json"
    target.write_bytes(b'{"ok":true}')
    (staging / "folder").mkdir()

    # Existing regular file (also verifying backslash relative path normalization).
    res_pass = evaluate_file_assertion(
        _planned("chk-exists", AssertionType.FILE_EXISTS, params={"path": "state\\after.json"}),
        staging,
        "run_01",
    )
    assert res_pass.status is AssertionStatus.PASS
    assert res_pass.required is True
    assert res_pass.run_id == "run_01"
    assert res_pass.assertion_id == "chk-exists"
    assert res_pass.evidence_ids == ()
    assert res_pass.expected == {"path": "state/after.json", "exists": True, "object_type": "file"}
    assert res_pass.observed == {
        "path": "state/after.json",
        "exists": True,
        "object_type": "file",
        "size_bytes": 11,
    }
    assert AssertionResult.from_json(res_pass.to_json()) == res_pass
    _assert_no_host_leak(res_pass, staging_root=staging)

    # Missing file under existing parent.
    res_missing = evaluate_file_assertion(
        _planned("chk-missing", AssertionType.FILE_EXISTS, required=False, params={"path": "state/nope.json"}),
        staging,
        "run_01",
    )
    assert res_missing.status is AssertionStatus.FAIL
    assert res_missing.required is False
    assert res_missing.observed == {"path": "state/nope.json", "exists": False, "object_type": None}
    _assert_no_host_leak(res_missing, staging_root=staging)

    # Missing parent directory.
    res_missing_parent = evaluate_file_assertion(
        _planned("chk-no-parent", AssertionType.FILE_EXISTS, params={"path": "absent_dir/file.txt"}),
        staging,
        "run_01",
    )
    assert res_missing_parent.status is AssertionStatus.FAIL
    assert res_missing_parent.observed == {"path": "absent_dir/file.txt", "exists": False, "object_type": None}
    assert not (staging / "absent_dir").exists()

    # Regular file as parent component ("state/after.json/child") -> absent -> FAIL.
    res_file_parent = evaluate_file_assertion(
        _planned("chk-file-parent", AssertionType.FILE_EXISTS, params={"path": "state/after.json/child.txt"}),
        staging,
        "run_01",
    )
    assert res_file_parent.status is AssertionStatus.FAIL
    assert res_file_parent.observed["exists"] is False

    # Directory at target path -> FAIL (not PASS).
    res_dir = evaluate_file_assertion(
        _planned("chk-dir", AssertionType.FILE_EXISTS, params={"path": "folder"}),
        staging,
        "run_01",
    )
    assert res_dir.status is AssertionStatus.FAIL
    assert res_dir.observed == {"path": "folder", "exists": True, "object_type": "directory"}


def test_special_filesystem_objects_are_handled_explicitly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()

    if hasattr(os, "mkfifo"):
        fifo_path = staging / "pipe.fifo"
        os.mkfifo(fifo_path)
        for assertion_type, extra in (
            (AssertionType.FILE_EXISTS, {}),
            (AssertionType.FILE_NOT_EXISTS, {}),
            (AssertionType.FILE_SHA256_EQUALS, {"expected_sha256": EMPTY_SHA256}),
            (AssertionType.FILE_SIZE_WITHIN, {"min_bytes": 0, "max_bytes": 100}),
        ):
            res = evaluate_file_assertion(
                _planned("chk-fifo", assertion_type, params={"path": "pipe.fifo", **extra}),
                staging,
                "run_fifo",
            )
            assert res.status is AssertionStatus.FAIL
            assert res.observed["object_type"] == "fifo"
        return

    # Windows fallback: simulate FIFO mode via lstat without blocking on open().
    fake_fifo = staging / "pipe.fifo"
    fake_fifo.write_bytes(b"placeholder")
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
    for assertion_type, extra in (
        (AssertionType.FILE_EXISTS, {}),
        (AssertionType.FILE_NOT_EXISTS, {}),
        (AssertionType.FILE_SHA256_EQUALS, {"expected_sha256": EMPTY_SHA256}),
        (AssertionType.FILE_SIZE_WITHIN, {"min_bytes": 0, "max_bytes": 100}),
    ):
        res = evaluate_file_assertion(
            _planned("chk-fifo", assertion_type, params={"path": "pipe.fifo", **extra}),
            staging,
            "run_fifo",
        )
        assert res.status is AssertionStatus.FAIL
        assert res.observed["object_type"] == "fifo"


# ---------------------------------------------------------------------------
# FILE_NOT_EXISTS
# ---------------------------------------------------------------------------


def test_file_not_exists_behavior(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "present.txt").write_text("hi", encoding="utf-8")
    (staging / "existing_dir").mkdir()

    # Missing target -> PASS.
    res_missing = evaluate_file_assertion(
        _planned("chk-ne-ok", AssertionType.FILE_NOT_EXISTS, params={"path": "absent.lock"}),
        staging,
        "run_02",
    )
    assert res_missing.status is AssertionStatus.PASS
    assert res_missing.observed == {"path": "absent.lock", "exists": False, "object_type": None}

    # Missing parent directory -> PASS.
    res_missing_parent = evaluate_file_assertion(
        _planned("chk-ne-parent", AssertionType.FILE_NOT_EXISTS, params={"path": "no_dir/absent.lock"}),
        staging,
        "run_02",
    )
    assert res_missing_parent.status is AssertionStatus.PASS

    # Regular file as parent component ("present.txt/child") -> absent -> PASS.
    res_file_parent = evaluate_file_assertion(
        _planned("chk-ne-fileparent", AssertionType.FILE_NOT_EXISTS, params={"path": "present.txt/child"}),
        staging,
        "run_02",
    )
    assert res_file_parent.status is AssertionStatus.PASS

    # Existing regular file -> FAIL.
    res_file = evaluate_file_assertion(
        _planned("chk-ne-file", AssertionType.FILE_NOT_EXISTS, params={"path": "present.txt"}),
        staging,
        "run_02",
    )
    assert res_file.status is AssertionStatus.FAIL
    assert res_file.observed["object_type"] == "file"

    # Existing directory -> FAIL.
    res_dir = evaluate_file_assertion(
        _planned("chk-ne-dir", AssertionType.FILE_NOT_EXISTS, params={"path": "existing_dir"}),
        staging,
        "run_02",
    )
    assert res_dir.status is AssertionStatus.FAIL
    assert res_dir.observed["object_type"] == "directory"


# ---------------------------------------------------------------------------
# FILE_SHA256_EQUALS
# ---------------------------------------------------------------------------


def test_file_sha256_equals_cases_and_normalization(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()

    empty_file = staging / "empty.bin"
    empty_file.write_bytes(b"")

    binary_payload = bytes(range(256)) * 13 + b"\x00\xff\xfe\x00"
    binary_file = staging / "blob.bin"
    binary_file.write_bytes(binary_payload)
    binary_hex = hashlib.sha256(binary_payload).hexdigest()

    (staging / "subdir").mkdir()

    # Empty file with bare lowercase hex.
    res_empty = evaluate_file_assertion(
        _planned(
            "chk-sha-empty",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "empty.bin", "expected_sha256": EMPTY_SHA256},
        ),
        staging,
        "run_03",
    )
    assert res_empty.status is AssertionStatus.PASS
    assert res_empty.expected == {"path": "empty.bin", "sha256": f"sha256:{EMPTY_SHA256}"}
    assert res_empty.observed["sha256"] == f"sha256:{EMPTY_SHA256}"
    assert res_empty.observed["size_bytes"] == 0

    # Binary file with uppercase and prefixed uppercase digest.
    for candidate_digest in (binary_hex.upper(), f"sha256:{binary_hex.upper()}"):
        res_bin = evaluate_file_assertion(
            _planned(
                "chk-sha-bin",
                AssertionType.FILE_SHA256_EQUALS,
                params={"path": "blob.bin", "expected_sha256": candidate_digest},
            ),
            staging,
            "run_03",
        )
        assert res_bin.status is AssertionStatus.PASS
        assert res_bin.expected == {"path": "blob.bin", "sha256": f"sha256:{binary_hex}"}
        assert res_bin.observed["sha256"] == f"sha256:{binary_hex}"

    # Mismatch digest -> FAIL with expected and observed digests.
    wrong_hex = "0" * 64
    res_mismatch = evaluate_file_assertion(
        _planned(
            "chk-sha-diff",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "blob.bin", "expected_sha256": wrong_hex},
        ),
        staging,
        "run_03",
    )
    assert res_mismatch.status is AssertionStatus.FAIL
    assert res_mismatch.expected == {"path": "blob.bin", "sha256": f"sha256:{wrong_hex}"}
    assert res_mismatch.observed == {
        "path": "blob.bin",
        "exists": True,
        "object_type": "file",
        "sha256": f"sha256:{binary_hex}",
        "size_bytes": len(binary_payload),
    }

    # Missing file -> FAIL.
    res_missing = evaluate_file_assertion(
        _planned(
            "chk-sha-missing",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "missing.bin", "expected_sha256": EMPTY_SHA256},
        ),
        staging,
        "run_03",
    )
    assert res_missing.status is AssertionStatus.FAIL
    assert res_missing.observed == {
        "path": "missing.bin",
        "exists": False,
        "object_type": None,
        "sha256": None,
    }

    # Directory -> FAIL.
    res_dir = evaluate_file_assertion(
        _planned(
            "chk-sha-dir",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "subdir", "expected_sha256": EMPTY_SHA256},
        ),
        staging,
        "run_03",
    )
    assert res_dir.status is AssertionStatus.FAIL
    assert res_dir.observed["object_type"] == "directory"


def test_file_sha256_streams_large_file_in_bounded_chunks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    large_path = staging / "large.bin"

    # Write a 1.5 MiB deterministic payload (>20 default 64 KiB chunks).
    block = b"UpgradeProofChunk-0123456789ABCDEF" * 1024  # 34 KiB
    expected_hasher = hashlib.sha256()
    total_size = 0
    with large_path.open("wb") as out:
        for _ in range(45):
            out.write(block)
            expected_hasher.update(block)
            total_size += len(block)
    expected_digest = f"sha256:{expected_hasher.hexdigest()}"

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
            return self._inner.read(size)

        def __enter__(self) -> CountingStream:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

    def wrapped_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        inner = real_path_open(self, mode, *args, **kwargs)
        if self.resolve() == large_path.resolve() and mode == "rb":
            return CountingStream(inner)
        return inner

    monkeypatch.setattr(Path, "open", wrapped_open)

    adapter = FileAssertionAdapter(hash_chunk_size=65_536)
    res = adapter.evaluate(
        _planned(
            "chk-sha-large",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "large.bin", "expected_sha256": expected_digest},
        ),
        staging,
        "run_large",
    )

    assert res.status is AssertionStatus.PASS
    assert res.observed["sha256"] == expected_digest
    assert res.observed["size_bytes"] == total_size
    assert len(chunk_sizes_requested) > 20
    assert all(req == 65_536 for req in chunk_sizes_requested)


def test_file_sha256_read_failure_returns_error_without_host_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    target = staging / "unreadable.bin"
    target.write_bytes(b"hello world")

    # 1) Open failure with PermissionError embedding host path in str(exc).
    def failing_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr(Path, "open", failing_open)
    res_open_err = evaluate_file_assertion(
        _planned(
            "chk-sha-open-err",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "unreadable.bin", "expected_sha256": EMPTY_SHA256},
        ),
        staging,
        "run_err",
    )
    assert res_open_err.status is AssertionStatus.ERROR
    assert res_open_err.observed == {"error": True, "error_type": "PermissionError"}
    _assert_no_host_leak(res_open_err, staging_root=staging)

    # 2) Mid-stream read() I/O failure.
    class FailingMidStream:
        def __init__(self) -> None:
            self._calls = 0

        def read(self, size: int = -1) -> bytes:
            self._calls += 1
            if self._calls == 1:
                return b"first-chunk"
            raise OSError(5, "I/O error", str(target))

        def __enter__(self) -> FailingMidStream:
            return self

        def __exit__(self, *args: Any) -> bool:
            return False

    monkeypatch.setattr(Path, "open", lambda self, *a, **kw: FailingMidStream())
    res_read_err = evaluate_file_assertion(
        _planned(
            "chk-sha-read-err",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "unreadable.bin", "expected_sha256": EMPTY_SHA256},
        ),
        staging,
        "run_err",
    )
    assert res_read_err.status is AssertionStatus.ERROR
    assert res_read_err.observed == {"error": True, "error_type": "OSError"}
    _assert_no_host_leak(res_read_err, staging_root=staging)


def test_file_sha256_real_os_read_failure_returns_error(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    locked_file = staging / "locked.bin"
    locked_file.write_bytes(b"locked payload bytes")

    if os.name == "nt":
        import msvcrt

        with locked_file.open("r+b") as holder:
            msvcrt.locking(holder.fileno(), msvcrt.LK_NBLCK, 6)
            try:
                res = evaluate_file_assertion(
                    _planned(
                        "chk-sha-locked",
                        AssertionType.FILE_SHA256_EQUALS,
                        params={
                            "path": "locked.bin",
                            "expected_sha256": _sha256(b"locked payload bytes"),
                        },
                    ),
                    staging,
                    "run_locked",
                )
            finally:
                msvcrt.locking(holder.fileno(), msvcrt.LK_UNLCK, 6)
        assert res.status is AssertionStatus.ERROR
        assert res.observed == {"error": True, "error_type": "PermissionError"}
        _assert_no_host_leak(res, staging_root=staging)
        return

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("chmod 0o000 does not restrict root reads")

    locked_file.chmod(0o000)
    try:
        res = evaluate_file_assertion(
            _planned(
                "chk-sha-chmod",
                AssertionType.FILE_SHA256_EQUALS,
                params={
                    "path": "locked.bin",
                    "expected_sha256": _sha256(b"locked payload bytes"),
                },
            ),
            staging,
            "run_chmod",
        )
    finally:
        locked_file.chmod(0o644)
    assert res.status is AssertionStatus.ERROR
    assert res.observed == {"error": True, "error_type": "PermissionError"}
    _assert_no_host_leak(res, staging_root=staging)


# ---------------------------------------------------------------------------
# FILE_SIZE_WITHIN
# ---------------------------------------------------------------------------


def test_file_size_within_boundaries_and_non_files(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "empty.dat").write_bytes(b"")
    (staging / "ten.dat").write_bytes(b"0123456789")
    (staging / "dir_target").mkdir()

    # Exact minimum boundary.
    res_min = evaluate_file_assertion(
        _planned(
            "chk-size-min",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "ten.dat", "min_bytes": 10, "max_bytes": 20},
        ),
        staging,
        "run_04",
    )
    assert res_min.status is AssertionStatus.PASS
    assert res_min.observed["size_bytes"] == 10

    # Exact maximum boundary.
    res_max = evaluate_file_assertion(
        _planned(
            "chk-size-max",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "ten.dat", "min_bytes": 5, "max_bytes": 10},
        ),
        staging,
        "run_04",
    )
    assert res_max.status is AssertionStatus.PASS

    # Below minimum -> FAIL.
    res_below = evaluate_file_assertion(
        _planned(
            "chk-size-below",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "ten.dat", "min_bytes": 11, "max_bytes": 20},
        ),
        staging,
        "run_04",
    )
    assert res_below.status is AssertionStatus.FAIL
    assert res_below.observed["size_bytes"] == 10

    # Above maximum -> FAIL.
    res_above = evaluate_file_assertion(
        _planned(
            "chk-size-above",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "ten.dat", "min_bytes": 0, "max_bytes": 9},
        ),
        staging,
        "run_04",
    )
    assert res_above.status is AssertionStatus.FAIL
    assert res_above.observed["size_bytes"] == 10

    # Empty file and zero-byte bounds -> PASS.
    res_zero = evaluate_file_assertion(
        _planned(
            "chk-size-zero",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "empty.dat", "min_bytes": 0, "max_bytes": 0},
        ),
        staging,
        "run_04",
    )
    assert res_zero.status is AssertionStatus.PASS
    assert res_zero.observed["size_bytes"] == 0

    # Missing file -> FAIL.
    res_missing = evaluate_file_assertion(
        _planned(
            "chk-size-missing",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "missing.dat", "min_bytes": 0, "max_bytes": 100},
        ),
        staging,
        "run_04",
    )
    assert res_missing.status is AssertionStatus.FAIL
    assert res_missing.observed == {
        "path": "missing.dat",
        "exists": False,
        "object_type": None,
        "size_bytes": None,
    }

    # Directory -> FAIL.
    res_dir = evaluate_file_assertion(
        _planned(
            "chk-size-dir",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "dir_target", "min_bytes": 0, "max_bytes": 100},
        ),
        staging,
        "run_04",
    )
    assert res_dir.status is AssertionStatus.FAIL
    assert res_dir.observed["object_type"] == "directory"


def test_file_size_within_stat_failure_and_min_max_contract_invariant(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    target = staging / "ten.dat"
    target.write_bytes(b"0123456789")

    # Preserve contract validator rule: min_bytes > max_bytes is rejected.
    sample = json.loads(
        (CONTRACTS_DIR / "fixtures" / "valid" / "minimal-three-steps.json").read_text(encoding="utf-8")
    )
    sample["assertions"] = [
        {
            "id": "bad-bounds",
            "type": "file_size_within",
            "required": True,
            "path": "ten.dat",
            "min_bytes": 20,
            "max_bytes": 10,
        }
    ]
    with pytest.raises(ContractValidationError):
        load_contract_json(json.dumps(sample))

    # Manually crafted invalid bounds in PlannedAssertion -> ERROR (not FAIL).
    res_bad_bounds = evaluate_file_assertion(
        _planned(
            "chk-bad-bounds",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "ten.dat", "min_bytes": 20, "max_bytes": 10},
        ),
        staging,
        "run_05",
    )
    assert res_bad_bounds.status is AssertionStatus.ERROR

    # Boolean disguised as int -> ERROR (strict int validation).
    res_bool_bounds = evaluate_file_assertion(
        _planned(
            "chk-bool-bounds",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "ten.dat", "min_bytes": False, "max_bytes": 10},
        ),
        staging,
        "run_05",
    )
    assert res_bool_bounds.status is AssertionStatus.ERROR

    # Stat failure on resolved file -> ERROR without host path leakage.
    real_lstat = os.lstat

    def failing_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == target.resolve():
            raise PermissionError(13, "Permission denied", str(path))
        return real_lstat(path, *args, **kwargs)

    # Trigger PermissionError on final target lstat (resolve_confined_path calls lstat too).
    monkeypatch.setattr(os, "lstat", failing_lstat)
    res_stat_err = evaluate_file_assertion(
        _planned(
            "chk-stat-err",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "ten.dat", "min_bytes": 0, "max_bytes": 20},
        ),
        staging,
        "run_05",
    )
    assert res_stat_err.status is AssertionStatus.ERROR
    assert res_stat_err.observed == {"error": True, "error_type": "PermissionError"}
    _assert_no_host_leak(res_stat_err, staging_root=staging)


def test_existence_stat_failure_and_malformed_parameters_return_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    target = staging / "target.txt"
    target.write_text("ok", encoding="utf-8")

    # Malformed parameters -> ERROR (never FAIL).
    malformed_cases = [
        _planned("chk-no-path", AssertionType.FILE_EXISTS, params={}),
        _planned("chk-int-path", AssertionType.FILE_NOT_EXISTS, params={"path": 123}),
        _planned("chk-no-sha", AssertionType.FILE_SHA256_EQUALS, params={"path": "target.txt"}),
        _planned(
            "chk-bad-sha",
            AssertionType.FILE_SHA256_EQUALS,
            params={"path": "target.txt", "expected_sha256": "not-hex\n\t" + ("x" * 2500)},
        ),
        _planned("chk-no-bounds", AssertionType.FILE_SIZE_WITHIN, params={"path": "target.txt"}),
        _planned(
            "chk-neg-bounds",
            AssertionType.FILE_SIZE_WITHIN,
            params={"path": "target.txt", "min_bytes": -1, "max_bytes": 10},
        ),
    ]
    for bad_assertion in malformed_cases:
        res = evaluate_file_assertion(bad_assertion, staging, "run_bad_params")
        assert res.status is AssertionStatus.ERROR
        assert res.observed["error"] is True
        assert AssertionResult.from_json(res.to_json()) == res
        _assert_no_host_leak(res, staging_root=staging)

    # PermissionError during lstat on FILE_EXISTS and FILE_NOT_EXISTS -> ERROR.
    real_lstat = os.lstat

    def failing_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if Path(path) == target.resolve():
            raise PermissionError(13, "Permission denied", str(path))
        return real_lstat(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", failing_lstat)
    for assertion_type in (AssertionType.FILE_EXISTS, AssertionType.FILE_NOT_EXISTS):
        res_err = evaluate_file_assertion(
            _planned("chk-lstat-err", assertion_type, params={"path": "target.txt"}),
            staging,
            "run_lstat_err",
        )
        assert res_err.status is AssertionStatus.ERROR
        assert res_err.observed == {"error": True, "error_type": "PermissionError"}
        _assert_no_host_leak(res_err, staging_root=staging)


# ---------------------------------------------------------------------------
# Security: traversal, absolute paths, junctions, symlinks, staging root
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "../outside.txt",
        "sub/../../outside.txt",
        "/etc/passwd",
        "\\Windows\\win.ini",
        "C:\\Windows\\win.ini",
        "\\\\server\\share\\secret.txt",
        "\\\\?\\C:\\Windows\\win.ini",
        "state.json:Zone.Identifier",
        "CON.txt",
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
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")

    for assertion_type, extra in (
        (AssertionType.FILE_EXISTS, {}),
        (AssertionType.FILE_NOT_EXISTS, {}),
        (AssertionType.FILE_SHA256_EQUALS, {"expected_sha256": _sha256(b"secret")}),
        (AssertionType.FILE_SIZE_WITHIN, {"min_bytes": 0, "max_bytes": 100}),
    ):
        res = evaluate_file_assertion(
            _planned("chk-unsafe", assertion_type, params={"path": unsafe_path, **extra}),
            staging,
            "run_sec",
        )
        assert res.status is AssertionStatus.BLOCKED
        assert res.observed["blocked"] is True
        assert AssertionResult.from_json(res.to_json()) == res
        _assert_no_host_leak(res, staging_root=staging)


def test_absolute_host_path_in_params_does_not_leak_in_blocked_result(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside_secret" / "secret.txt"
    outside.parent.mkdir()
    outside.write_text("top-secret", encoding="utf-8")

    res = evaluate_file_assertion(
        _planned("chk-abs-host", AssertionType.FILE_EXISTS, params={"path": str(outside)}),
        staging,
        "run_sec",
    )
    assert res.status is AssertionStatus.BLOCKED
    _assert_no_host_leak(
        res,
        staging_root=staging,
        extra_forbidden=(str(outside), str(outside.parent), "outside_secret"),
    )


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS junction test")
def test_windows_ntfs_junction_is_blocked_for_all_file_assertions(tmp_path: Path) -> None:
    import _winapi

    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_bytes(b"secret-data")

    junction = staging / "linked_dir"
    _winapi.CreateJunction(str(outside), str(junction))

    for assertion_type, extra in (
        (AssertionType.FILE_EXISTS, {}),
        (AssertionType.FILE_NOT_EXISTS, {}),
        (AssertionType.FILE_SHA256_EQUALS, {"expected_sha256": _sha256(b"secret-data")}),
        (AssertionType.FILE_SIZE_WITHIN, {"min_bytes": 0, "max_bytes": 100}),
    ):
        # Existing target inside junction -> BLOCKED.
        res_existing = evaluate_file_assertion(
            _planned("chk-junc-hit", assertion_type, params={"path": "linked_dir/secret.txt", **extra}),
            staging,
            "run_junc",
        )
        assert res_existing.status is AssertionStatus.BLOCKED
        assert res_existing.observed["reason_code"] == "SYMLINK_OR_REPARSE_POINT"
        _assert_no_host_leak(res_existing, staging_root=staging)

        # Missing target inside junction -> STILL BLOCKED (must not report absent/PASS).
        res_missing = evaluate_file_assertion(
            _planned("chk-junc-miss", assertion_type, params={"path": "linked_dir/missing.txt", **extra}),
            staging,
            "run_junc",
        )
        assert res_missing.status is AssertionStatus.BLOCKED
        _assert_no_host_leak(res_missing, staging_root=staging)

    # Junction at staging root itself -> BLOCKED.
    junction_root = tmp_path / "junction_root"
    _winapi.CreateJunction(str(outside), str(junction_root))
    res_root = evaluate_file_assertion(
        _planned("chk-junc-root", AssertionType.FILE_EXISTS, params={"path": "secret.txt"}),
        junction_root,
        "run_junc",
    )
    assert res_root.status is AssertionStatus.BLOCKED


def test_real_symlinks_are_blocked_without_following_when_supported(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_file = outside / "secret.txt"
    outside_file.write_text("secret", encoding="utf-8")

    live_link = staging / "live_link.txt"
    dangling_link = staging / "dangling_link.txt"
    try:
        live_link.symlink_to(outside_file)
        dangling_link.symlink_to(outside / "does_not_exist.txt")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation requires elevated/developer privilege on this host: {exc}")

    # Live symlink blocked for all 4 assertions.
    for assertion_type, extra in (
        (AssertionType.FILE_EXISTS, {}),
        (AssertionType.FILE_NOT_EXISTS, {}),
        (AssertionType.FILE_SHA256_EQUALS, {"expected_sha256": _sha256(b"secret")}),
        (AssertionType.FILE_SIZE_WITHIN, {"min_bytes": 0, "max_bytes": 100}),
    ):
        res_live = evaluate_file_assertion(
            _planned("chk-sym-live", assertion_type, params={"path": "live_link.txt", **extra}),
            staging,
            "run_sym",
        )
        assert res_live.status is AssertionStatus.BLOCKED

    # Dangling symlink must NEVER be followed (FILE_NOT_EXISTS must be BLOCKED, not PASS).
    res_dangling = evaluate_file_assertion(
        _planned("chk-sym-dangling", AssertionType.FILE_NOT_EXISTS, params={"path": "dangling_link.txt"}),
        staging,
        "run_sym",
    )
    assert res_dangling.status is AssertionStatus.BLOCKED


def test_simulated_symlink_and_sibling_prefix_escape_are_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    staging = tmp_path / "StageRoot"
    staging.mkdir()
    sibling = tmp_path / "StageRoot_evil"
    sibling.mkdir()
    secret = sibling / "secret.txt"
    secret.write_text("secret", encoding="utf-8")
    legit_dir = staging / "sub"
    legit_dir.mkdir()
    legit_file = legit_dir / "item.txt"
    legit_file.write_text("ok", encoding="utf-8")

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
        (AssertionType.FILE_EXISTS, {}),
        (AssertionType.FILE_NOT_EXISTS, {}),
        (AssertionType.FILE_SHA256_EQUALS, {"expected_sha256": _sha256(b"ok")}),
        (AssertionType.FILE_SIZE_WITHIN, {"min_bytes": 0, "max_bytes": 10}),
    ):
        res_sym = evaluate_file_assertion(
            _planned("chk-sim-sym", assertion_type, params={"path": "sub/item.txt", **extra}),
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
    res_escape = evaluate_file_assertion(
        _planned("chk-sim-esc", AssertionType.FILE_EXISTS, params={"path": "sub/item.txt"}),
        staging,
        "run_sim_esc",
    )
    assert res_escape.status is AssertionStatus.BLOCKED
    assert res_escape.observed["reason_code"] == "ROOT_CONFINEMENT_VIOLATION"
    _assert_no_host_leak(res_escape, staging_root=staging, extra_forbidden=(str(sibling),))

    if os.name == "nt":
        # Simulate Windows non-symlink reparse point (FILE_ATTRIBUTE_REPARSE_POINT).
        class FakeReparseStat:
            st_mode = stat.S_IFREG | 0o644
            st_size = 2
            st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

        monkeypatch.setattr(os.path, "realpath", real_realpath)
        monkeypatch.setattr(
            os,
            "lstat",
            lambda p: FakeReparseStat() if Path(p) == legit_file else real_lstat(p),
        )
        res_reparse = evaluate_file_assertion(
            _planned("chk-sim-reparse", AssertionType.FILE_NOT_EXISTS, params={"path": "sub/item.txt"}),
            staging,
            "run_sim_rep",
        )
        assert res_reparse.status is AssertionStatus.BLOCKED
        assert res_reparse.observed["reason_code"] == "SYMLINK_OR_REPARSE_POINT"


def test_staging_root_missing_empty_or_file_returns_error(tmp_path: Path) -> None:
    missing_root = tmp_path / "does_not_exist"
    file_root = tmp_path / "not_a_dir.txt"
    file_root.write_text("file", encoding="utf-8")

    # Even FILE_NOT_EXISTS must return ERROR (not PASS) when staging_root is missing or invalid!
    for bad_root in (missing_root, file_root, "", "   ", str(tmp_path / "bad\x00root")):
        for assertion_type in (AssertionType.FILE_EXISTS, AssertionType.FILE_NOT_EXISTS):
            res = evaluate_file_assertion(
                _planned("chk-bad-root", assertion_type, params={"path": "state/after.json"}),
                bad_root,
                "run_bad_root",
            )
            assert res.status is AssertionStatus.ERROR
            assert res.observed["error"] is True
            _assert_no_host_leak(res, staging_root=tmp_path)


# ---------------------------------------------------------------------------
# Domain invariants, unsupported types, determinism, and planner integration
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "unsupported_type",
    [
        AssertionType.JSON_PATH_EQUALS,
        AssertionType.JSON_PATH_EXISTS,
        AssertionType.JSON_ARRAY_COUNT_EQUALS,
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
    adapter = FileAssertionAdapter()
    assert adapter.supports(unsupported_type) is False

    assertion = _planned("chk-other", unsupported_type, params={"path": "state/after.json"})
    with pytest.raises(UnsupportedAssertionTypeError) as exc_info:
        adapter.evaluate(assertion, staging, "run_unsupported")
    assert unsupported_type.value in str(exc_info.value)


def test_deterministic_ids_required_flag_and_inspection_separation(tmp_path: Path) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    target = staging / "data.txt"
    target.write_bytes(b"abc")

    # Inspection helper returns pure filesystem facts separately from AssertionResult.
    inspected = inspect_confined_file(staging, "data.txt", compute_sha256=True)
    assert inspected.kind is FileObjectKind.REGULAR_FILE
    assert inspected.relative_path == "data.txt"
    assert inspected.size_bytes == 3
    assert inspected.sha256 == _sha256(b"abc")

    # Deterministic result ID across repeated evaluations, distinct across runs & assertions,
    # and bounded <= 64 chars even for max-length (64-char) identifiers.
    max_run = "r" * 64
    max_assertion = "a" * 64
    a1 = _planned(max_assertion, AssertionType.FILE_EXISTS, required=False, params={"path": "data.txt"})
    res_1 = evaluate_file_assertion(a1, staging, max_run)
    res_2 = evaluate_file_assertion(a1, staging, max_run)
    res_other_run = evaluate_file_assertion(a1, staging, "r2" * 32)
    res_other_assertion = evaluate_file_assertion(
        _planned("b" * 64, AssertionType.FILE_EXISTS, required=True, params={"path": "data.txt"}),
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
    assert target.read_bytes() == b"abc"  # Read-only evaluation never modifies file.

    # Supports string staging_root and dotted valid identifiers.
    res_str_root = evaluate_file_assertion(
        _planned("chk.dot.v1", AssertionType.FILE_EXISTS, params={"path": "data.txt"}),
        str(staging),
        "run.2026.01",
    )
    assert res_str_root.status is AssertionStatus.PASS

    # Rejects invalid adapter inputs explicitly.
    with pytest.raises(DomainValidationError):
        FileAssertionAdapter(hash_chunk_size=0)
    with pytest.raises(DomainValidationError):
        FileAssertionAdapter(hash_chunk_size=True)
    with pytest.raises(TypeError):
        evaluate_file_assertion("not-a-planned-assertion", staging, "run_01")  # type: ignore[arg-type]
    with pytest.raises(DomainValidationError):
        evaluate_file_assertion(a1, staging, "../bad_run_id")

    # Sanitization removes control characters and bounds message length.
    sanitized = sanitize_assertion_message("line1\n\tline2\x00 " + ("x" * 2100))
    assert len(sanitized) <= 2048
    assert "\n" not in sanitized and "\t" not in sanitized and "\x00" not in sanitized


def test_integration_with_planner_all_file_assertions_and_run_summary(tmp_path: Path) -> None:
    contract_dict = json.loads(
        (CONTRACTS_DIR / "fixtures" / "valid" / "all-assertion-types.json").read_text(encoding="utf-8")
    )
    loaded = load_contract_json(json.dumps(contract_dict))
    plan = build_execution_plan(loaded, run_id="run_file_slice")

    staging = tmp_path / "staging"
    (staging / "state").mkdir(parents=True)
    (staging / "state" / "after.json").write_bytes(b'{"schema_version":2,"records":[]}')
    (staging / "state" / "marker.txt").write_bytes(b"")

    adapter = FileAssertionAdapter()
    file_assertions = [a for a in plan.assertions if adapter.supports(a.type)]
    assert {a.type for a in file_assertions} == FILE_ASSERTION_TYPES

    results = [adapter.evaluate(a, staging, plan.run_id) for a in file_assertions]
    assert all(r.status is AssertionStatus.PASS for r in results)

    summary = RunSummary.from_assertion_results(results)
    assert summary.total_assertions == 4
    assert summary.required_passed == 3
    assert summary.optional_passed == 1
    assert summary.required_failed == 0
    assert summary.required_blocked == 0
    assert summary.required_error == 0


def test_integration_with_run_state_machine_file_only_plan(tmp_path: Path) -> None:
    contract_dict = json.loads(
        (CONTRACTS_DIR / "fixtures" / "valid" / "minimal-three-steps.json").read_text(encoding="utf-8")
    )
    payload = b'{"version":2}'
    contract_dict["assertions"] = [
        {"id": "f-exists", "type": "file_exists", "required": True, "path": "state/app.json"},
        {"id": "f-absent", "type": "file_not_exists", "required": False, "path": "state/stale.lock"},
        {
            "id": "f-hash",
            "type": "file_sha256_equals",
            "required": True,
            "path": "state/app.json",
            "expected_sha256": _sha256(payload),
        },
        {
            "id": "f-size",
            "type": "file_size_within",
            "required": True,
            "path": "state/app.json",
            "min_bytes": 1,
            "max_bytes": 64,
        },
    ]
    loaded = load_contract_json(json.dumps(contract_dict))
    plan = build_execution_plan(loaded, run_id="run_file_e2e_sm")

    staging = tmp_path / "staging"
    (staging / "state").mkdir(parents=True)
    (staging / "state" / "app.json").write_bytes(payload)
    # Optional file_not_exists fails (stale.lock present), required checks all pass -> PASSED.
    (staging / "state" / "stale.lock").write_bytes(b"lock")

    results = [evaluate_file_assertion(a, staging, plan.run_id) for a in plan.assertions]
    assert [r.status for r in results] == [
        AssertionStatus.PASS,
        AssertionStatus.FAIL,
        AssertionStatus.PASS,
        AssertionStatus.PASS,
    ]

    t0 = datetime(2026, 12, 6, 8, 0, 0, tzinfo=timezone.utc)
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
    assert sm.summary.required_passed == 3
    assert sm.summary.optional_failed == 1
