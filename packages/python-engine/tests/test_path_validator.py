"""Security and boundary tests for safe relative-path validation (UP-012)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from upgradeproof.contracts import ContractValidationError, load_contract_json
from upgradeproof.security import (
    PathValidationError,
    is_reparse_or_symlink,
    resolve_confined_path,
    validate_relative_path,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    ("raw", "expected_posix"),
    [
        ("artifacts/sample-1.0.0-setup.exe", "artifacts/sample-1.0.0-setup.exe"),
        ("artifacts\\sample-1.0.0-setup.exe", "artifacts/sample-1.0.0-setup.exe"),
        ("state/after.json", "state/after.json"),
        ("scripts/sub/verify-state.ps1", "scripts/sub/verify-state.ps1"),
        ("file.json", "file.json"),
    ],
)
def test_valid_relative_paths_normalize_cleanly(raw: str, expected_posix: str) -> None:
    safe = validate_relative_path(raw)
    assert safe.normalized_posix == expected_posix


@pytest.mark.parametrize(
    "unsafe",
    [
        "",
        "   ",
        " artifacts/setup.exe",
        "artifacts/setup.exe ",
        "artifacts/setup.exe\0.txt",
        "artifacts/setup\n.exe",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\Users\\demo\\setup.exe",
        "c:/users/demo/setup.exe",
        "D:relative.exe",
        "\\\\fileserver\\share\\setup.exe",
        "//fileserver/share/setup.exe",
        "\\\\?\\C:\\Windows\\win.ini",
        "\\\\.\\PhysicalDrive0",
        "\\\\?\\UNC\\server\\share\\file.txt",
        "..",
        "../secret.txt",
        "artifacts/../../secret.txt",
        "artifacts\\..\\..\\secret.txt",
        ".",
        "./artifacts/setup.exe",
        "artifacts/./setup.exe",
        "artifacts//setup.exe",
        "artifacts/sub/",
        "artifacts\\sub\\",
        "artifacts/setup.exe:Zone.Identifier",
        "state.json:$DATA",
        "artifacts/CON",
        "artifacts/con.exe",
        "artifacts/Nul.json",
        "artifacts/LPT1.txt",
        "artifacts/com9",
        "artifacts/trailing-dot.",
        "artifacts/dir./file.json",
        "artifacts/dir /file.json",
        "artifacts/bad*glob.json",
        "artifacts/bad<pipe>.json",
    ],
)
def test_unsafe_paths_are_rejected_lexically(unsafe: str) -> None:
    with pytest.raises(PathValidationError):
        validate_relative_path(unsafe)


def test_case_insensitive_windows_confinement_and_sibling_prefix_safety(
    tmp_path: Path,
) -> None:
    root = tmp_path / "StageRoot"
    root.mkdir()
    sibling = tmp_path / "StageRoot_evil"
    sibling.mkdir()
    (sibling / "secret.txt").write_text("do-not-read", encoding="utf-8")

    artifacts = root / "Artifacts"
    artifacts.mkdir()
    target = artifacts / "Setup.exe"
    target.write_bytes(b"placeholder")

    # Different casing resolves cleanly on Windows NTFS while staying strictly inside root.
    resolved = resolve_confined_path(root, "artifacts/setup.exe", require_exists=True)
    assert os.path.normcase(str(resolved)) == os.path.normcase(str(target.resolve()))

    # Non-existent future output path inside an existing directory resolves inside root.
    future = resolve_confined_path(root, "artifacts\\nested\\out.json", require_exists=False)
    assert os.path.normcase(str(future)).startswith(os.path.normcase(str(root.resolve())))

    # Missing required target fails when require_exists=True.
    with pytest.raises(PathValidationError):
        resolve_confined_path(root, "artifacts/missing.json", require_exists=True)

    # Resolving against root itself ("." rejected lexically) fails.
    with pytest.raises(PathValidationError):
        resolve_confined_path(root, ".", require_exists=True)


@pytest.mark.skipif(os.name != "nt", reason="Windows NTFS junction test")
def test_windows_ntfs_junction_escape_is_detected_and_rejected(tmp_path: Path) -> None:
    import _winapi

    root = tmp_path / "stage_root"
    root.mkdir()
    outside = tmp_path / "outside_secret_dir"
    outside.mkdir()
    (outside / "secret.txt").write_text("host-secret", encoding="utf-8")

    junction_inside = root / "linked_dir"
    _winapi.CreateJunction(str(outside), str(junction_inside))
    assert is_reparse_or_symlink(junction_inside)

    # Even though "linked_dir/secret.txt" is lexically valid, disk inspection catches the junction.
    assert validate_relative_path("linked_dir/secret.txt").normalized_posix == "linked_dir/secret.txt"

    with pytest.raises(PathValidationError) as exc_info:
        resolve_confined_path(root, "linked_dir/secret.txt", require_exists=True)
    assert "reparse" in exc_info.value.reason.lower() or "symlink" in exc_info.value.reason.lower()

    # Even non-existent leaf under an existing junction must be rejected!
    with pytest.raises(PathValidationError):
        resolve_confined_path(root, "linked_dir/new_output.json", require_exists=False)


def test_symlink_escape_is_detected_when_symlinks_supported(tmp_path: Path) -> None:
    root = tmp_path / "stage_root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_file = outside / "escape.txt"
    outside_file.write_text("escape", encoding="utf-8")

    link_path = root / "sym.txt"
    try:
        link_path.symlink_to(outside_file)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"File symlinks require elevated/developer privilege here: {exc}")

    with pytest.raises(PathValidationError):
        resolve_confined_path(root, "sym.txt", require_exists=True)


def test_simulated_symlink_and_sibling_prefix_escape_are_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import stat as stat_mod

    root = tmp_path / "StageRoot"
    root.mkdir()
    sibling = tmp_path / "StageRoot_evil"
    sibling.mkdir()
    secret = sibling / "secret.txt"
    secret.write_text("secret", encoding="utf-8")
    legit_dir = root / "sub"
    legit_dir.mkdir()
    legit_file = legit_dir / "item.txt"
    legit_file.write_text("ok", encoding="utf-8")

    real_lstat = os.lstat

    class FakeSymlinkStat:
        st_mode = stat_mod.S_IFLNK | 0o777
        st_file_attributes = 0

    # 1) Simulate POSIX/Windows S_IFLNK detection regardless of OS symlink privilege.
    monkeypatch.setattr(
        os,
        "lstat",
        lambda p: FakeSymlinkStat() if Path(p) == legit_file else real_lstat(p),
    )
    assert is_reparse_or_symlink(legit_file)
    with pytest.raises(PathValidationError) as sym_exc:
        resolve_confined_path(root, "sub/item.txt", require_exists=True)
    assert "symlink" in sym_exc.value.reason.lower()

    # 2) Simulate canonical resolution escaping into a sibling directory sharing a string prefix
    #    ("StageRoot_evil" starts with "StageRoot", which naive prefix checks miss).
    monkeypatch.setattr(os, "lstat", real_lstat)
    real_realpath = os.path.realpath
    monkeypatch.setattr(
        os.path,
        "realpath",
        lambda p, strict=False: str(secret)
        if Path(p) == legit_file
        else real_realpath(p, strict=strict),
    )
    with pytest.raises(PathValidationError) as prefix_exc:
        resolve_confined_path(root, "sub/item.txt", require_exists=True)
    assert "escapes permitted root" in prefix_exc.value.reason.lower()


def test_root_symlink_or_junction_is_rejected_by_default(tmp_path: Path) -> None:
    if os.name != "nt":
        pytest.skip("Windows NTFS junction test")
    import _winapi

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    (real_dir / "state.json").write_text("{}", encoding="utf-8")
    junction_root = tmp_path / "junction_root"
    _winapi.CreateJunction(str(real_dir), str(junction_root))

    with pytest.raises(PathValidationError) as exc_info:
        resolve_confined_path(junction_root, "state.json", require_exists=True)
    assert "root" in exc_info.value.reason.lower()


def test_contract_loader_rejects_windows_reserved_device_names_via_path_validator() -> None:
    sample_path = (
        REPO_ROOT / "packages" / "contracts" / "examples" / "sample-notes.v1.contract.json"
    )
    data = json.loads(sample_path.read_text(encoding="utf-8"))
    data["upgrade"]["from"]["artifact"] = "artifacts/CON.exe"
    with pytest.raises(ContractValidationError) as exc_info:
        load_contract_json(json.dumps(data))
    assert any(
        issue.path == "$.upgrade.from.artifact" and "reserved" in issue.reason.lower()
        for issue in exc_info.value.issues
    )
