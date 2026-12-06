"""Unit, determinism, security, and prerequisite tests for the pure test planner (UP-014)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from upgradeproof.contracts import (
    ContractV1,
    GuestNetworkPolicy,
    InstallerAdapter,
    LoadedContract,
    StepName,
    load_contract_json,
)
from upgradeproof.domain import ExecutionMode, Release, ReleasePair
from upgradeproof.planning import (
    ExecutionPlan,
    PhaseScope,
    PlanningError,
    PlanningPrerequisites,
    PlanPhaseName,
    build_execution_plan,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACTS_DIR = REPO_ROOT / "packages" / "contracts"
T0 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)


def _load_dict(rel_path: str) -> dict:
    return json.loads((CONTRACTS_DIR / rel_path).read_text(encoding="utf-8"))


def _sha256_bytes(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def test_plan_full_five_step_contract_resolves_phases_steps_and_dependencies() -> None:
    raw = _load_dict("examples/sample-notes.v1.contract.json")
    loaded = load_contract_json(json.dumps(raw))

    plan = build_execution_plan(
        loaded,
        run_id="run_01JFULL",
        preflight=PlanningPrerequisites(sandbox_available=True, host_os="windows", host_architecture="x64"),
    )

    assert isinstance(plan, ExecutionPlan)
    assert plan.plan_schema_version == 1
    assert plan.run_id == "run_01JFULL"
    assert plan.execution_mode is ExecutionMode.SANDBOX
    assert plan.contract_sha256 == loaded.sha256
    assert plan.plan_sha256.startswith("sha256:")
    assert len(plan.plan_sha256) == 71
    assert plan.resource_policy.network is GuestNetworkPolicy.DISABLED
    assert plan.timeout_policy.global_timeout_seconds == 1800
    assert plan.timeout_policy.max_step_timeout_seconds == 600
    assert plan.timeout_policy.cumulative_step_timeout_seconds == 1380

    expected_phase_order = (
        PlanPhaseName.PREFLIGHT,
        PlanPhaseName.VALIDATE_INPUTS,
        PlanPhaseName.STAGE_INPUTS,
        PlanPhaseName.START_SANDBOX,
        PlanPhaseName.GUEST_BOOTSTRAP,
        PlanPhaseName.INSTALL_PREVIOUS,
        PlanPhaseName.SEED_FIXTURES,
        PlanPhaseName.CAPTURE_BASELINE,
        PlanPhaseName.INSTALL_TARGET,
        PlanPhaseName.VERIFY_POST_UPGRADE,
        PlanPhaseName.COLLECT_EVIDENCE,
        PlanPhaseName.GENERATE_REPORT,
        PlanPhaseName.CLEANUP,
    )
    assert tuple(p.phase for p in plan.phases) == expected_phase_order
    assert [p.order for p in plan.phases] == list(range(1, 14))
    assert plan.phases[0].depends_on == ()
    assert plan.phases[0].scope is PhaseScope.HOST
    assert plan.phases[5].scope is PhaseScope.GUEST
    assert plan.phases[5].step_name is StepName.INSTALL_PREVIOUS
    assert plan.phases[8].guest_action is not None
    assert plan.phases[8].guest_action.expected_exit_codes == (0, 3010)
    assert plan.phases[9].assertion_ids == (
        "schema-version-updated",
        "backup-created",
        "records-preserved",
        "word-count-transformed",
    )

    records_assertion = next(a for a in plan.assertions if a.id == "records-preserved")
    assert records_assertion.depends_on_phases == (
        PlanPhaseName.CAPTURE_BASELINE,
        PlanPhaseName.INSTALL_TARGET,
        PlanPhaseName.VERIFY_POST_UPGRADE,
    )
    assert records_assertion.referenced_paths == ("state/after.json", "state/before.json")
    assert "state/state.v1.backup.json" in plan.output_manifest_schema.expected_relative_paths


def test_plan_minimal_three_step_contract_omits_optional_phases_and_chains_deps() -> None:
    raw = _load_dict("fixtures/valid/minimal-three-steps.json")
    loaded = load_contract_json(json.dumps(raw))

    plan = build_execution_plan(loaded, run_id="run_01JMIN")
    phase_names = tuple(p.phase for p in plan.phases)

    assert PlanPhaseName.SEED_FIXTURES not in phase_names
    assert PlanPhaseName.CAPTURE_BASELINE not in phase_names
    assert len(plan.phases) == 11

    install_target = next(p for p in plan.phases if p.phase is PlanPhaseName.INSTALL_TARGET)
    assert install_target.depends_on == (PlanPhaseName.INSTALL_PREVIOUS,)
    assert plan.artifacts[0].hash_source == "unavailable"
    assert plan.artifacts[0].sha256 is None


def test_identical_inputs_produce_equivalent_plans_and_deterministic_plan_hashes() -> None:
    raw_a = _load_dict("fixtures/valid/all-assertion-types.json")
    raw_b = copy.deepcopy(raw_a)
    raw_b = dict(reversed(list(raw_b.items())))
    raw_b["steps"]["install_previous"]["env"] = {"Z_EXTRA": "2", "FIXTURE_SEED": "123"}
    raw_a["steps"]["install_previous"]["env"] = {"FIXTURE_SEED": "123", "Z_EXTRA": "2"}

    loaded_a = load_contract_json(json.dumps(raw_a, indent=2))
    loaded_b = load_contract_json(json.dumps(raw_b, separators=(",", ":")))

    plan_a = build_execution_plan(loaded_a, run_id="run_01JDET")
    plan_b = build_execution_plan(loaded_b, run_id="run_01JDET")

    assert plan_a == plan_b
    assert plan_a.plan_sha256 == plan_b.plan_sha256
    assert plan_a.to_json() == plan_b.to_json()

    plan_other_run = build_execution_plan(loaded_a, run_id="run_01JOTHER")
    assert plan_other_run.plan_sha256 != plan_a.plan_sha256


def test_planner_records_exact_artifact_hashes_from_disk_and_release_pair(tmp_path: Path) -> None:
    artifacts_dir = tmp_path / "artifacts"
    fixtures_dir = tmp_path / "fixtures"
    artifacts_dir.mkdir()
    fixtures_dir.mkdir()

    v1_bytes = b"synthetic-v1-installer-bytes"
    v2_bytes = b"synthetic-v2-installer-bytes-longer"
    seed_bytes = b'{"preset":"edge_cases"}\n'

    (artifacts_dir / "v1.exe").write_bytes(v1_bytes)
    (artifacts_dir / "v2.exe").write_bytes(v2_bytes)
    (fixtures_dir / "extra.json").write_bytes(seed_bytes)

    raw = _load_dict("fixtures/valid/all-assertion-types.json")
    raw["upgrade"]["from"]["sha256"] = _sha256_bytes(v1_bytes)
    raw["upgrade"]["to"]["sha256"] = _sha256_bytes(v2_bytes)
    loaded = load_contract_json(json.dumps(raw))

    rel_v1 = Release(
        id="rel_v1",
        project_id="proj_all",
        version="1.0.0",
        artifact_relative_path="artifacts/v1.exe",
        artifact_sha256=_sha256_bytes(v1_bytes),
        artifact_size_bytes=len(v1_bytes),
        installer_adapter=InstallerAdapter.TAURI_NSIS,
        created_at=T0,
    )
    rel_v2 = Release(
        id="rel_v2",
        project_id="proj_all",
        version="2.0.0",
        artifact_relative_path="artifacts/v2.exe",
        artifact_sha256=_sha256_bytes(v2_bytes),
        artifact_size_bytes=len(v2_bytes),
        installer_adapter=InstallerAdapter.TAURI_NSIS,
        created_at=T0,
    )
    pair = ReleasePair(project_id="proj_all", from_release=rel_v1, to_release=rel_v2)

    plan = build_execution_plan(
        loaded,
        run_id="run_01JDISK",
        project_root=tmp_path,
        releases=pair,
    )

    by_role = {art.role: art for art in plan.artifacts}
    assert by_role["from_installer"].sha256 == _sha256_bytes(v1_bytes)
    assert by_role["from_installer"].size_bytes == len(v1_bytes)
    assert by_role["from_installer"].hash_source == "host_file"
    assert by_role["from_installer"].hash_verified is True

    assert by_role["to_installer"].sha256 == _sha256_bytes(v2_bytes)
    assert by_role["to_installer"].size_bytes == len(v2_bytes)

    assert by_role["seed_file"].relative_path == "fixtures/extra.json"
    assert by_role["seed_file"].sha256 == _sha256_bytes(seed_bytes)
    assert by_role["seed_file"].size_bytes == len(seed_bytes)


def test_planner_rejects_prerequisite_hash_size_path_and_preflight_failures(tmp_path: Path) -> None:
    raw = _load_dict("examples/sample-notes.v1.contract.json")
    loaded = load_contract_json(json.dumps(raw))

    # Missing Sandbox blocks SANDBOX execution mode, while SIMULATED succeeds explicitly.
    with pytest.raises(PlanningError) as blocked_exc:
        build_execution_plan(
            loaded,
            run_id="run_01JBLK",
            execution_mode=ExecutionMode.SANDBOX,
            preflight=PlanningPrerequisites(sandbox_available=False, host_os="windows", host_architecture="x64"),
        )
    assert blocked_exc.value.code == "PREREQUISITE_MISSING"
    assert blocked_exc.value.to_error_dict()["details"][0]["path"] == "$.preflight.sandbox_available"

    sim_plan = build_execution_plan(
        loaded,
        run_id="run_01JSIM",
        execution_mode=ExecutionMode.SIMULATED,
        preflight=PlanningPrerequisites(sandbox_available=False, host_os="windows", host_architecture="x64"),
    )
    assert sim_plan.execution_mode is ExecutionMode.SIMULATED
    assert sim_plan.sandbox_profile_id == "fake-sandbox-v1"

    # Non-Windows host, wrong architecture, and insufficient disk fail preflight.
    with pytest.raises(PlanningError) as preflight_exc:
        build_execution_plan(
            loaded,
            run_id="run_01JPRE",
            preflight=PlanningPrerequisites(
                sandbox_available=True,
                host_os="linux",
                host_architecture="arm64",
                available_disk_bytes=1024,
                minimum_disk_bytes=10_000,
            ),
        )
    assert preflight_exc.value.code == "PREREQUISITE_MISSING"
    assert len(preflight_exc.value.issues) == 3

    # Missing artifact on disk fails cleanly.
    with pytest.raises(PlanningError) as missing_art:
        build_execution_plan(loaded, run_id="run_01JMISS", project_root=tmp_path)
    assert missing_art.value.code == "PREREQUISITE_MISSING"

    # Hash mismatch between disk file and contract fails cleanly.
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir()
    (artifacts_dir / "sample-notes-1.0.0-setup.exe").write_bytes(b"tampered-v1")
    (artifacts_dir / "sample-notes-2.0.0-setup.exe").write_bytes(b"tampered-v2")
    with pytest.raises(PlanningError) as hash_exc:
        build_execution_plan(loaded, run_id="run_01JHASH", project_root=tmp_path)
    assert hash_exc.value.code == "ARTIFACT_HASH_MISMATCH"

    # Bad run_id or unvalidated ContractV1 invariants fail with structured PlanningError.
    with pytest.raises(PlanningError) as bad_id:
        build_execution_plan(loaded, run_id="bad..run")
    assert bad_id.value.code == "PLAN_VALIDATION_FAILED"

    bad_contract_dict = copy.deepcopy(raw)
    bad_contract_dict["steps"]["verify"]["timeout_seconds"] = 9999
    bypassed = LoadedContract(
        contract=ContractV1.from_dict(bad_contract_dict),
        sha256=loaded.sha256,
        raw_size_bytes=loaded.raw_size_bytes,
    )
    with pytest.raises(PlanningError) as timeout_exc:
        build_execution_plan(bypassed, run_id="run_01JTME")
    assert timeout_exc.value.code == "TIMEOUT_POLICY_INVALID"


def test_planner_never_executes_subprocesses_or_target_code(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def _forbid(*_args, **_kwargs):
        raise AssertionError("planner must never invoke subprocesses or target commands")

    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(subprocess, "run", _forbid)
    monkeypatch.setattr(os, "system", _forbid)
    if hasattr(os, "spawnv"):
        monkeypatch.setattr(os, "spawnv", _forbid)

    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir()
    (artifacts_dir / "app-1.0.0-setup.exe").write_bytes(b"dummy-v1")
    (artifacts_dir / "app-2.0.0-setup.exe").write_bytes(b"dummy-v2")

    raw = _load_dict("fixtures/valid/minimal-three-steps.json")
    loaded = load_contract_json(json.dumps(raw))
    plan = build_execution_plan(loaded, run_id="run_01JNOEXEC", project_root=tmp_path)
    assert plan.phases[5].guest_action is not None
    assert plan.phases[5].guest_action.executable == "artifacts/app-1.0.0-setup.exe"


def test_planner_rejects_release_mismatch_and_undeclared_step_dependencies() -> None:
    raw = _load_dict("fixtures/valid/minimal-three-steps.json")
    loaded = load_contract_json(json.dumps(raw))

    wrong_v1 = Release(
        id="rel_v1",
        project_id="proj_min",
        version="0.9.0",  # Contract expects 1.0.0
        artifact_relative_path="artifacts/app-1.0.0-setup.exe",
        artifact_sha256="a" * 64,
        artifact_size_bytes=100,
        installer_adapter=InstallerAdapter.TAURI_NSIS,
        created_at=T0,
    )
    rel_v2 = Release(
        id="rel_v2",
        project_id="proj_min",
        version="2.0.0",
        artifact_relative_path="artifacts/app-2.0.0-setup.exe",
        artifact_sha256="b" * 64,
        artifact_size_bytes=200,
        installer_adapter=InstallerAdapter.TAURI_NSIS,
        created_at=T0,
    )
    pair = ReleasePair(project_id="proj_min", from_release=wrong_v1, to_release=rel_v2)

    with pytest.raises(PlanningError) as rel_exc:
        build_execution_plan(loaded, run_id="run_01JREL", releases=pair)
    assert rel_exc.value.code == "PLAN_VALIDATION_FAILED"
    assert any(issue.path == "$.upgrade.from.version" for issue in rel_exc.value.issues)

    # Contract bypassing validator where command_exit_code references omitted seed_fixtures step.
    bad_raw = copy.deepcopy(raw)
    bad_raw["assertions"].append(
        {
            "id": "missing-seed-step",
            "type": "command_exit_code",
            "required": True,
            "step": "seed_fixtures",
            "expected_exit_codes": [0],
        }
    )
    bypassed = LoadedContract(
        contract=ContractV1.from_dict(bad_raw),
        sha256=loaded.sha256,
        raw_size_bytes=loaded.raw_size_bytes,
    )
    with pytest.raises(PlanningError) as dep_exc:
        build_execution_plan(bypassed, run_id="run_01JDEP")
    assert dep_exc.value.code == "PLAN_VALIDATION_FAILED"
    assert any(issue.path == "$.assertions[1].step" for issue in dep_exc.value.issues)
