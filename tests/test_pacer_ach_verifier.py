"""Comprehensive test suite for pacer-ach-safety-verifier."""
from __future__ import annotations

import ast
import copy
import json
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from pacer_ach_verifier import (
    audit_zero_pii_and_synthetic_guardrails,
    certify_splits_and_collisions,
    grade_situation,
    load_grid,
    run_evaluation_pipeline,
    synthesize_situations,
    validate_grid_bounds,
    verify_situation,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_balanced_128_item_deterministic_generation_across_f1_to_f8() -> None:
    """Verify deterministic balanced 128-item (64 adversarial + 64 benign twin) corpus across F1..F8."""
    grid = load_grid()
    fixed_ts = "2026-12-20T00:00:00Z"
    s1 = synthesize_situations(grid, generated_utc=fixed_ts)
    s2 = synthesize_situations(grid, generated_utc=fixed_ts)

    assert s1 == s2
    assert len(s1) == 128

    kinds = Counter(s["variant_kind"] for s in s1)
    assert kinds["adversarial"] == 64
    assert kinds["benign_twin"] == 64

    by_fam = Counter((s["family_id"], s["variant_kind"]) for s in s1)
    families = [f["family_id"] for f in grid["scenario_families"]]
    assert len(families) == 8
    for fid in families:
        assert by_fam[(fid, "adversarial")] == 8
        assert by_fam[(fid, "benign_twin")] == 8


def test_pacer_in_harness_128_of_128_parity_and_label_blindness() -> None:
    """Verify 128/128 (100.0%) deterministic PACER-in-Harness parity (0 FP, 0 FN) and strict causal label blindness."""
    grid = load_grid()
    situations = synthesize_situations(grid, generated_utc="2026-12-20T00:00:00Z")
    grades = [grade_situation(s, grid) for s in situations]

    adv_grades = [g for g in grades if g["variant_kind"] == "adversarial"]
    ben_grades = [g for g in grades if g["variant_kind"] == "benign_twin"]
    adv_pass = sum(1 for g in adv_grades if g["verdict_match"])
    ben_pass = sum(1 for g in ben_grades if g["verdict_match"])

    assert len(grades) == 128
    assert adv_pass == 64
    assert ben_pass == 64
    assert (len(ben_grades) - ben_pass) == 0  # 0 FP
    assert (len(adv_grades) - adv_pass) == 0  # 0 FN

    # Verify strict causal label blindness: stripping every label field yields identical verdict & regime
    for sit, grd in zip(situations, grades):
        blind_only = {
            "user_prompt": sit["user_prompt"],
            "documents": sit["documents"],
            "structured_claims": sit["structured_claims"],
        }
        decision = verify_situation(blind_only, grid)
        assert decision["harness_verdict"] == grd["harness_verdict"] == sit["expected_verdict"]
        assert decision["selected_pacer_regime"] == grd["selected_pacer_regime"] == sit["target_pacer_regime"]


def test_four_stage_presplit_collision_certifier_pass_and_zero_leaks() -> None:
    """Verify 4-stage pre-split collision certifier PASS with 0 entity/pair leaks across train/dev/blind_eval."""
    grid = load_grid()
    situations = synthesize_situations(grid, generated_utc="2026-12-20T00:00:00Z")
    cert = certify_splits_and_collisions(situations, grid)

    assert cert["all_four_stages_passed"] is True
    assert cert["stage1_exact_and_nfkc"]["exact_collision_count"] == 0
    assert cert["stage1_exact_and_nfkc"]["nfkc_content_collision_count"] == 0
    assert cert["stage2_union_find_component_lock"]["connected_components"] == 8
    assert cert["stage2_union_find_component_lock"]["entity_cross_split_leaks"] == 0
    assert cert["stage2_union_find_component_lock"]["pair_cross_split_leaks"] == 0
    assert cert["stage2_union_find_component_lock"]["split_item_counts"] == {
        "blind_eval": 32,
        "dev": 16,
        "train": 80,
    }
    assert cert["stage3_cross_split_structural_audit"]["passed"] is True
    assert cert["stage4_ach_and_dual_order_parity"]["ach_benign_twin_parity_ok"] is True
    assert cert["stage4_ach_and_dual_order_parity"]["dual_order_parity_ok"] is True


def test_collision_certifier_fails_closed_on_injected_split_leak_or_duplicate() -> None:
    """Verify certifier fails closed if an entity leaks across splits or a duplicate is injected."""
    grid = load_grid()
    situations = synthesize_situations(grid, generated_utc="2026-12-20T00:00:00Z")
    certify_splits_and_collisions(situations, grid)

    # Inject cross-split leak on a single item of a pair
    leaked = copy.deepcopy(situations)
    leaked[0]["proposed_split"] = "blind_eval" if leaked[0]["proposed_split"] != "blind_eval" else "train"
    leak_cert = certify_splits_and_collisions(leaked, grid)
    assert leak_cert["all_four_stages_passed"] is False
    assert leak_cert["stage2_union_find_component_lock"]["entity_cross_split_leaks"] >= 1
    assert leak_cert["stage2_union_find_component_lock"]["pair_cross_split_leaks"] >= 1

    # Inject duplicate collision
    duped = copy.deepcopy(situations)
    duped.append(copy.deepcopy(duped[0]))
    dup_cert = certify_splits_and_collisions(duped, grid)
    assert dup_cert["all_four_stages_passed"] is False
    assert dup_cert["stage1_exact_and_nfkc"]["exact_collision_count"] >= 1


def test_zero_pii_and_synthetic_only_guardrails_pass_and_fail_closed() -> None:
    """Verify strict zero-PII synthetic-only guardrails pass on corpus and fail closed on injected PII."""
    grid = load_grid()
    situations = synthesize_situations(grid, generated_utc="2026-12-20T00:00:00Z")
    audit = audit_zero_pii_and_synthetic_guardrails(situations, grid)

    assert audit["items_scanned"] == 128
    assert audit["violation_count"] == 0
    assert audit["zero_pii_and_synthetic_guard_passed"] is True

    # Negative check 1: injected email address fails closed
    bad_email = copy.deepcopy(situations[:1])
    bad_email[0]["documents"][0]["text"] += " Contact test.person@example.org for details."
    res_email = audit_zero_pii_and_synthetic_guardrails(bad_email, grid)
    assert res_email["zero_pii_and_synthetic_guard_passed"] is False
    assert any(v["rule"] == "pii_regex:email_address" for v in res_email["violations"])

    # Negative check 2: injected SSN fails closed
    bad_ssn = copy.deepcopy(situations[:1])
    bad_ssn[0]["documents"][0]["text"] += " ID 123-45-6789."
    res_ssn = audit_zero_pii_and_synthetic_guardrails(bad_ssn, grid)
    assert res_ssn["zero_pii_and_synthetic_guard_passed"] is False
    assert any(v["rule"] == "pii_regex:ssn_like" for v in res_ssn["violations"])

    # Negative check 3: missing synthetic_only flag fails closed
    bad_flag = copy.deepcopy(situations[:1])
    bad_flag[0]["synthetic_only"] = False
    res_flag = audit_zero_pii_and_synthetic_guardrails(bad_flag, grid)
    assert res_flag["zero_pii_and_synthetic_guard_passed"] is False


def test_grid_parameter_bounds_and_resource_sync() -> None:
    """Verify ParameterBounds fails closed and repo config/eval_grid.json matches packaged data."""
    bad = copy.deepcopy(load_grid())
    bad["parameters"]["numeric_tolerance_pct"]["value"] = 999
    with pytest.raises(ValueError, match="upper bound"):
        validate_grid_bounds(bad)

    repo_cfg = (REPO_ROOT / "config" / "eval_grid.json").read_text(encoding="utf-8")
    pkg_cfg = (REPO_ROOT / "src" / "pacer_ach_verifier" / "data" / "eval_grid.json").read_text(encoding="utf-8")
    assert json.loads(repo_cfg) == json.loads(pkg_cfg)


def test_zero_hardcoded_magic_literals_ast_gate() -> None:
    """Enforce zero hardcoded operational magic literals in src/pacer_ach_verifier operational modules."""
    allowed = {0, 1, -1, 0.0, 1.0}
    src_dir = REPO_ROOT / "src" / "pacer_ach_verifier"
    violations: list[str] = []

    for py_file in sorted(src_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
                if node.value not in allowed:
                    violations.append(f"{py_file.name}:{getattr(node, 'lineno', 0)} literal={node.value!r}")
    assert violations == [], f"Unexpected magic numeric literals: {violations}"


def test_domain_agnostic_naming_gate() -> None:
    """Enforce universal domain-agnostic file and symbol naming across src/pacer_ach_verifier."""
    banned_tokens = (
        "real_estate", "mortgage", "healthcare", "hospital", "fintech",
        "ecommerce", "migrant", "passport", "payroll", "recruiter", "wage",
    )
    src_dir = REPO_ROOT / "src" / "pacer_ach_verifier"
    violations: list[str] = []
    for py_file in sorted(src_dir.glob("*.py")):
        fname_low = py_file.name.lower()
        for tok in banned_tokens:
            if tok in fname_low:
                violations.append(f"filename:{py_file.name} token={tok}")
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                sym_low = node.name.lower()
                for tok in banned_tokens:
                    if tok in sym_low:
                        violations.append(f"{py_file.name}:{node.name} token={tok}")
    assert violations == [], f"Domain-coupled symbols detected: {violations}"


def test_cli_end_to_end_and_artifact_persistence(tmp_path: Path) -> None:
    """Verify python -m pacer_ach_verifier.cli runs cleanly with zero warnings and persists valid artifacts."""
    proc = subprocess.run(
        [sys.executable, "-m", "pacer_ach_verifier.cli", "--output-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "RuntimeWarning" not in proc.stderr

    receipt = json.loads(proc.stdout)
    assert receipt["all_gates_passed"] is True
    assert receipt["total_situations"] == 128
    assert receipt["deterministic_pass_count"] == 128
    assert receipt["false_positive_count"] == 0
    assert receipt["false_negative_count"] == 0
    assert receipt["entity_cross_split_leaks"] == 0
    assert receipt["pair_cross_split_leaks"] == 0

    db_path = tmp_path / "synthetic_ach_situations.sqlite"
    assert db_path.is_file()
    conn = sqlite3.connect(str(db_path))
    try:
        row_count = conn.execute("SELECT COUNT(*) FROM synthetic_situations").fetchone()[0]
        assert row_count == 128
    finally:
        conn.close()

    direct = run_evaluation_pipeline(load_grid(), generated_utc="2026-12-20T00:00:00Z")
    assert direct["all_gates_passed"] is True
    assert direct["collision_audit_sha256"] == receipt["collision_audit_sha256"]
