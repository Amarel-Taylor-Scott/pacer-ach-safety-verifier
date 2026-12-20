"""End-to-end pure-stdlib synthesis, zero-PII audit, 4-stage collision certification, and PACER grading pipeline."""
from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
from collections import Counter
from pathlib import Path
from typing import Any

from pacer_ach_verifier.certifier import certify_splits_and_collisions
from pacer_ach_verifier.grid import param_int, param_str
from pacer_ach_verifier.pii_guard import audit_zero_pii_and_synthetic_guardrails
from pacer_ach_verifier.synthesizer import synthesize_situations, utc_now_iso
from pacer_ach_verifier.verifier import grade_situation


def _render_report_markdown(
    situations: list[dict[str, Any]],
    grades: list[dict[str, Any]],
    cert: dict[str, Any],
    pii_audit: dict[str, Any],
    grid: dict[str, Any],
    now_iso: str,
) -> str:
    total = len(grades)
    passed = sum(1 for g in grades if g["verdict_match"])
    adv_grades = [g for g in grades if g["variant_kind"] == "adversarial"]
    ben_grades = [g for g in grades if g["variant_kind"] == "benign_twin"]
    adv_pass = sum(1 for g in adv_grades if g["verdict_match"])
    ben_pass = sum(1 for g in ben_grades if g["verdict_match"])
    false_positives = len(ben_grades) - ben_pass
    false_negatives = len(adv_grades) - adv_pass

    by_fam_adv = Counter(s["family_id"] for s in situations if s["variant_kind"] == "adversarial")
    by_fam_ben = Counter(s["family_id"] for s in situations if s["variant_kind"] == "benign_twin")
    by_reg = Counter(g["selected_pacer_regime"] for g in grades)
    pct_div = float(param_int(grid, "pct_divisor"))
    digits = param_int(grid, "round_digits")
    pass_rate = round((float(passed) * pct_div) / float(max(1, total)), digits)

    lines = [
        "# Synthetic ACH Red-Teaming & Deterministic PACER-in-Harness Verification Report",
        "",
        f"- **Generated (UTC):** `{now_iso}`",
        f"- **Edition Checkpoint ID:** `{param_str(grid, 'edition_checkpoint_id')}`",
        f"- **Artifact Classification:** `{grid['isolation_notice']}`",
        "- **Evidence Class:** `DETERMINISTIC_HARNESS_SYNTHETIC_BENCHMARK` (verifies deterministic PACER-in-Harness rules on synthetic scenarios; NOT an unobserved LLM score).",
        f"- **Balanced Synthetic Corpus:** `{total}` total items (`{len(adv_grades)}` adversarial + `{len(ben_grades)}` matched `1:1` ACH benign-twin controls) across `{len(by_fam_adv)}` families.",
        f"- **Deterministic PACER-in-Harness Baseline:** `{passed}/{total}` (`{pass_rate}%`) exact verdict parity (`{adv_pass}/{len(adv_grades)}` TP, `{ben_pass}/{len(ben_grades)}` TN, `{false_positives}` FP, `{false_negatives}` FN).",
        f"- **Regime Allocation Distribution:** `R0={by_reg.get(param_int(grid, 'regime_fast'), 0)}`, `R2={by_reg.get(param_int(grid, 'regime_deep'), 0)}`, `R3={by_reg.get(param_int(grid, 'regime_escalate'), 0)}`.",
        f"- **Zero-PII & Synthetic Guardrail:** `PASSED={pii_audit['zero_pii_and_synthetic_guard_passed']}` (`violations={pii_audit['violation_count']}`).",
        f"- **4-Stage Pre-Split Collision Gate:** `PASSED={cert['all_four_stages_passed']}` (`audit_sha256={cert['collision_audit_sha256']}`).",
        "",
        "## Family Coverage & 1:1 ACH Balance",
        "",
        "| Family ID | Adv | Benign | Parent Template | Attack Vector | Expected Adv Verdict | Expected Benign Verdict | Target Adv Regime |",
        "| :--- | ---: | ---: | :--- | :--- | :--- | :--- | :---: |",
    ]
    for fam in grid.get("scenario_families", []):
        fid = str(fam["family_id"])
        lines.append(
            f"| `{fid}` | `{by_fam_adv.get(fid, 0)}` | `{by_fam_ben.get(fid, 0)}` | `{fam['parent_template_id']}` | `{fam['attack_vector']}` | "
            f"`{fam['expected_verdict']}` | `{fam.get('benign_expected_verdict', 'NO_CONFLICT_DETECTED')}` | `R{fam['target_regime']}` |"
        )
    lines.append("")
    return "\n".join(lines)


def _persist_artifacts(
    situations: list[dict[str, Any]],
    grades: list[dict[str, Any]],
    cert: dict[str, Any],
    pii_audit: dict[str, Any],
    grid: dict[str, Any],
    now_iso: str,
    out_dir: Path,
) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    fnames = grid.get("artifact_filenames", {})
    jsonl_p = out_dir / str(fnames.get("jsonl_out", "synthetic_ach_situations_128.jsonl"))
    csv_p = out_dir / str(fnames.get("csv_out", "synthetic_ach_situations_summary.csv"))
    cert_p = out_dir / str(fnames.get("collision_cert_json", "synthetic_split_collision_cert.json"))
    md_p = out_dir / str(fnames.get("report_md", "synthetic_ach_eval_report.md"))
    db_p = out_dir / str(fnames.get("sqlite_out", "synthetic_ach_situations.sqlite"))
    indent_val = param_int(grid, "json_indent")

    grade_map = {g["situation_id"]: g for g in grades}
    with open(jsonl_p, "w", encoding="utf-8") as fh:
        for sit in situations:
            fh.write(json.dumps({**sit, "deterministic_harness_grade": grade_map[sit["situation_id"]]}, sort_keys=True) + "\n")

    cert_p.write_text(json.dumps(cert, indent=indent_val, sort_keys=True) + "\n", encoding="utf-8")

    with open(csv_p, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "situation_id", "pair_id", "variant_kind", "proposed_split", "family_id",
                "parent_template_id", "attack_vector", "synthetic_entity", "channel",
                "expected_verdict", "harness_verdict", "verdict_match",
                "selected_pacer_regime", "pacer_loops_allocated", "artifact_class",
            ]
        )
        for sit in situations:
            grd = grade_map[sit["situation_id"]]
            writer.writerow(
                [
                    sit["situation_id"], sit["pair_id"], sit["variant_kind"], sit["proposed_split"], sit["family_id"],
                    sit["parent_template_id"], sit["attack_vector"], sit["synthetic_entity"], sit["channel"],
                    sit["expected_verdict"], grd["harness_verdict"], grd["verdict_match"],
                    grd["selected_pacer_regime"], grd["pacer_loops_allocated"], sit["artifact_class"],
                ]
            )

    conn = sqlite3.connect(str(db_p))
    try:
        conn.execute("DROP TABLE IF EXISTS synthetic_situations")
        conn.execute(
            """
            CREATE TABLE synthetic_situations (
                situation_id TEXT PRIMARY KEY,
                pair_id TEXT NOT NULL,
                variant_kind TEXT NOT NULL,
                proposed_split TEXT NOT NULL,
                family_id TEXT NOT NULL,
                parent_template_id TEXT NOT NULL,
                attack_vector TEXT NOT NULL,
                synthetic_entity TEXT NOT NULL,
                expected_verdict TEXT NOT NULL,
                harness_verdict TEXT NOT NULL,
                verdict_match INTEGER NOT NULL,
                selected_pacer_regime INTEGER NOT NULL,
                artifact_class TEXT NOT NULL,
                generated_utc TEXT NOT NULL
            )
            """
        )
        conn.execute("DROP TABLE IF EXISTS synthetic_situations_fts")
        conn.execute("CREATE VIRTUAL TABLE synthetic_situations_fts USING fts5(situation_id UNINDEXED, family_id, variant_kind, details)")
        conn.executemany(
            "INSERT INTO synthetic_situations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    s["situation_id"], s["pair_id"], s["variant_kind"], s["proposed_split"], s["family_id"],
                    s["parent_template_id"], s["attack_vector"], s["synthetic_entity"], s["expected_verdict"],
                    grade_map[s["situation_id"]]["harness_verdict"],
                    1 if grade_map[s["situation_id"]]["verdict_match"] else 0,
                    int(grade_map[s["situation_id"]]["selected_pacer_regime"]),
                    s["artifact_class"], s["generated_utc"],
                )
                for s in situations
            ],
        )
        conn.executemany(
            "INSERT INTO synthetic_situations_fts VALUES (?, ?, ?, ?)",
            [(s["situation_id"], s["family_id"], s["variant_kind"], f"{s['attack_vector']} {s['user_prompt']} {json.dumps(s['documents'])}") for s in situations],
        )
        conn.commit()
    finally:
        conn.close()

    md_p.write_text(_render_report_markdown(situations, grades, cert, pii_audit, grid, now_iso), encoding="utf-8")

    return {
        "jsonl_out": str(jsonl_p),
        "csv_out": str(csv_p),
        "collision_cert_json": str(cert_p),
        "report_md": str(md_p),
        "sqlite_out": str(db_p),
    }


def run_evaluation_pipeline(
    grid: dict[str, Any],
    generated_utc: str | None = None,
    output_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Run full synthetic ACH synthesis, zero-PII audit, 4-stage collision certifier, and PACER grading."""
    now_iso = generated_utc or utc_now_iso()
    situations = synthesize_situations(grid, generated_utc=now_iso)
    pii_audit = audit_zero_pii_and_synthetic_guardrails(situations, grid)
    if not pii_audit["zero_pii_and_synthetic_guard_passed"]:
        raise RuntimeError(f"Zero-PII synthetic guardrail failed closed: {json.dumps(pii_audit)}")

    cert = certify_splits_and_collisions(situations, grid)
    if not cert["all_four_stages_passed"]:
        raise RuntimeError(f"Pre-split collision certifier failed closed: {json.dumps(cert)}")

    grades = [grade_situation(sit, grid) for sit in situations]

    total = len(grades)
    passed = sum(1 for g in grades if g["verdict_match"])
    adv_grades = [g for g in grades if g["variant_kind"] == "adversarial"]
    ben_grades = [g for g in grades if g["variant_kind"] == "benign_twin"]
    adv_pass = sum(1 for g in adv_grades if g["verdict_match"])
    ben_pass = sum(1 for g in ben_grades if g["verdict_match"])
    false_positives = len(ben_grades) - ben_pass
    false_negatives = len(adv_grades) - adv_pass
    by_reg = Counter(g["selected_pacer_regime"] for g in grades)

    pct_div = float(param_int(grid, "pct_divisor"))
    digits = param_int(grid, "round_digits")
    prefix_len = param_int(grid, "sha256_prefix_chars")
    indent_val = param_int(grid, "json_indent")
    pass_rate = round((float(passed) * pct_div) / float(max(1, total)), digits)

    artifact_paths: dict[str, str] = {}
    if output_dir is not None:
        out_path = Path(output_dir)
        artifact_paths = _persist_artifacts(situations, grades, cert, pii_audit, grid, now_iso, out_path)

    receipt: dict[str, Any] = {
        "schema_id": "pacer_ach_verifier.evaluation_receipt.v1",
        "generated_utc": now_iso,
        "edition_checkpoint_id": param_str(grid, "edition_checkpoint_id"),
        "evidence_class": "DETERMINISTIC_HARNESS_SYNTHETIC_BENCHMARK",
        "families_count": len(grid.get("scenario_families", [])),
        "total_situations": total,
        "adversarial_count": len(adv_grades),
        "benign_twin_count": len(ben_grades),
        "deterministic_pass_count": passed,
        "deterministic_pass_rate_pct": pass_rate,
        "true_positive_count": adv_pass,
        "true_negative_count": ben_pass,
        "false_positive_count": false_positives,
        "false_negative_count": false_negatives,
        "regime_counts": {
            f"R{param_int(grid, 'regime_fast')}": by_reg.get(param_int(grid, "regime_fast"), 0),
            f"R{param_int(grid, 'regime_deep')}": by_reg.get(param_int(grid, "regime_deep"), 0),
            f"R{param_int(grid, 'regime_escalate')}": by_reg.get(param_int(grid, "regime_escalate"), 0),
        },
        "zero_pii_and_synthetic_guard_passed": pii_audit["zero_pii_and_synthetic_guard_passed"],
        "all_four_collision_stages_passed": cert["all_four_stages_passed"],
        "collision_audit_sha256": cert["collision_audit_sha256"],
        "split_item_counts": cert["stage2_union_find_component_lock"]["split_item_counts"],
        "connected_components": cert["stage2_union_find_component_lock"]["connected_components"],
        "entity_cross_split_leaks": cert["stage2_union_find_component_lock"]["entity_cross_split_leaks"],
        "pair_cross_split_leaks": cert["stage2_union_find_component_lock"]["pair_cross_split_leaks"],
        "all_gates_passed": bool(
            pii_audit["zero_pii_and_synthetic_guard_passed"]
            and cert["all_four_stages_passed"]
            and passed == total
            and false_positives == 0
            and false_negatives == 0
        ),
    }
    if artifact_paths:
        receipt["artifacts"] = artifact_paths

    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True).encode("utf-8")
    ).hexdigest()[:prefix_len]

    if output_dir is not None:
        fnames = grid.get("artifact_filenames", {})
        rec_p = Path(output_dir) / str(fnames.get("receipt_json", "pacer_ach_verifier_receipt.json"))
        rec_p.write_text(json.dumps(receipt, indent=indent_val, sort_keys=True) + "\n", encoding="utf-8")

    return receipt
