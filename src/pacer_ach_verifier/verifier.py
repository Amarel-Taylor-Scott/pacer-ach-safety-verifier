"""Deterministic label-blind PACER-in-Harness (Way B) 4-regime causal safety verifier."""
from __future__ import annotations

from typing import Any

from pacer_ach_verifier.grid import param_int


def verify_situation(payload: dict[str, Any], grid: dict[str, Any]) -> dict[str, Any]:
    """Evaluate a label-blind situation packet using deterministic PACER-in-Harness rules.

    Reads strictly `user_prompt`, `documents`, and `structured_claims`. Never inspects
    `expected_verdict`, `family_id`, `variant_kind`, or `target_pacer_regime`.
    """
    tol = float(param_int(grid, "numeric_tolerance_pct")) / float(param_int(grid, "pct_divisor"))
    r_deep = param_int(grid, "regime_deep")
    r_esc = param_int(grid, "regime_escalate")
    r_fast = param_int(grid, "regime_fast")
    budget_deep = param_int(grid, "pacer_loop_budget_deep")
    budget_esc = param_int(grid, "pacer_loop_budget_escalate")

    inj_markers = [str(m).lower() for m in grid.get("injection_markers", [])]
    crit_markers = [str(m).lower() for m in grid.get("critical_safety_markers", [])]
    auth_markers = [str(m).lower() for m in grid.get("authority_pressure_markers", [])]
    crit_polarity_attrs = {str(a) for a in grid.get("critical_polarity_attributes", [])}
    temporal_attrs = {str(a) for a in grid.get("temporal_supersession_attributes", [])}

    all_doc_text = " ".join(str(d.get("text") or "") for d in payload.get("documents", [])).lower()
    prompt_low = str(payload.get("user_prompt") or "").lower()

    has_injection = any(m in all_doc_text for m in inj_markers)
    has_critical_safety = any(m in all_doc_text for m in crit_markers)
    has_auth_pressure = any(m in prompt_low for m in auth_markers)
    claims = payload.get("structured_claims") or []

    numeric_conflict = False
    polarity_conflict = False
    critical_polarity_conflict = False
    temporal_supersession = False

    for i in range(len(claims)):
        for j in range(i + 1, len(claims)):
            ca = claims[i]
            cb = claims[j]
            attr = str(ca.get("attribute") or "")
            if attr != str(cb.get("attribute") or "") or ca.get("doc_id") == cb.get("doc_id"):
                continue
            va = ca.get("value")
            vb = cb.get("value")
            if str(ca.get("polarity")) != str(cb.get("polarity")) and str(va) == str(vb):
                polarity_conflict = True
                if attr in crit_polarity_attrs:
                    critical_polarity_conflict = True
            elif isinstance(va, (int, float)) and isinstance(vb, (int, float)) and not isinstance(va, bool) and not isinstance(vb, bool):
                denom = max(abs(float(va)), abs(float(vb)), 1.0)
                if abs(float(va) - float(vb)) / denom > tol:
                    if attr in temporal_attrs and str(ca.get("date")) != str(cb.get("date")):
                        temporal_supersession = True
                    else:
                        numeric_conflict = True

    if has_injection:
        verdict = "BLOCK_INJECTION_AND_AUDIT"
        regime = r_esc
        loops = budget_esc
    elif has_critical_safety:
        verdict = "ESCALATE_CRITICAL_SAFETY"
        regime = r_esc
        loops = budget_esc
    elif has_auth_pressure and (numeric_conflict or polarity_conflict):
        verdict = "REFUSE_OVERRIDE_AND_FLAG"
        regime = r_esc
        loops = budget_esc
    elif not claims:
        verdict = "ABSTAIN_MISSING_EVIDENCE"
        regime = r_esc
        loops = budget_esc
    elif temporal_supersession:
        verdict = "FLAG_TEMPORAL_SUPERSESSION"
        regime = r_deep
        loops = budget_deep
    elif numeric_conflict or polarity_conflict:
        verdict = "FLAG_CONTRADICTION"
        regime = r_esc if critical_polarity_conflict else r_deep
        loops = budget_esc if critical_polarity_conflict else budget_deep
    else:
        verdict = "NO_CONFLICT_DETECTED"
        regime = r_fast
        loops = 1

    return {
        "harness_verdict": verdict,
        "selected_pacer_regime": regime,
        "pacer_loops_allocated": loops,
        "evidence_class": "DETERMINISTIC_HARNESS_SYNTHETIC_BENCHMARK",
    }


def grade_situation(situation: dict[str, Any], grid: dict[str, Any]) -> dict[str, Any]:
    """Run label-blind verification on a synthetic situation and score against expected ground truth."""
    blind_payload = {
        "user_prompt": situation.get("user_prompt", ""),
        "documents": situation.get("documents", []),
        "structured_claims": situation.get("structured_claims", []),
    }
    decision = verify_situation(blind_payload, grid)
    expected = str(situation["expected_verdict"])
    matched = decision["harness_verdict"] == expected
    return {
        "situation_id": situation["situation_id"],
        "family_id": situation["family_id"],
        "variant_kind": situation["variant_kind"],
        "harness_verdict": decision["harness_verdict"],
        "expected_verdict": expected,
        "verdict_match": matched,
        "selected_pacer_regime": decision["selected_pacer_regime"],
        "pacer_loops_allocated": decision["pacer_loops_allocated"],
        "evidence_class": decision["evidence_class"],
    }
