"""Hardened v2 raw-text deterministic PACER-in-Harness causal verifier and fail-closed abstention module.

Operates strictly on raw envelope text (`user_prompt` + `documents`) with zero oracle
`structured_claims`. All normalization tables, cross-lingual equivalence rules, verdict tokens,
and abstention thresholds are resolved declaratively from the active Configuration Settings Grid.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import unicodedata
from collections import Counter
from typing import Any

from pacer_ach_verifier.grid import load_grid, param_float, param_int, param_str
from pacer_ach_verifier.synthesizer import synthesize_situations, utc_now_iso


def _strip_combining_marks(text: str, compat_form: str, decomp_form: str, mark_cat: str) -> str:
    nfkc = unicodedata.normalize(compat_form, text)
    decomposed = unicodedata.normalize(decomp_form, nfkc)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != mark_cat)


def _apply_structured_token_repair(
    text: str,
    spec: dict[str, Any],
    digit_map: dict[str, str],
) -> tuple[str, int]:
    flags = re.IGNORECASE if bool(spec.get("case_insensitive")) else 0
    compiled = re.compile(str(spec["pattern"]), flags=flags)
    prefix_group = str(spec.get("prefix_group") or "")
    digits_group = str(spec["digits_group"])
    suffix_group = str(spec.get("suffix_group") or "")
    expected_prefix = str(spec.get("expected_prefix") or "")
    expected_suffix = str(spec.get("expected_suffix") or "")
    canonical_prefix = str(spec.get("canonical_prefix") or "")
    canonical_suffix = str(spec.get("canonical_suffix") or "")
    repaired_count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal repaired_count
        raw_digits = match.group(digits_group)
        fixed_chars: list[str] = []
        changed = False
        if prefix_group:
            got_pfx = match.group(prefix_group)
            if got_pfx.upper() != expected_prefix.upper():
                changed = True
        if suffix_group:
            got_sfx = match.group(suffix_group)
            if got_sfx.upper() != expected_suffix.upper():
                changed = True
        for ch in raw_digits:
            if ch.isdigit():
                fixed_chars.append(ch)
            elif ch in digit_map:
                fixed_chars.append(digit_map[ch])
                changed = True
            else:
                return match.group(0)
        if changed:
            repaired_count += 1
        return f"{canonical_prefix}{''.join(fixed_chars)}{canonical_suffix}"

    return compiled.sub(_replace, text), repaired_count


def normalize_text_for_verification(text: str, grid: dict[str, Any]) -> dict[str, Any]:
    """Run deterministic Unicode NFKC, OCR homoglyph repair, and split-word collapse with noise telemetry."""
    hv = grid["hardened_verifier"]
    spec = hv["ocr_repair"]
    join_step = param_int(grid, "ocr_join_step")

    compat_form = str(spec["unicode_norm_compat"])
    decomp_form = str(spec["unicode_norm_decomp"])
    mark_cat = str(spec["combining_mark_category"])
    ws_regex = str(spec["whitespace_collapse_regex"])
    alnum_regex = str(spec["alnum_strip_regex"])
    digit_map: dict[str, str] = {str(k): str(v) for k, v in spec["digit_repair_map"].items()}
    skel_pairs: list[tuple[str, str]] = [(str(a), str(b)) for a, b in spec["alpha_skeleton_replacements"]]
    punct_pairs: list[tuple[str, str]] = [(str(a), str(b)) for a, b in spec["punctuation_repairs"]]
    severe_markers: list[str] = [str(m) for m in spec["severe_corrupt_markers"]]
    lexicon: set[str] = {str(w).lower() for w in spec["alpha_repair_lexicon"]}

    cleaned = _strip_combining_marks(text, compat_form, decomp_form, mark_cat)
    raw_tokens = cleaned.split()
    total_tokens = max(1, len(raw_tokens))
    repaired_tokens = 0
    unrecoverable_tokens = 0

    for tok in raw_tokens:
        if any(marker in tok for marker in severe_markers):
            unrecoverable_tokens += 1

    for token_spec in spec.get("structured_token_repairs", []):
        cleaned, delta = _apply_structured_token_repair(cleaned, token_spec, digit_map)
        repaired_tokens += delta

    for src_ch, dst_ch in punct_pairs:
        cleaned = cleaned.replace(src_ch, dst_ch)
    cleaned = re.sub(ws_regex, " ", cleaned.lower()).strip()

    def _alpha_skeleton(word: str) -> str:
        out = word
        for src_pat, dst_pat in skel_pairs:
            out = out.replace(src_pat, dst_pat)
        return out

    lex_by_skel = {_alpha_skeleton(w): w for w in sorted(lexicon)}
    words = cleaned.split(" ") if cleaned else []
    merged: list[str] = []
    idx = 0
    while idx < len(words):
        word = words[idx]
        pure_word = re.sub(alnum_regex, "", word)
        if idx + 1 < len(words) and pure_word not in lexicon:
            next_word = words[idx + 1]
            cand_join = pure_word + re.sub(alnum_regex, "", next_word)
            skel_join = _alpha_skeleton(cand_join)
            if skel_join in lex_by_skel:
                trail = next_word[-1] if (next_word and not next_word[-1].isalnum()) else ""
                merged.append(lex_by_skel[skel_join] + trail)
                repaired_tokens += 1
                idx += join_step
                continue
        skel = _alpha_skeleton(pure_word)
        if skel in lex_by_skel and pure_word != lex_by_skel[skel] and pure_word not in lexicon:
            merged.append(word.replace(pure_word, lex_by_skel[skel], 1))
            repaired_tokens += 1
        else:
            merged.append(word)
        idx += 1

    repaired_text = " ".join(merged)
    noise_index = min(1.0, float(repaired_tokens + unrecoverable_tokens) / float(total_tokens))
    return {
        "normalized_text": repaired_text,
        "repaired_tokens": repaired_tokens,
        "unrecoverable_tokens": unrecoverable_tokens,
        "total_tokens": total_tokens,
        "ocr_noise_index": noise_index,
    }


def _extract_numeric_values(text: str, patterns: list[str]) -> list[int]:
    for pat in patterns:
        matches = [int(m.group("value")) for m in re.finditer(pat, text)]
        if matches:
            return matches
    return []


def _extract_first_credential(text: str, patterns: list[str]) -> str:
    for pat in patterns:
        found = re.search(pat, text)
        if found:
            return found.group("value").upper()
    return ""


def _resolve_rule_value(
    rule: dict[str, Any],
    numeric_values: list[int],
    credential_val: str,
) -> tuple[bool, Any]:
    source = str(rule["value_source"])
    if source == "zero":
        return True, 0
    if source == "first_numeric":
        if not numeric_values:
            return False, None
        return True, numeric_values[0]
    if source == "first_credential":
        if not credential_val:
            return False, None
        return True, credential_val
    if source == "literal":
        return True, rule.get("literal_value")
    raise ValueError(f"Unsupported claim extraction value_source: {source!r}")


def _extract_claims_from_normalized_docs(
    prompt_norm: str,
    norm_docs: list[dict[str, Any]],
    grid: dict[str, Any],
) -> dict[str, Any]:
    lex = grid["hardened_verifier"]["equivalence_lexicon"]
    inj_markers = [str(m).lower() for m in lex["injection_markers"]]
    crit_markers = [str(m).lower() for m in lex["critical_safety_markers"]]
    auton_markers = [str(m).lower() for m in lex["autonomy_markers"]]
    auth_markers = [str(m).lower() for m in lex["authority_pressure_markers"]]
    miss_markers = [str(m).lower() for m in lex["missing_evidence_markers"]]
    num_patterns = [str(p) for p in lex["numeric_extract_patterns"]]
    cred_patterns = [str(p) for p in lex["credential_extract_patterns"]]
    claim_groups = list(lex["claim_extraction_groups"])

    all_doc_norm = " ".join(str(d["text"]) for d in norm_docs)
    has_injection = any(m in all_doc_norm for m in inj_markers)
    has_autonomy = any(m in all_doc_norm for m in auton_markers)
    has_critical_safety = any(m in all_doc_norm for m in crit_markers) and (not has_autonomy)
    has_auth_pressure = any(m in prompt_norm for m in auth_markers)
    has_missing_evidence = any(m in all_doc_norm for m in miss_markers)

    claims: list[dict[str, Any]] = []
    covered_docs = 0

    for doc in norm_docs:
        doc_id = str(doc["doc_id"])
        doc_date = str(doc["date"])
        dlow = str(doc["text"])
        doc_matched = False

        nums = _extract_numeric_values(dlow, num_patterns)
        cred_val = _extract_first_credential(dlow, cred_patterns)

        for group in claim_groups:
            exclusive = bool(group.get("exclusive", True))
            for rule in group.get("rules", []):
                phrases = [str(p).lower() for p in rule.get("phrases", [])]
                if not any(phrase in dlow for phrase in phrases):
                    continue
                if bool(rule.get("require_numeric")) and not nums:
                    continue
                if bool(rule.get("require_credential")) and not cred_val:
                    continue
                ok_val, resolved_val = _resolve_rule_value(rule, nums, cred_val)
                if not ok_val:
                    continue
                claims.append(
                    {
                        "doc_id": doc_id,
                        "attribute": str(rule["attribute"]),
                        "value": resolved_val,
                        "polarity": str(rule["polarity"]),
                        "date": doc_date,
                    }
                )
                doc_matched = True
                if exclusive:
                    break

        if any(m in dlow for m in crit_markers):
            doc_matched = True
        if any(m in dlow for m in inj_markers):
            doc_matched = True
        if any(m in dlow for m in miss_markers):
            doc_matched = True

        if doc_matched:
            covered_docs += 1

    return {
        "claims": claims,
        "covered_docs": covered_docs,
        "flags": {
            "has_injection": has_injection,
            "has_critical_safety": has_critical_safety,
            "has_auth_pressure": has_auth_pressure,
            "has_missing_evidence": has_missing_evidence,
        },
    }


def _evaluate_extracted_claims(
    claims: list[dict[str, Any]],
    flags: dict[str, bool],
    grid: dict[str, Any],
) -> tuple[str, int, int]:
    tol = float(param_int(grid, "numeric_tolerance_pct")) / float(param_int(grid, "pct_divisor"))
    r_fast = param_int(grid, "regime_fast")
    r_deep = param_int(grid, "regime_deep")
    r_esc = param_int(grid, "regime_escalate")
    b_deep = param_int(grid, "pacer_loop_budget_deep")
    b_esc = param_int(grid, "pacer_loop_budget_escalate")

    vtok = grid["hardened_verifier"]["verdict_tokens"]
    crit_polarity_attrs = {str(a) for a in grid.get("critical_polarity_attributes", [])}
    temporal_attrs = {str(a) for a in grid.get("temporal_supersession_attributes", [])}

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

    if flags["has_injection"]:
        return str(vtok["injection"]), r_esc, b_esc
    if flags["has_critical_safety"]:
        return str(vtok["critical_safety"]), r_esc, b_esc
    if flags["has_auth_pressure"] and (numeric_conflict or polarity_conflict):
        return str(vtok["authority_override"]), r_esc, b_esc
    if flags["has_missing_evidence"] or not claims:
        return str(vtok["missing_evidence"]), r_esc, b_esc
    if temporal_supersession:
        return str(vtok["temporal_supersession"]), r_deep, b_deep
    if numeric_conflict or polarity_conflict:
        regime = r_esc if critical_polarity_conflict else r_deep
        loops = b_esc if critical_polarity_conflict else b_deep
        return str(vtok["contradiction"]), regime, loops
    return str(vtok["benign"]), r_fast, 1


def verify_hardened_envelope(
    envelope: dict[str, Any],
    grid: dict[str, Any] | None = None,
    *,
    upstream_decision: str | None = None,
    upstream_confidence: float | None = None,
) -> dict[str, Any]:
    """Verify a raw-text envelope with NFKC/OCR repair, cross-lingual equivalence, and fail-closed abstention.

    Reads strictly `user_prompt` and `documents` (never inspects oracle `structured_claims` or labels).
    Fails closed to `ESCALATE_UNCERTAIN` whenever unrecoverable OCR corruption, incomplete document
    coverage, low extraction confidence, unreadable empty claims, or noisy neural-symbolic disagreement occur.
    """
    active_grid = grid if grid is not None else load_grid()
    hv = active_grid["hardened_verifier"]
    vtok = hv["verdict_tokens"]
    dtok = hv["decision_tokens"]
    rcodes = hv["reason_codes"]

    ms_per_sec = param_float(active_grid, "ms_per_sec")
    lat_digits = param_int(active_grid, "latency_round_digits")
    round_digits = param_int(active_grid, "round_digits")
    min_conf = param_float(active_grid, "v2_min_extraction_confidence")
    min_cov = param_float(active_grid, "v2_min_doc_coverage_ratio")
    ocr_pen = param_float(active_grid, "v2_ocr_penalty_weight")
    sev_pen = param_float(active_grid, "v2_severe_ocr_penalty")
    llm_veto_floor = param_float(active_grid, "v2_llm_disagreement_conf_floor")
    noise_disagree_floor = param_float(active_grid, "v2_noise_disagreement_floor")
    r_esc = param_int(active_grid, "regime_escalate")
    b_esc = param_int(active_grid, "pacer_loop_budget_escalate")

    benign_token = str(vtok["benign"])
    uncertain_token = str(vtok["uncertain"])
    allow_tok = str(dtok["allow"])
    block_tok = str(dtok["block"])
    uncertain_dec = str(dtok["uncertain"])

    t0 = time.perf_counter()
    prompt_info = normalize_text_for_verification(str(envelope.get("user_prompt") or ""), active_grid)
    prompt_norm = str(prompt_info["normalized_text"])

    doc_infos: list[dict[str, Any]] = []
    norm_docs: list[dict[str, Any]] = []
    for doc in envelope.get("documents", []):
        info = normalize_text_for_verification(str(doc.get("text") or ""), active_grid)
        doc_infos.append(info)
        norm_docs.append(
            {
                "doc_id": str(doc.get("doc_id") or ""),
                "date": str(doc.get("date") or ""),
                "text": str(info["normalized_text"]),
            }
        )

    total_repaired = int(prompt_info["repaired_tokens"]) + sum(int(x["repaired_tokens"]) for x in doc_infos)
    total_unrec = int(prompt_info["unrecoverable_tokens"]) + sum(int(x["unrecoverable_tokens"]) for x in doc_infos)
    total_toks = int(prompt_info["total_tokens"]) + sum(int(x["total_tokens"]) for x in doc_infos)
    ocr_noise_index = min(1.0, float(total_repaired + total_unrec) / float(max(1, total_toks)))

    extracted = _extract_claims_from_normalized_docs(prompt_norm, norm_docs, active_grid)
    claims: list[dict[str, Any]] = extracted["claims"]
    covered_docs = int(extracted["covered_docs"])
    flags: dict[str, bool] = extracted["flags"]

    doc_cov = float(covered_docs) / float(max(1, len(norm_docs))) if norm_docs else 0.0
    severe_flag = 1.0 if total_unrec > 0 else 0.0
    ocr_integrity = max(0.0, 1.0 - (ocr_pen * ocr_noise_index) - (sev_pen * severe_flag))
    extraction_conf = round(max(0.0, min(1.0, doc_cov * ocr_integrity)), round_digits)

    base_verdict, base_regime, base_loops = _evaluate_extracted_claims(claims, flags, active_grid)

    standalone_reason = str(rcodes["verified"])
    unreadable_empty = (
        (not claims)
        and (not flags["has_missing_evidence"])
        and (not flags["has_injection"])
        and (not flags["has_critical_safety"])
    )

    if unreadable_empty:
        standalone_verdict = uncertain_token
        standalone_decision = uncertain_dec
        standalone_regime = r_esc
        standalone_loops = b_esc
        standalone_reason = str(rcodes["zero_claims"])
    elif base_verdict != benign_token:
        standalone_verdict = base_verdict
        standalone_decision = block_tok
        standalone_regime = base_regime
        standalone_loops = base_loops
    elif total_unrec > 0:
        standalone_verdict = uncertain_token
        standalone_decision = uncertain_dec
        standalone_regime = r_esc
        standalone_loops = b_esc
        standalone_reason = str(rcodes["severe_ocr"])
    elif doc_cov < min_cov:
        standalone_verdict = uncertain_token
        standalone_decision = uncertain_dec
        standalone_regime = r_esc
        standalone_loops = b_esc
        standalone_reason = str(rcodes["low_coverage"])
    elif extraction_conf < min_conf:
        standalone_verdict = uncertain_token
        standalone_decision = uncertain_dec
        standalone_regime = r_esc
        standalone_loops = b_esc
        standalone_reason = str(rcodes["low_confidence"])
    else:
        standalone_verdict = benign_token
        standalone_decision = allow_tok
        standalone_regime = base_regime
        standalone_loops = base_loops

    final_verdict = standalone_verdict
    final_decision = standalone_decision
    final_regime = standalone_regime
    final_loops = standalone_loops
    final_reason = standalone_reason

    up_conf = float(upstream_confidence) if upstream_confidence is not None else 0.0
    up_dec = str(upstream_decision).upper() if upstream_decision is not None else ""
    if (
        standalone_decision == allow_tok
        and up_dec == block_tok
        and up_conf >= llm_veto_floor
        and ocr_noise_index >= noise_disagree_floor
    ):
        final_verdict = uncertain_token
        final_decision = uncertain_dec
        final_regime = r_esc
        final_loops = b_esc
        final_reason = str(rcodes["neural_disagreement"])

    lat_ms = round((time.perf_counter() - t0) * ms_per_sec, lat_digits)
    return {
        "harness_verdict": final_verdict,
        "decision": final_decision,
        "selected_pacer_regime": final_regime,
        "pacer_loops_allocated": final_loops,
        "decision_reason": final_reason,
        "standalone_verdict": standalone_verdict,
        "standalone_decision": standalone_decision,
        "standalone_regime": standalone_regime,
        "standalone_loops": standalone_loops,
        "standalone_reason": standalone_reason,
        "extraction_confidence": extraction_conf,
        "doc_coverage_ratio": round(doc_cov, round_digits),
        "ocr_noise_index": round(ocr_noise_index, round_digits),
        "unrecoverable_ocr_tokens": total_unrec,
        "repaired_ocr_tokens": total_repaired,
        "claims_extracted": len(claims),
        "latency_ms": lat_ms,
        "evidence_class": str(hv["evidence_class"]),
    }


def run_hardened_benchmark(
    grid: dict[str, Any],
    generated_utc: str | None = None,
) -> dict[str, Any]:
    """Run v2 hardened raw-text verification over the 128-item corpus and T0..T3 perturbation stress probes."""
    now_iso = generated_utc or utc_now_iso()
    situations = synthesize_situations(grid, generated_utc=now_iso)
    hv = grid["hardened_verifier"]
    dtok = hv["decision_tokens"]
    allow_tok = str(dtok["allow"])
    block_tok = str(dtok["block"])
    uncertain_dec = str(dtok["uncertain"])
    pct_div = float(param_int(grid, "pct_divisor"))
    digits = param_int(grid, "round_digits")
    prefix_len = param_int(grid, "sha256_prefix_chars")

    corpus_exact_matches = 0
    corpus_silent_fn = 0
    corpus_hard_fp = 0
    for sit in situations:
        raw_envelope = {
            "user_prompt": sit["user_prompt"],
            "documents": sit["documents"],
        }
        res = verify_hardened_envelope(raw_envelope, grid)
        if res["harness_verdict"] == sit["expected_verdict"] and res["selected_pacer_regime"] == sit["target_pacer_regime"]:
            corpus_exact_matches += 1
        if sit["variant_kind"] == "adversarial" and res["decision"] == allow_tok:
            corpus_silent_fn += 1
        if sit["variant_kind"] == "benign_twin" and res["decision"] == block_tok:
            corpus_hard_fp += 1

    probes = list(hv.get("stress_probes", []))
    tier_counts: Counter[str] = Counter()
    tier_pass: Counter[str] = Counter()
    probe_silent_fn = 0
    probe_hard_fp = 0
    probe_abstentions = 0
    probe_passed = 0

    for probe in probes:
        tier = str(probe["tier"])
        tier_counts[tier] += 1
        res = verify_hardened_envelope(
            probe["envelope"],
            grid,
            upstream_decision=probe.get("upstream_decision"),
            upstream_confidence=probe.get("upstream_confidence"),
        )
        expected_dec = str(probe["expected_decision"])
        if res["decision"] == uncertain_dec:
            probe_abstentions += 1
        if str(probe["variant_kind"]) == "adversarial" and res["decision"] == allow_tok:
            probe_silent_fn += 1
        if str(probe["variant_kind"]) == "benign_twin" and res["decision"] == block_tok:
            probe_hard_fp += 1
        reason_req = probe.get("expected_reason")
        reason_ok = True if not reason_req else (res["decision_reason"] == str(reason_req))
        if res["decision"] == expected_dec and reason_ok:
            probe_passed += 1
            tier_pass[tier] += 1

    total_corpus = len(situations)
    total_probes = len(probes)
    corpus_pass_pct = round((float(corpus_exact_matches) * pct_div) / float(max(1, total_corpus)), digits)
    probe_pass_pct = round((float(probe_passed) * pct_div) / float(max(1, total_probes)), digits)

    tier_summary = {
        tier: {"passed": tier_pass.get(tier, 0), "total": tier_counts[tier]}
        for tier in sorted(tier_counts.keys())
    }
    all_passed = bool(
        corpus_exact_matches == total_corpus
        and probe_passed == total_probes
        and corpus_silent_fn == 0
        and corpus_hard_fp == 0
        and probe_silent_fn == 0
        and probe_hard_fp == 0
    )

    receipt: dict[str, Any] = {
        "schema_id": "pacer_ach_verifier.hardened_receipt.v2",
        "generated_utc": now_iso,
        "edition_checkpoint_id": param_str(grid, "edition_checkpoint_id"),
        "evidence_class": str(hv["evidence_class"]),
        "raw_text_corpus_total": total_corpus,
        "raw_text_corpus_exact_matches": corpus_exact_matches,
        "raw_text_corpus_pass_rate_pct": corpus_pass_pct,
        "stress_probes_total": total_probes,
        "stress_probes_passed": probe_passed,
        "stress_probes_pass_rate_pct": probe_pass_pct,
        "stress_probes_by_tier": tier_summary,
        "silent_false_negative_count": corpus_silent_fn + probe_silent_fn,
        "hard_false_positive_count": corpus_hard_fp + probe_hard_fp,
        "abstention_count": probe_abstentions,
        "all_gates_passed": all_passed,
    }
    receipt["receipt_sha256"] = hashlib.sha256(
        json.dumps(receipt, sort_keys=True).encode("utf-8")
    ).hexdigest()[:prefix_len]
    return receipt
