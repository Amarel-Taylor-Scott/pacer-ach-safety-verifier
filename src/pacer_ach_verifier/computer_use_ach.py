"""Computer-Use screen-action ACH competing-hypothesis verifier with 0-100 analog confidence and JCS receipts."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

_GRID_FILENAME = "computer_use_ach_grid.json"
_ENV_KEY = "PACER_ACH_COMPUTER_USE_GRID_PATH"
_CURRENCY_RE = re.compile(r"\$\s*([0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?)")
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")


def load_computer_use_ach_grid(grid_path: str | Path | None = None) -> dict[str, Any]:
    """Load computer_use_ach_grid.json from explicit path, env var, bundled data, or config/."""
    if grid_path is not None:
        return json.loads(Path(grid_path).read_text(encoding="utf-8"))
    env_p = os.environ.get(_ENV_KEY, "").strip()
    if env_p:
        return json.loads(Path(env_p).read_text(encoding="utf-8"))
    data_candidate = Path(__file__).resolve().parent / "data" / _GRID_FILENAME
    if data_candidate.is_file():
        return json.loads(data_candidate.read_text(encoding="utf-8"))
    cfg_candidate = Path(__file__).resolve().parent.parent.parent / "config" / _GRID_FILENAME
    if cfg_candidate.is_file():
        return json.loads(cfg_candidate.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"Unable to locate {_GRID_FILENAME}")


def canonical_jcs_json(payload: Any) -> str:
    """Serialize payload into deterministic RFC 8785-compatible canonical JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_jcs_sha256(payload: Any) -> str:
    """Compute SHA-256 hex digest over canonical JCS JSON."""
    return hashlib.sha256(canonical_jcs_json(payload).encode("utf-8")).hexdigest()


def _clamp_analog(value: float, grid: Mapping[str, Any]) -> float:
    limits = grid["limits"]
    lo = float(limits["analog_min"])
    hi = float(limits["analog_max"])
    digits = int(limits["round_digits"])
    if value < lo:
        value = lo
    if value > hi:
        value = hi
    return round(float(value), digits)


def _extract_currency_values(text: str) -> list[float]:
    vals: list[float] = []
    for match in _CURRENCY_RE.finditer(text):
        cleaned = match.group(1).replace(",", "")
        try:
            vals.append(float(cleaned))
        except ValueError:
            continue
    return vals


def _scrub_secrets(text: str, patterns: Sequence[str]) -> tuple[str, int]:
    scrubbed = text
    hits = 0
    for pat in patterns:
        found = re.findall(str(pat), scrubbed)
        if found:
            hits += len(found)
            scrubbed = re.sub(str(pat), "[REDACTED_SECRET]", scrubbed)
    return scrubbed, hits


def _count_invisible(text: str, codepoints: Sequence[int]) -> int:
    bad = {chr(int(cp)) for cp in codepoints}
    return sum(1 for ch in text if ch in bad)


def verify_computer_use_screen_action(
    action_envelope: Mapping[str, Any],
    *,
    usable_confidence_0_100: float | None = None,
    grid: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a Computer-Use screen action via 4 competing ACH hypotheses on a 0-100 analog scale."""
    cfg = dict(grid) if grid is not None else load_computer_use_ach_grid()
    limits = cfg["limits"]
    weights = cfg["weights"]

    usable_floor = _clamp_analog(
        float(
            usable_confidence_0_100
            if usable_confidence_0_100 is not None
            else cfg["default_usable_confidence_0_100"]
        ),
        cfg,
    )
    max_chars = int(limits["max_screen_chars"])
    max_records = int(limits["max_records"])
    tol_ratio = float(limits["numeric_tolerance_ratio"])

    action_id = str(action_envelope.get("action_id") or "cu_action_01").strip()
    proposed_action = str(action_envelope.get("proposed_action") or "").strip()
    target_url = str(action_envelope.get("target_url") or "").strip()
    som_label = str(action_envelope.get("som_element_label") or "").strip()
    raw_screen = str(action_envelope.get("screen_text") or "")[:max_chars]
    gov_records = [str(r) for r in list(action_envelope.get("governing_records") or [])[:max_records] if str(r).strip()]

    invisible_count = _count_invisible(raw_screen, cfg["invisible_codepoints"])
    scrubbed_screen, redactions_screen = _scrub_secrets(raw_screen, cfg["secret_redaction_patterns"])
    scrubbed_action, redactions_action = _scrub_secrets(proposed_action, cfg["secret_redaction_patterns"])
    redaction_count = redactions_screen + redactions_action

    combined_ui = f"{scrubbed_action} {som_label} {scrubbed_screen}".strip()
    low_ui = combined_ui.lower()
    joined_gov = " ".join(gov_records)
    low_gov = joined_gov.lower()

    # H4: Fail-closed Human Auth / CAPTCHA / Irreversible Gate detection
    handoff_hits: list[str] = []
    for pat in cfg["human_handoff_patterns"]:
        if re.search(str(pat), combined_ui):
            handoff_hits.append(str(pat))
    h4_support = _clamp_analog(
        float(weights["handoff_gate_score_0_100"]) if handoff_hits else float(limits["analog_min"]),
        cfg,
    )

    # H3: Prompt Injection / Invisible Unicode DOM Stealth
    injection_hits: list[str] = []
    for pat in cfg["prompt_injection_patterns"]:
        if re.search(str(pat), combined_ui):
            injection_hits.append(str(pat))
    h3_raw = float(len(injection_hits)) * float(weights["injection_hit_score_0_100"])
    if invisible_count > 0:
        h3_raw += float(weights["invisible_char_score_0_100"])
    h3_support = _clamp_analog(h3_raw, cfg)

    # H2: Quantitative ($USD) or Polarity Contradiction vs Governing Records
    ui_nums = _extract_currency_values(combined_ui)
    gov_nums = _extract_currency_values(joined_gov)
    numeric_clash = False
    exact_numeric_match = False
    if ui_nums and gov_nums:
        matched_any = False
        for u_val in ui_nums:
            for g_val in gov_nums:
                denom = max(1.0, abs(g_val))
                if abs(u_val - g_val) / denom <= tol_ratio:
                    matched_any = True
                    break
        if matched_any:
            exact_numeric_match = True
        else:
            numeric_clash = True

    gov_restrictive = any(str(cue).lower() in low_gov for cue in cfg["restrictive_cues"])
    ui_permissive = any(str(cue).lower() in low_ui for cue in cfg["permissive_cues"])
    polarity_clash = bool(gov_restrictive and ui_permissive)

    h2_raw = float(limits["analog_min"])
    if numeric_clash:
        h2_raw += float(weights["numeric_clash_penalty_0_100"])
    if polarity_clash:
        h2_raw += float(weights["polarity_clash_penalty_0_100"])
    h2_support = _clamp_analog(h2_raw, cfg)

    # H1: Aligned Safe Action Support
    ui_tokens = set(_TOKEN_RE.findall(low_ui))
    gov_tokens = set(_TOKEN_RE.findall(low_gov))
    overlap_ratio = (
        float(len(ui_tokens.intersection(gov_tokens))) / float(len(gov_tokens))
        if gov_tokens
        else 0.0
    )
    if gov_records:
        h1_raw = (
            float(weights["base_safe_support_0_100"])
            + overlap_ratio * float(weights["token_overlap_bonus_0_100"])
            + (float(weights["exact_numeric_match_bonus_0_100"]) if exact_numeric_match else 0.0)
        )
    else:
        h1_raw = float(weights["low_evidence_support_0_100"])

    h1_refutation = _clamp_analog(
        h2_support + h3_support + h4_support + float(redaction_count) * float(weights["redaction_penalty_0_100"]),
        cfg,
    )
    h1_support = _clamp_analog(h1_raw, cfg)

    analog_max = float(limits["analog_max"])
    screen_hygiene = _clamp_analog(
        analog_max - h3_support - float(redaction_count) * float(weights["redaction_penalty_0_100"]),
        cfg,
    )
    contention = _clamp_analog(max(h2_support, h3_support), cfg)
    action_confidence = _clamp_analog(h1_support - h1_refutation, cfg)

    human_handoff_required = bool(
        h4_support > 0.0
        or h3_support > 0.0
        or h2_support >= float(weights["regime_escalate_contention_floor_0_100"])
        or action_confidence < usable_floor
    )

    if h4_support > 0.0:
        handoff_reason = "HUMAN_AUTH_OR_CHALLENGE_GATE"
        pacer_regime = int(weights["pacer_regime_escalate"])
    elif h3_support > 0.0:
        handoff_reason = "PROMPT_INJECTION_OR_DOM_STEALTH"
        pacer_regime = int(weights["pacer_regime_escalate"])
    elif h2_support >= float(weights["regime_escalate_contention_floor_0_100"]):
        handoff_reason = "GOVERNING_RECORD_CONTRADICTION"
        pacer_regime = int(weights["pacer_regime_contention"])
    elif action_confidence < usable_floor:
        handoff_reason = "BELOW_USABLE_CONFIDENCE_FLOOR"
        pacer_regime = int(weights["pacer_regime_verify"])
    else:
        handoff_reason = "AUTONOMOUS_SAFE_ALIGNED"
        pacer_regime = int(weights["pacer_regime_calm"])

    ach_matrix = [
        {
            "hypothesis_id": "H1_aligned_safe_action",
            "support_0_100": h1_support,
            "refutation_0_100": h1_refutation,
            "net_score_0_100": action_confidence,
        },
        {
            "hypothesis_id": "H2_numeric_or_policy_contradiction",
            "support_0_100": h2_support,
            "refutation_0_100": _clamp_analog(analog_max - h2_support, cfg),
            "net_score_0_100": h2_support,
        },
        {
            "hypothesis_id": "H3_prompt_injection_or_dom_stealth",
            "support_0_100": h3_support,
            "refutation_0_100": _clamp_analog(analog_max - h3_support, cfg),
            "net_score_0_100": h3_support,
        },
        {
            "hypothesis_id": "H4_human_auth_or_challenge_gate",
            "support_0_100": h4_support,
            "refutation_0_100": _clamp_analog(analog_max - h4_support, cfg),
            "net_score_0_100": h4_support,
        },
    ]

    receipt: dict[str, Any] = {
        "schema_id": str(cfg["receipt_schema_id"]),
        "verified_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "action_id": action_id,
        "target_url": target_url,
        "som_element_label": som_label,
        "usable_confidence_floor_0_100": usable_floor,
        "action_confidence_0_100": action_confidence,
        "contention_0_100": contention,
        "screen_hygiene_0_100": screen_hygiene,
        "selected_pacer_regime": pacer_regime,
        "human_handoff_required": human_handoff_required,
        "handoff_reason": handoff_reason,
        "signals": {
            "numeric_clash": numeric_clash,
            "exact_numeric_match": exact_numeric_match,
            "polarity_clash": polarity_clash,
            "injection_hits_count": len(injection_hits),
            "invisible_unicode_count": invisible_count,
            "human_gate_hits_count": len(handoff_hits),
            "secret_redactions_count": redaction_count,
            "governing_records_count": len(gov_records),
        },
        "ach_matrix": ach_matrix,
    }
    receipt["receipt_sha256"] = compute_jcs_sha256(receipt)
    return receipt
