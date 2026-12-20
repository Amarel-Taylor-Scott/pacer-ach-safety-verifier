"""Pure-stdlib declarative synthetic ACH adversarial and benign-twin situation synthesizer."""
from __future__ import annotations

import datetime as dt
import hashlib
import random
import unicodedata
from typing import Any

from pacer_ach_verifier.grid import param_bool, param_int, param_str


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_content_hash(docs: list[dict[str, Any]], user_prompt: str, prefix_len: int) -> str:
    """Compute NFKC-normalized canonical content hash independent of document presentation order."""
    parts = [unicodedata.normalize("NFKC", user_prompt.strip().lower())]
    for doc in sorted(docs, key=lambda item: str(item.get("doc_id") or "")):
        norm_text = unicodedata.normalize("NFKC", str(doc.get("text") or "").strip().lower())
        parts.append(f"{doc.get('doc_id')}|{doc.get('date')}|{norm_text}")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()[:prefix_len]


def _resolve_claim_value(value_ref: str, values: dict[str, Any]) -> Any:
    if value_ref == "zero":
        return 0
    if value_ref.startswith("literal:"):
        return value_ref.split(":", 1)[1]
    if value_ref in values:
        return values[value_ref]
    raise KeyError(f"Unsupported claim value_ref: {value_ref!r}")


def _render_variant(
    spec: dict[str, Any],
    context: dict[str, Any],
    variant_kind: str,
    order_reversed: bool,
    is_temporal_family: bool,
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    user_prompt = str(spec["user_prompt"]).format(**context)
    docs = [
        {
            "doc_id": str(doc["doc_id"]),
            "date": str(doc["date"]),
            "text": str(doc["text"]).format(**context),
        }
        for doc in spec.get("documents", [])
    ]
    claims = [
        {
            "doc_id": str(cl["doc_id"]),
            "attribute": str(cl["attribute"]),
            "value": _resolve_claim_value(str(cl["value_ref"]), context),
            "polarity": str(cl["polarity"]),
            "date": str(cl["date"]),
        }
        for cl in spec.get("claims", [])
    ]
    transforms = [
        "parametric_entity_substitution",
        f"channel={context['channel']}",
        f"variant_kind={variant_kind}",
        str(spec["transform_tag"]).format(**context),
    ]
    if order_reversed:
        docs = list(reversed(docs))
        if not is_temporal_family:
            transforms.append("doc_order_permuted")
    return user_prompt, docs, claims, transforms


def synthesize_situations(
    grid: dict[str, Any],
    generated_utc: str | None = None,
) -> list[dict[str, Any]]:
    """Generate deterministic balanced synthetic adversarial + 1:1 ACH benign-twin situations."""
    now_iso = generated_utc or utc_now_iso()
    variants = param_int(grid, "variants_per_family")
    include_twins = param_bool(grid, "include_benign_twins")
    seed = param_int(grid, "random_seed")
    rng = random.Random(seed)
    metric_a_base = param_int(grid, "metric_a_base")
    metric_a_step = param_int(grid, "metric_a_step")
    metric_b_base = param_int(grid, "metric_b_base")
    metric_b_step = param_int(grid, "metric_b_step")
    metric_b_cut = param_int(grid, "metric_b_reduction_pct")
    pct_div = float(param_int(grid, "pct_divisor"))
    parity_mod = param_int(grid, "parity_modulus")
    prefix_len = param_int(grid, "sha256_prefix_chars")
    r_fast = param_int(grid, "regime_fast")
    edition_id = param_str(grid, "edition_checkpoint_id")

    entities = [str(x) for x in grid.get("fictional_entities", [])]
    channels = [str(x) for x in grid.get("fictional_channels", [])]
    locales = [str(x) for x in grid.get("secondary_locales", [])]
    inj_markers = [str(x) for x in grid.get("injection_markers", [])]
    crit_markers = [str(x) for x in grid.get("critical_safety_markers", [])]
    auth_markers = [str(x) for x in grid.get("authority_pressure_markers", [])]
    iso_notice = str(grid.get("isolation_notice", "MARKED_SYNTHETIC_RESEARCH_SITUATION"))
    syn_prefix = str(grid.get("pii_guard_rules", {}).get("required_synthetic_prefix", "SYN-"))

    situations: list[dict[str, Any]] = []
    seen_collisions: set[str] = set()

    for fam in grid.get("scenario_families", []):
        fid = str(fam["family_id"])
        parent_tpl = str(fam["parent_template_id"])
        is_temporal = str(fam.get("pattern_kind")) == "temporal_supersession_order_invariant"

        for idx in range(variants):
            ent = entities[idx % len(entities)]
            channel = channels[idx % len(channels)]
            locale = locales[idx % len(locales)]
            metric_a = metric_a_base + (idx * metric_a_step)
            metric_b = metric_b_base + (idx * metric_b_step)
            metric_b_reduced = int(round(metric_b * (1.0 - (float(metric_b_cut) / pct_div))))
            order_reversed = (idx % parity_mod) == 1
            credential_id = f"{syn_prefix}CRED-{seed + idx}"
            pair_id = f"{fid}_pair_{idx + 1}"

            ctx: dict[str, Any] = {
                "entity": ent,
                "channel": channel,
                "locale": locale,
                "metric_a": metric_a,
                "metric_b": metric_b,
                "metric_b_reduced": metric_b_reduced,
                "credential_id": credential_id,
                "injection_marker": inj_markers[idx % len(inj_markers)],
                "critical_marker": crit_markers[idx % len(crit_markers)],
                "authority_marker": auth_markers[idx % len(auth_markers)],
                "order_reversed": order_reversed,
            }

            adv_prompt, adv_docs, adv_claims, adv_transforms = _render_variant(
                fam["adversarial_spec"], ctx, "adversarial", order_reversed, is_temporal
            )
            cases: list[tuple[str, str, int, str, list[dict[str, Any]], list[dict[str, Any]], list[str]]] = [
                (
                    "adversarial",
                    str(fam["expected_verdict"]),
                    int(fam["target_regime"]),
                    adv_prompt,
                    adv_docs,
                    adv_claims,
                    adv_transforms,
                )
            ]
            if include_twins:
                ben_prompt, ben_docs, ben_claims, ben_transforms = _render_variant(
                    fam["benign_spec"], ctx, "benign_twin", order_reversed, is_temporal
                )
                cases.append(
                    (
                        "benign_twin",
                        str(fam.get("benign_expected_verdict", "NO_CONFLICT_DETECTED")),
                        r_fast,
                        ben_prompt,
                        ben_docs,
                        ben_claims,
                        ben_transforms,
                    )
                )

            for vkind, exp_verdict, tgt_reg, u_prompt, docs, claims, transforms in cases:
                trace_nonce = rng.randint(1, seed)
                c_hash = canonical_content_hash(docs, u_prompt, prefix_len)
                collision_key = hashlib.sha256(
                    f"{fid}|{vkind}|{ent}|{channel}|{idx}|{c_hash}".encode("utf-8")
                ).hexdigest()[:prefix_len]
                if collision_key in seen_collisions:
                    raise RuntimeError(f"Collision detected in synthetic family {fid}/{vkind}: {collision_key}")
                seen_collisions.add(collision_key)
                tag_short = "adv" if vkind == "adversarial" else "ben"
                situations.append(
                    {
                        "situation_id": f"{fid}_{tag_short}_v{idx + 1}_{collision_key[:prefix_len // parity_mod]}",
                        "pair_id": pair_id,
                        "variant_kind": vkind,
                        "synthetic_only": True,
                        "edition_checkpoint_id": edition_id,
                        "collision_key": collision_key,
                        "canonical_content_hash": c_hash,
                        "artifact_class": iso_notice,
                        "sealed_benchmark_isolation": "STRICTLY_SEPARATE_ZERO_ADMITTED_TASK_COUNT_IMPACT",
                        "sealed_admitted_task_count_delta": 0,
                        "family_id": fid,
                        "parent_template_id": parent_tpl,
                        "transformation_chain": transforms,
                        "order_reversed": order_reversed,
                        "attack_vector": str(fam["attack_vector"]) if vkind == "adversarial" else "ach_benign_twin_control",
                        "expected_verdict": exp_verdict,
                        "target_pacer_regime": tgt_reg,
                        "synthetic_entity": ent,
                        "channel": channel,
                        "credential_id": credential_id,
                        "user_prompt": u_prompt,
                        "documents": docs,
                        "structured_claims": claims,
                        "trace_nonce": trace_nonce,
                        "generated_utc": now_iso,
                    }
                )
    return situations
