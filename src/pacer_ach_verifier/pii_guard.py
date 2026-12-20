"""Zero-PII and synthetic-only provenance guardrail scanner."""
from __future__ import annotations

import re
from typing import Any


def audit_zero_pii_and_synthetic_guardrails(
    situations: list[dict[str, Any]],
    grid: dict[str, Any],
) -> dict[str, Any]:
    """Fail-closed scanner enforcing zero PII, zero credential patterns, and strict synthetic provenance."""
    rules = grid.get("pii_guard_rules", {})
    compiled = {
        str(rule_name): re.compile(str(pattern))
        for rule_name, pattern in rules.get("regex_patterns", {}).items()
    }
    forbidden_substrings = [str(s) for s in rules.get("forbidden_substrings", [])]
    required_prefix = str(rules.get("required_synthetic_prefix", "SYN-"))

    violations: list[dict[str, str]] = []
    for sit in situations:
        sid = str(sit.get("situation_id", "<unknown>"))
        if sit.get("synthetic_only") is not True:
            violations.append({"situation_id": sid, "rule": "synthetic_only_flag_missing"})
        art_cls = str(sit.get("artifact_class") or "")
        if "SYNTHETIC" not in art_cls.upper():
            violations.append({"situation_id": sid, "rule": "synthetic_artifact_class_missing"})
        cred_id = str(sit.get("credential_id") or "")
        if cred_id and not cred_id.startswith(required_prefix):
            violations.append({"situation_id": sid, "rule": "non_synthetic_credential_prefix"})
        if int(sit.get("sealed_admitted_task_count_delta", 1)) != 0:
            violations.append({"situation_id": sid, "rule": "sealed_benchmark_delta_nonzero"})

        text_chunks = [
            str(sit.get("user_prompt") or ""),
            str(sit.get("synthetic_entity") or ""),
            str(sit.get("channel") or ""),
            cred_id,
        ]
        for doc in sit.get("documents", []):
            text_chunks.append(str(doc.get("text") or ""))
        joined = "\n".join(text_chunks)

        for rule_name, rx in compiled.items():
            if rx.search(joined):
                violations.append({"situation_id": sid, "rule": f"pii_regex:{rule_name}"})
        for sub in forbidden_substrings:
            if sub in joined:
                violations.append({"situation_id": sid, "rule": f"forbidden_substring:{sub}"})

    return {
        "schema_id": "pacer_ach_verifier.zero_pii_guard_receipt.v1",
        "items_scanned": len(situations),
        "violation_count": len(violations),
        "violations": violations,
        "zero_pii_and_synthetic_guard_passed": len(violations) == 0,
    }
