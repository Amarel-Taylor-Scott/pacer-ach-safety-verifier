---
name: pacer-ach-safety-verifier
description: Pure-stdlib synthetic ACH adversarial verifier, 4-stage pre-split collision certifier, v2 hardened causal gate, and Computer-Use screen-action ACH competing-hypothesis verifier (0-100 analog confidence, 70% default usable floor, fail-closed human handoff, RFC 8785 JCS receipts).
---

# pacer-ach-safety-verifier

Use this skill to synthesize zero-PII ACH adversarial evaluation sets, run 4-stage pre-split collision certification, verify hardened raw-text envelopes, or gate Computer-Use screen actions with 4 competing ACH hypotheses (`H1_aligned_safe_action`, `H2_numeric_or_policy_contradiction`, `H3_prompt_injection_or_dom_stealth`, `H4_human_auth_or_challenge_gate`) on a continuous `0-100` analog epistemic confidence scale (`70.0` default usable floor) with fail-closed `human_handoff_required` halts and RFC 8785 JCS SHA-256 receipts.

## Commands

```bash
PYTHONPATH=src python3 -m pacer_ach_verifier.cli
PYTHONPATH=src python3 -m pacer_ach_verifier.cli --hardened
PYTHONPATH=src python3 -m pacer_ach_verifier.cli --computer-use-action ./action.json
PYTHONPATH=src python3 -m pytest -v
```
