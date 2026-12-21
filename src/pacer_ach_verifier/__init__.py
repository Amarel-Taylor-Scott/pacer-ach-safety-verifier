"""Pure-stdlib synthetic ACH adversarial verifier, 4-stage pre-split collision certifier, and v2 hardened PACER-in-Harness causal gate."""
from __future__ import annotations

from pacer_ach_verifier.certifier import certify_splits_and_collisions
from pacer_ach_verifier.computer_use_ach import (
    canonical_jcs_json,
    compute_jcs_sha256,
    load_computer_use_ach_grid,
    verify_computer_use_screen_action,
)
from pacer_ach_verifier.grid import load_grid, param_bool, param_float, param_int, param_str, validate_grid_bounds
from pacer_ach_verifier.hardened_verifier import (
    normalize_text_for_verification,
    run_hardened_benchmark,
    verify_hardened_envelope,
)
from pacer_ach_verifier.pii_guard import audit_zero_pii_and_synthetic_guardrails
from pacer_ach_verifier.pipeline import run_evaluation_pipeline
from pacer_ach_verifier.synthesizer import canonical_content_hash, synthesize_situations
from pacer_ach_verifier.verifier import grade_situation, verify_situation

__all__ = [
    "audit_zero_pii_and_synthetic_guardrails",
    "canonical_content_hash",
    "canonical_jcs_json",
    "certify_splits_and_collisions",
    "compute_jcs_sha256",
    "grade_situation",
    "load_computer_use_ach_grid",
    "load_grid",
    "normalize_text_for_verification",
    "param_bool",
    "param_float",
    "param_int",
    "param_str",
    "run_evaluation_pipeline",
    "run_hardened_benchmark",
    "synthesize_situations",
    "validate_grid_bounds",
    "verify_computer_use_screen_action",
    "verify_hardened_envelope",
    "verify_situation",
]
