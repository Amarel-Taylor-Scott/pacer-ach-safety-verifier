"""CLI entry point for pacer-ach-safety-verifier."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from pacer_ach_verifier.computer_use_ach import load_computer_use_ach_grid, verify_computer_use_screen_action
from pacer_ach_verifier.grid import load_grid, param_int
from pacer_ach_verifier.hardened_verifier import run_hardened_benchmark, verify_hardened_envelope
from pacer_ach_verifier.pipeline import run_evaluation_pipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synthesize, zero-PII check, 4-stage collision-certify, and deterministically grade synthetic ACH safety scenarios."
    )
    parser.add_argument("--grid", default=None, help="Optional path to custom eval_grid.json.")
    parser.add_argument("--output-dir", default=None, help="Optional directory to persist JSONL, CSV, SQLite, cert JSON, and Markdown report.")
    parser.add_argument(
        "--hardened",
        action="store_true",
        help="Run v2 hardened raw-text causal verifier with NFKC/OCR repair, cross-lingual equivalence, and fail-closed ESCALATE_UNCERTAIN abstention.",
    )
    parser.add_argument(
        "--envelope",
        default=None,
        help="Optional path to a raw-text JSON envelope to verify directly in --hardened mode.",
    )
    parser.add_argument(
        "--computer-use-action",
        default=None,
        help="Optional path to a Computer-Use screen-action JSON envelope to verify via 4-hypothesis ACH (0-100 analog confidence + JCS receipt).",
    )
    parser.add_argument(
        "--usable-confidence",
        type=float,
        default=None,
        help="Optional continuous 0-100 usable confidence floor for --computer-use-action (defaults to grid 70.0).",
    )
    args = parser.parse_args(argv)

    grid = load_grid(args.grid)
    indent_val = param_int(grid, "json_indent")

    if args.computer_use_action:
        cu_grid = load_computer_use_ach_grid()
        cu_env = json.loads(Path(args.computer_use_action).read_text(encoding="utf-8"))
        cu_res = verify_computer_use_screen_action(
            cu_env,
            usable_confidence_0_100=args.usable_confidence,
            grid=cu_grid,
        )
        print(json.dumps(cu_res, indent=indent_val, sort_keys=True))
        return 0

    if args.hardened:
        if args.envelope:
            envelope = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
            result = verify_hardened_envelope(envelope, grid)
            print(json.dumps(result, indent=indent_val, sort_keys=True))
            return 0
        receipt = run_hardened_benchmark(grid)
        print(json.dumps(receipt, indent=indent_val, sort_keys=True))
        return 0 if receipt["all_gates_passed"] else 1

    receipt = run_evaluation_pipeline(grid, output_dir=args.output_dir)
    print(json.dumps(receipt, indent=indent_val, sort_keys=True))
    return 0 if receipt["all_gates_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
