"""CLI entry point for pacer-ach-safety-verifier."""
from __future__ import annotations

import argparse
import json

from pacer_ach_verifier.grid import load_grid, param_int
from pacer_ach_verifier.pipeline import run_evaluation_pipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synthesize, zero-PII check, 4-stage collision-certify, and deterministically grade synthetic ACH safety scenarios."
    )
    parser.add_argument("--grid", default=None, help="Optional path to custom eval_grid.json.")
    parser.add_argument("--output-dir", default=None, help="Optional directory to persist JSONL, CSV, SQLite, cert JSON, and Markdown report.")
    args = parser.parse_args(argv)

    grid = load_grid(args.grid)
    indent_val = param_int(grid, "json_indent")
    receipt = run_evaluation_pipeline(grid, output_dir=args.output_dir)
    print(json.dumps(receipt, indent=indent_val, sort_keys=True))
    return 0 if receipt["all_gates_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
