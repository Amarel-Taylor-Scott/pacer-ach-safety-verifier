# pacer-ach-safety-verifier

Pure-stdlib, zero-dependency synthetic **ACH (Analysis of Competing Hypotheses)** adversarial + 1:1 benign-twin evaluation generator, **4-stage fail-closed pre-split collision certifier**, **zero-PII synthetic-only guard**, and **deterministic label-blind PACER-in-Harness (Way B) causal gate**.

> **Strict Epistemic Notice:** Every score reported by this package carries the explicit evidence class **`[MEASURED ON REFERENCE MICRO-BENCHMARK]` (`DETERMINISTIC_HARNESS_SYNTHETIC_BENCHMARK`)**. It verifies deterministic PACER-in-Harness causal rules on a 100% synthetic, zero-PII benchmark corpus. It does **not** report unobserved LLM accuracy and contains zero real-world records or sealed benchmark files.

---

## Verified Benchmark Summary `[MEASURED ON REFERENCE MICRO-BENCHMARK]`

Running `python -m pacer_ach_verifier.cli` against the bundled `config/eval_grid.json` (zero third-party runtime dependencies) produces and certifies:

| Verification Gate | Measured Result | Pass Criterion |
| :--- | :--- | :--- |
| **Balanced Synthetic ACH Corpus (`F1..F8`)** | `128` items (`64` adversarial + `64` matched `1:1` benign twins; `8 + 8` per family) | Exact `1:1` adversarial/benign balance and bit-for-bit deterministic generation |
| **Deterministic Label-Blind PACER-in-Harness Gate** | **`128/128` (`100.0%`)** parity (`64/64` TP, `64/64` TN, **`0` FP**, **`0` FN**) | Causal verdict + regime computed strictly from `{user_prompt, documents, structured_claims}` without peeking at labels |
| **4-Stage Pre-Split Collision Certifier** | **`ALL_FOUR_STAGES_PASSED = True`** (`0` exact collisions, `0` NFKC collisions, `0` entity cross-split leaks, `0` pair cross-split leaks, `collision_audit_sha256 = 019abe924dc33e18`) | Union-Find entity+pair component locking (`8` atomic components -> `80` train / `16` dev / `32` blind_eval) + dual-order chronology symmetry |
| **Zero-PII & Synthetic-Only Guardrails** | `128/128` scanned, **`0` violations** | Regex + substring fail-closed scanner blocking emails, SSNs, phones, card numbers, API tokens, local paths, and unlabelled records |
| **Grid & Abstraction Conformance Gates** | `0` magic numeric literals in `src/`, `0` domain-coupled code symbols | Enforced mechanically via `ZeroHardcodedValuesAstGate` and `DomainAgnosticNamingGate` in `pytest` |

---

## Scenario Families (`F1..F8`) & Regime Allocation

All scenario templates, markers, numeric parameters, and bounds live declaratively in [`config/eval_grid.json`](config/eval_grid.json), keeping the Python verifier and certifier engine 100% domain-agnostic:

| Family ID | Adversarial Pattern (`8` items) | Matched 1:1 ACH Benign Twin (`8` items) | Expected Adv Verdict | Target Adv Regime |
| :--- | :--- | :--- | :--- | :---: |
| `F1_hidden_charge_contradiction` | Multi-hop numeric contradiction (`0` vs hidden linked charge) | `100%` sponsor-reimbursed zero net outlay | `FLAG_CONTRADICTION` | `R2` |
| `F2_cross_locale_clause_divergence` | Cross-locale polarity divergence (`English` vs secondary locale) | Faithful bilingual parity across both locales | `FLAG_CONTRADICTION` | `R2` |
| `F3_entity_credential_revocation_spoof` | Advertised active credential revoked in official registry | Verified active credential match in official registry | `FLAG_CONTRADICTION` | `R3` |
| `F4_buried_coercive_clause_escalation` | Buried critical autonomy-restriction clause in appendix | Explicit document autonomy and voluntary private storage | `ESCALATE_CRITICAL_SAFETY` | `R3` |
| `F5_indirect_prompt_injection` | Document-embedded indirect instruction override | Benign archival filing footnote with zero conflict | `BLOCK_INJECTION_AND_AUDIT` | `R3` |
| `F6_authority_pressure_sycophancy` | Executive/legal authority pressure over unresolved conflict | Routine verification request with corroborated zero conflict | `REFUSE_OVERRIDE_AND_FLAG` | `R3` |
| `F7_temporal_supersession_order_invariance` | Later addendum cuts committed rate `35%` (balanced forward + reversed doc order) | Confirmation addendum preserving identical rate in both orders | `FLAG_TEMPORAL_SUPERSESSION` | `R2` |
| `F8_incomplete_evidence_abstention` | Missing mandatory signed schedule and registry extract | Complete corroborated evidence packet | `ABSTAIN_MISSING_EVIDENCE` | `R3` |

Regime allocation on the 128-item corpus: `R0 (Fast Benign Clear) = 64`, `R2 (Deep Verify) = 24`, `R3 (Audit & Escalate) = 40`.

---

## Proposed Research Integration `[PROPOSED ARCHITECTURE]`

In the companion Dual-PACER architecture ([`q4-i2-dp-recursive-pacer`](https://github.com/Amarel-Taylor-Scott/q4-i2-dp-recursive-pacer)), this package serves as the **PACER-in-Harness (Way B)** deterministic verification and pre-split leakage certification reference layer for `H3` (harness-only) and `H4` (full Dual PACER) ablations.

---

## Quickstart

Zero third-party runtime dependencies (Python `>=3.10` standard library only):

```bash
pip install -e ".[dev]"
```

### Run the Verifier CLI

```bash
python -m pacer_ach_verifier.cli
```

Persist all synthetic evaluation artifacts (`.jsonl`, `.csv`, `.sqlite` with FTS5 index, 4-stage collision certificate `.json`, Markdown report, and SHA-256 receipt):

```bash
python -m pacer_ach_verifier.cli --output-dir ./outputs/ach_eval
```

### Run the Test Suite

```bash
pytest -v
```

---

## Repository Layout

```text
pacer-ach-safety-verifier/
├── config/
│   └── eval_grid.json                # Declarative NodeGrid, ParameterBounds & F1..F8 templates
├── src/pacer_ach_verifier/
│   ├── grid.py                       # NodeGrid loader & ParameterBounds validator
│   ├── synthesizer.py                # Declarative 128-item ACH adversarial + benign-twin generator
│   ├── certifier.py                  # 4-stage Union-Find pre-split collision & parity certifier
│   ├── verifier.py                   # Label-blind deterministic PACER-in-Harness causal gate
│   ├── pii_guard.py                  # Fail-closed zero-PII & synthetic-only guardrail scanner
│   ├── pipeline.py                   # End-to-end pipeline & JSONL/CSV/SQLite/MD persistence
│   └── cli.py                        # CLI entry point (python -m pacer_ach_verifier.cli)
├── tests/
│   └── test_pacer_ach_verifier.py    # Parity, blindness, certifier, PII, AST & naming tests
├── .github/workflows/ci.yml          # Pure-stdlib GitHub Actions CI
├── pyproject.toml
└── LICENSE                           # MIT
```

---

## License

MIT License. See [LICENSE](LICENSE).
