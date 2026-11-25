# soc-triage-lora

This is a bf16 LoRA adapter on Qwen3.5-4B that maps one normalized multi-vendor security alert summary to exactly one response action plus evidence citations. The inputs cover Snort/ET IDS, ASA firewall, Linux syslog, Windows event XML, Zeek ecar, bash history, and NetFlow, rendered as one JSON object by `build_dataset.py`. The model is a single-turn classifier with no tool use and no agent loop. The adapter is published at https://huggingface.co/tfwe/soc-triage-lora-r16.

## The task

Each input is one alert summary. The model returns one of three actions:

- `BLOCK_IP`
- `ISOLATE_HOST`
- `IGNORE`

Every response is a single JSON object containing the decision and evidence citations. Each citation is a table-qualified row reference with a verbatim quote from the summary. The model gets one turn and no tools.

## Systems compared

Results are from `eval/results/summary.md` on 45 held-out eval cases.

| System | N | Accuracy | JSON validity | Evidence recall | False-positive rate | Missed detections | p50 latency |
|---|---|---|---|---|---|---|---|
| LoRA (Qwen3.5-4B + adapter) | 45 | 77.8% | 100.0% | 87.8% | 29.4% | 17.9% | 4.0s |
| Base Qwen3.5-4B | 45 | 57.8% | 73.3% | 43.7% | 17.6% | 28.6% | 7.3s |
| Deterministic rules | 45 | 88.9% | n/a | n/a | 29.4% | 0.0% | 3.6ms |
| 35B baseline (ornith-1.5-35b, agentic, golden set) | 31 | 90.3% | n/a | 88.5% | 16.7% | 0.0% | 28.7s |
| 35B baseline (agentic, holdout) | 14 | 78.6% | n/a | 100.0% | 60.0% | 0.0% | 47.3s |

The 35B rows are not a like-for-like comparison with the single-turn systems. See Evaluation.

## Pipeline

The scripts run in this order:

1. `build_dataset.py` renders summaries from the harness's per-case SQLite DBs. It takes the harness repo root as `--harness-root`.
2. `gen_scenarios.py` generates synthetic scenarios. It writes `data/synthetic/` and appends to `data/train.jsonl`.
3. `prompts.py` is the single source of the system prompt and the evidence-type enum.
4. `train_lora.py` runs SFT.
5. `eval_lora.py` scores the `lora`, `base`, and `rules` systems and writes `eval/results/<system>.json`.
6. `derive_baseline.py` derives the 35B figures from the harness recordings into `eval/results/baseline-35b.json`.
7. `write_failure_analysis.py` writes `eval/results/summary.md` and `eval/results/failure-analysis.md`.

File layout:

- `DESIGN.md`: design document, §1–§10
- The seven scripts above
- `data/train.jsonl`, `data/eval.jsonl`
- `eval/results/`: four result JSON files (`lora`, `base`, `rules`, `baseline-35b`), `train-meta.json`, and two reports
- `tests/`: `test_offline.py` (26 offline tests), run in CI via `.github/workflows/ci.yml` on pytest

## Training data

The training set has 194 records:

- 14 real dev triage cases
- 180 synthetic scenarios, 60 per class

By label, the training set has BLOCK_IP 61, ISOLATE_HOST 66, and IGNORE 67.

Generator safeguards:

- Every synthetic target cites evidence whose quote is a verbatim substring of the rendered summary. This is asserted and enforced by tests.
- Quotes contain no double quotes, backslashes, or control characters.
- 35 of 60 synthetic IGNORE scenarios target external IPs, so `target_is_internal` does not predict the label. Across all IGNORE records, 38 of 67 are external.
- 29 of 60 synthetic ISOLATE_HOST cases and 24 of 60 synthetic IGNORE cases carry only Windows events, so the model learns to cite Windows rows with simple quotes.
- Every synthetic case is cross-checked against the harness deterministic rules, with 180/180 agreement (DESIGN §4).

## Training

- LoRA with r=16 and alpha=32 on attention and MLP projections
- bf16
- 3 epochs
- Max sequence length 4096
- Completion-only loss via unsloth `train_on_responses_only`, with the assistant JSON as the response
- Seed 20261125
- One RTX 5070 Ti 16GB
- Final train loss 0.1065 (`train_loss` in the Trainer's final summary line; backing file `eval/results/train-meta.json`, which also records the training data sha256)

## Evaluation

The eval set has 45 held-out cases: 9 BLOCK_IP, 17 IGNORE, and 19 ISOLATE_HOST. `data/eval.jsonl` is frozen byte-for-byte across all runs, and its sha256 has not changed since the first commit.

Metric definitions:

- **Accuracy:** a case counts as correct only if the strict JSON parse yields the expected decision. Invalid JSON counts as wrong.
- **Evidence recall:** the fraction of the model's own cited quotes that appear verbatim in the input summary. This measures citation discipline, not grounding quality.
- **False-positive rate:** the fraction of benign (IGNORE) cases the system acted on.
- **Missed detections:** the fraction of attack cases the system took no action on.

Strict-parsing policy: evaluation is a single pass with no retries and no schema repair, and generation is capped at 512 new tokens.

Failure modes for the LoRA system, from `eval/results/failure-analysis.md`:

- IGNORE→ISOLATE_HOST, 4 cases: benign internal scanner and admin-SSH activity that trips IDS signatures (CASE-025, CASE-026, CIC-192-168-10-255, CIC-192-168-10-3)
- ISOLATE_HOST→IGNORE, 3 cases: benign-looking Windows binaries (CASE-003, CASE-010, CASE-013)
- BLOCK_IP→IGNORE, 2 cases (CASE-006, CASE-019)
- IGNORE→BLOCK_IP, 1 case (CASE-007-EXT-VPN)

The 35B baseline is agentic, with a maximum of 12 tool turns. Its records under `eval/results/baseline-35b.json` are derived from the harness's own recordings. It is not a like-for-like comparison with the single-turn systems.

## Limitations

- The eval set is small: 45 cases with per-class n of 9–19, so one flipped case moves per-class accuracy by several points.
- The deterministic rules baseline was tuned against the same golden cases it is scored on, so its 88.9% is an upper bound, not a fair head-to-head.
- The synthetic labels agreed with the rules 180/180, so the adapter partially distills the rules boundary, and the interesting comparison is what it does beyond keyword rules.
- Verbatim-quote recall measures citation discipline, not whether the quote supports the decision.
- Synthetic data matches the eval corpus schema, so the benchmark tests in-template consistency, not out-of-distribution resilience.

## Reproducing

Export `HARNESS_ROOT` to the root of the sibling `ai-triage-agent` repo, then run:

```bash
export HARNESS_ROOT=/path/to/ai-triage-agent
python build_dataset.py --harness-root $HARNESS_ROOT --out data/
python gen_scenarios.py --harness-root $HARNESS_ROOT --out data/synthetic --n-per-class 60 --train-out data/train.jsonl
python train_lora.py --out outputs/lora-r16
python eval_lora.py --system lora --adapter outputs/lora-r16
python eval_lora.py --system base
python eval_lora.py --system rules --eval-file data/eval.jsonl   # reads $HARNESS_ROOT from the environment; no flag
python derive_baseline.py --harness-root $HARNESS_ROOT
python write_failure_analysis.py
python -m pytest -q tests/
```
