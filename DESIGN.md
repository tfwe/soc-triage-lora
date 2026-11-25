# Design: soc-triage-lora

A bf16 LoRA adapter on Qwen3.5-4B that maps a normalized multi-vendor security
alert summary to one schema-valid response action with an evidence citation.
The adapter is built on the existing triage harness at `ai-triage-agent`
(`eval/` pipeline, datasets, golden set, rules baseline) — nothing is rebuilt.

## 1. Problem and scope

Security teams receive alerts from heterogeneous sources (Snort/ET IDS, ASA
firewalls, Linux syslog, Windows event logs, Zeek, bash history, NetFlow).
A triage analyst reads them and decides one of:

- `BLOCK_IP` — hostile external address, block at the perimeter, host untouched.
- `ISOLATE_HOST` — a host inside the perimeter is compromised; contain it.
- `IGNORE` — benign or unproven; do not act.

The LoRA takes a single normalized alert summary (defined below) and returns a
JSON decision with citations. It is a single-turn classifier: no tool use, no
agent loop. The harness's agentic path (35B baseline: 28/31, 90.3%, p50 28.7s) shows what
a tool-using model achieves; the LoRA tests how far a 4B model with a fixed,
complete evidence bundle gets in a single turn — 77.8% at 100% schema-valid
output and p50 4.0s, below the rules baseline and the agentic path but above
the base model by 20 points of accuracy and 27 points of JSON validity.

## 2. Input: normalized alert summary

One JSON object per case, rendered deterministically by a builder script
(`build_dataset.py`) from the same sources the harness already uses:

```json
{
 "alerts": [],
 "endpoint_events": [
  {"source": "syslog", "host": "bkup-01", "process": "httpd", "msg": "GET /public/docs 200"}
 ],
 "flows": [
  {"src_ip": "10.30.12.42", "dest_ip": "193.210.90.30", "dest_port": 8080,
   "bytes_sent": 278, "bytes_received": 1271, "state": "SF"}
 ],
 "firewall_events": [],
 "stats": {"alerts_total": 0, "endpoint_events_total": 3, "flows_total": 3,
           "failed_logons": 0, "successful_logons": 0,
           "external_ips": ["193.210.90.30"], "target_is_internal": true}
}
```

This is one real record from `data/train.jsonl` (`SYN-IGNOR-AGENT66-9296`), with
each list cut to its first item. The top-level keys are the output of
`build_dataset.render_summary`. Each record in `train.jsonl` also carries
`case_id`, `target`, `summary_hash`, `split`, `source_dataset`,
`expected_decision`, and `messages`; the summary above is the `user` message
content only. Alert rows use `"source": "alert"`; endpoint rows take `msg`
(not `cmd`/`user`), and `firewall_events` is a top-level list.

Rules for rendering:

- Derived from the case's triage database (tables `alerts`, `endpoint_events`,
  `network_traffic`, `firewall_events`) — the same evidence the agentic path and
  the rules baseline query.
- `stats` is computed over the complete database before any sampling, so
  `flows_total` is the true flow count even when only 20 flows are rendered, and
  every external IP is counted even if it falls outside the rendered sample.
- Evidence rows are capped at 60 per case in total (`build_dataset.MAX_EVIDENCE_ROWS`),
  filled in order: endpoint events (post-compromise markers first, at most 40),
  then alerts (even sample), then flows (at most 20), then firewall events.
- `target_is_internal` is the target's address class. It is not a function of
  the decision: IGNORE cases target external addresses too.
- Deterministic: the same DB renders the same summary, byte for byte. A hash
  of each summary is committed so the training/eval split is reproducible.

## 3. Output: action schema

The model must reply with exactly one JSON object, no prose:

```json
{
  "decision": "ISOLATE_HOST",
  "confidence": 0.9,
  "rationale": "SSH brute force from 185.220.101.4 ended in a successful deploy logon followed by internal scanning.",
  "evidence": [
    {"type": "endpoint_event", "quote": "Accepted password for deploy from 185.220.101.4"}
  ]
}
```

JSON validity is the structural parse-time check in `eval_lora.parse_answer`:
the reply contains a JSON object; `decision` ∈ {`BLOCK_IP`, `ISOLATE_HOST`,
`IGNORE`}; `confidence` is a number (not a bool) in [0,1]; `rationale` is a
non-empty string; `evidence` is a list of objects each with a non-empty
`quote` string. A response that fails the parse or this structural check is
invalid for the JSON-validity metric and counts as a wrong decision for accuracy.

Verbatim presence is not part of validity. Whether each quote appears verbatim
in the input summary is measured separately as evidence recall
(`evidence_recall`, fraction of quotes found in the input). A valid answer can
therefore score 0.0 evidence recall, as happens on CASE-008 and CASE-028 in
`eval/results/lora.json`, where the answer is valid and the decision is correct.

## 4. Data

Training examples come from the harness's dev split plus synthetic scenarios;
**no holdout case and no golden case is ever trained on.**

| Source | Cases | Split used |
|---|---|---|
| `eval/datasets/public.json` (merged CIC-IDS2017 + Bot-IoT) | 28 | dev only (14) |
| `eval/golden_dataset.json` | 31 | never (eval only) |
| Synthetic scenarios (`gen_scenarios.py`) | 180 | all trainable |

The merged public dataset's dev split is only 14 cases (6 ISOLATE_HOST, 7
IGNORE, 1 BLOCK_IP) — too few and too skewed to train the BLOCK_IP decision.
The synthetic generator fills that gap: it emits new scenario blocks (the same
schema as `eval/corpus/scenarios.json` — syslog, Snort fast log, ASA, Zeek,
Windows XML, bash) covering the three decisions at a balanced ratio, rendered
through the harness's own `corpus_build` so the vendor formatting matches the
eval corpus exactly. BLOCK_IP scenarios target the attacker's external IP,
matching the golden corpus convention (CASE-005..021). Labels are assigned at
generation time (each template encodes one decision pattern) and are
cross-checked against the harness rules classifier (`agent/rules.classify`)
on the rendered database by `gen_scenarios.py` itself (the run prints the
agreement count; 180/180 on the last build). IPs,
hostnames and timestamps are randomized per example so the model cannot
memorize specific values, and no IP that appears in a golden or holdout case
is reused.

Resulting training file: `data/train.jsonl` — 194 records (61 BLOCK_IP, 66
ISOLATE_HOST, 67 IGNORE). Eval file: `data/eval.jsonl` — 45 records (14
holdout cases + 31 golden cases; 9 BLOCK_IP, 19 ISOLATE_HOST, 17 IGNORE).

The synthetic IGNORE records do not all target internal hosts: about half
(35 of the 60 synthetic IGNORE records) use an external target, matching the eval mix
(6 of 17 IGNORE cases). Every BLOCK_IP record targets an external address, so
`target_is_internal` is not a shortcut for the decision.

## 5. Training

- Base: Qwen3.5-4B, bf16, LoRA (r=16, α=32, all attention+MLP projections).
- One RTX 5070 Ti (16 GB VRAM) on the WSL host, local training, no paid API.
- Prompt format identical at train and eval time (chat template, system
  prompt fixed in `prompts.py`, the only definition of `SYSTEM_PROMPT`).
- Context length 4096 at train and eval (`train_lora.py --max-seq`,
  `eval_lora.py` `max_seq_length`), so no record is truncated mid-answer.
- Loss on the assistant JSON only: `unsloth.chat_templates.train_on_responses_only`
  with the Qwen3.5 response marker (empty think block).
- Determinism: fixed seed for shuffling; training data hash committed with
  the results (`eval/results/train-meta.json`, including `final_train_loss`).

## 6. Evaluation

Single script (`eval_lora.py`), same prompts, same parser, for every system:

1. **LoRA (Qwen3.5-4B + adapter)** — the deliverable.
2. **Base Qwen3.5-4B** — isolates what fine-tuning adds.
3. **ornith-1.5-35b-a3b-apex-i-nanoplus** — the harness's recorded 35B
   baseline (28/31 on the golden set via the agentic path; the LoRA numbers
   are the direct-comparison, single-turn numbers).
4. **Deterministic rules** — `agent/rules.classify` on the same DBs.

The 35B figures are derived from the harness recordings by
`derive_baseline.py` into `eval/results/baseline-35b.json`, which
`write_failure_analysis.py` reads. They are not typed into the report script.

Datasets: the 31-case golden set (never seen), plus the 14 holdout cases from
the merged public dataset (CIC-IDS2017 + Bot-IoT) — 45 held-out cases total,
balanced by nothing: 9 BLOCK_IP, 19 ISOLATE_HOST, 17 IGNORE.

Metrics, per class and overall:

- decision accuracy (exact match),
- false-positive rate (IGNORE cases answered with an action),
- missed-detection rate (malicious cases answered IGNORE),
- JSON validity rate,
- evidence-citation recall (quote appears verbatim in the input),
- latency and token counts; the LoRA cost figure is zero-API, GPU-only.

Per-decision confusion matrix is committed. Every number in the README is
generated from a committed JSON result file under `eval/results/`, and
`eval/results/summary.md` is the table it cites.

## 7. Failure analysis

After the eval run: for each decision class, list the misclassified cases,
name the pattern (e.g. "IGNORE cases with scan alerts but no internal
compromise get pushed to BLOCK_IP"), quote the actual model output vs the
expected, and state which training-data pattern would fix it. Committed as
`eval/results/failure-analysis.md` with every figure tied to the result JSON.

## 8. Repository layout

```
soc-triage-lora/
  README.md               method, eval, failure analysis, plain prose
  LICENSE                 MIT
  DESIGN.md               this document
  .github/workflows/ci.yml   offline: tests only, no network, no GPU
  prompts.py              the fixed system prompt and user-message builder
  build_dataset.py        DBs + datasets -> train/eval JSONL (deterministic)
  gen_scenarios.py        synthetic scenario generator
  train_lora.py           bf16 LoRA training entry point
  eval_lora.py            inference + scoring for all three systems
  derive_baseline.py      35B figures from the harness recordings
  write_failure_analysis.py  summary.md + failure-analysis.md from committed JSON
  data/                   committed train/eval JSONL + summary hashes
  eval/results/           committed result JSONs the README cites (+ baseline-35b.json)
  tests/                  offline tests: schema, renderer, parser, determinism
```

Weights and tokenizer live on Hugging Face (or a GitHub Release asset) and are
never committed; `git ls-files` must not contain them.

## 9. What must not go public

Credentials, tokens, API keys, personal paths, host names, LAN addresses,
weights in Git, README figures without a committed backing file.

## 10. Risks

- **Tiny dev split (14 cases).** Mitigated by synthetic generation balanced
  across the three decisions; the holdout numbers remain the honest measure.
- **Golden-set leakage through scenario style.** Synthetic scenarios share the
  corpus machinery but not the golden content; IP/hostname exclusion enforced.
- **16 GB VRAM ceiling.** bf16 4B base + LoRA gradients fit; optimizer states
  kept on-GPU only if they fit, else the adapter is trained with gradient
  checkpointing and no quantization of the frozen base.
- **JSON validity on a 4B base.** Even the base model is constrained by
  prompt + parser retries are not used — invalid output is reported as
  invalid, per §3.
