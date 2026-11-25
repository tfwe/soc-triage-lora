"""Evaluate triage systems on the held-out cases and write result JSONs.

Systems:
  - lora:  Qwen3.5-4B + the trained adapter (bf16)
  - base:  Qwen3.5-4B, no adapter
  - rules: agent.rules.classify on the case DBs (needs the harness venv)

Every system answers the same 45 held-out cases from data/eval.jsonl with the
same prompts. A response must parse as JSON and satisfy the schema from
DESIGN.md §3; anything else is recorded as invalid (wrong decision, JSON
validity miss).

    python eval_lora.py --system lora  --adapter outputs/lora-r16
    python eval_lora.py --system base
    python eval_lora.py --system rules # harness venv, needs the case DBs

Output: eval/results/<system>.json with per-case rows and a summary the
README cites verbatim.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
import time

EVAL_FILE = "data/eval.jsonl"
RESULTS_DIR = "eval/results"

DECISIONS = {"BLOCK_IP", "ISOLATE_HOST", "IGNORE"}


def load_cases(path: str = EVAL_FILE) -> list[dict]:
    return [json.loads(line) for line in open(path) if line.strip()]


def parse_answer(text: str) -> tuple[dict | None, str | None]:
    """Return (answer, error). Strict: no retries, no salvage."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return None, "no JSON object in response"
    try:
        obj = json.loads(match.group(0))
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON: {exc}"
    if not isinstance(obj, dict):
        return None, "not an object"
    if obj.get("decision") not in DECISIONS:
        return None, f"bad decision: {obj.get('decision')!r}"
    conf = obj.get("confidence")
    # bool is a subclass of int in Python; a JSON true/false is not a confidence.
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or not 0 <= conf <= 1:
        return None, "bad confidence"
    if not isinstance(obj.get("rationale"), str) or not obj["rationale"]:
        return None, "missing rationale"
    evidence = obj.get("evidence")
    if not isinstance(evidence, list):
        return None, "missing evidence list"
    for item in evidence:
        if not isinstance(item, dict) or not isinstance(item.get("quote"), str) \
                or not item["quote"]:
            return None, "evidence item lacks a non-empty quote"
    return obj, None


def evidence_recall(answer: dict | None, input_text: str) -> float | None:
    """Fraction of evidence quotes appearing verbatim in the input summary.

    None for an unparseable answer; 0.0 for a valid answer citing nothing.
    """
    if answer is None:
        return None
    quotes = [item["quote"] for item in answer.get("evidence", [])]
    if not quotes:
        return 0.0
    return sum(1 for quote in quotes if quote in input_text) / len(quotes)


def score(system: str, case: dict, answer: dict | None, decision: str | None,
          valid: bool, latency_ms: float, tokens: int) -> dict:
    expected = case["expected_decision"]
    return {
        "case_id": case["case_id"],
        "expected": expected,
        "decision": decision,
        "correct": decision == expected,
        "valid_json": valid,  # None = not applicable (rules baseline)
        "evidence_recall": evidence_recall(answer, case["messages"][1]["content"]),
        "latency_ms": round(latency_ms, 1),
        "tokens": tokens,
    }


def summarise(rows: list[dict]) -> dict:
    total = len(rows)
    def part(pred):
        return [r for r in rows if pred(r)]
    benign = part(lambda r: r["expected"] == "IGNORE")
    malicious = part(lambda r: r["expected"] != "IGNORE")
    per_class = {}
    for cls in sorted(DECISIONS):
        sub = part(lambda r: r["expected"] == cls)
        per_class[cls] = {
            "n": len(sub),
            "accuracy": round(sum(r["correct"] for r in sub) / len(sub), 3) if sub else None,
        }
    confusion = {}
    for r in rows:
        key = f"{r['expected']}->{r['decision']}"
        confusion[key] = confusion.get(key, 0) + 1
    recalls = [r["evidence_recall"] for r in rows if r["evidence_recall"] is not None]
    validity = [r["valid_json"] for r in rows if r["valid_json"] is not None]
    return {
        "n": total,
        "accuracy": round(sum(r["correct"] for r in rows) / total, 3) if total else None,
        "json_validity": round(sum(validity) / len(validity), 3) if validity else None,
        "false_positive_rate": round(
            sum(1 for r in benign if r["decision"] not in (None, "IGNORE")) / len(benign), 3
        ) if benign else None,
        "missed_detection_rate": round(
            sum(1 for r in malicious if r["decision"] in (None, "IGNORE")) / len(malicious), 3
        ) if malicious else None,
        "evidence_recall": round(sum(recalls) / len(recalls), 3) if recalls else None,
        "evidence_recall_n": len(recalls),
        "p50_latency_ms": round(statistics.median(r["latency_ms"] for r in rows), 1) if rows else None,
        "per_class": per_class,
        "confusion": dict(sorted(confusion.items())),
    }


def run_model(system: str, adapter: str | None, cases: list[dict], out_path: str) -> dict:
    from unsloth import FastLanguageModel

    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=adapter or "unsloth/Qwen3.5-4B",
        max_seq_length=4096,
        load_in_4bit=False,
        load_in_16bit=True,
    )
    FastLanguageModel.for_inference(model)
    # Qwen3.5 ships a multimodal processor wrapper; only its text-only inner
    # tokenizer may touch chat-template strings (the processor path raises
    # "Incorrect image source ... Incorrect padding" on plain-text prompts).
    text_tok = tokenizer.tokenizer if hasattr(tokenizer, "tokenizer") else tokenizer

    rows = []
    for case in cases:
        messages = [case["messages"][0], case["messages"][1]]  # system + user
        started = time.perf_counter()
        chat = text_tok.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True,
            enable_thinking=False,  # matches SFT rendering: empty think block, then JSON
        )
        inputs = text_tok([chat], return_tensors="pt").to(model.device)
        ids = inputs.input_ids
        output = model.generate(input_ids=ids, max_new_tokens=512, do_sample=False,
                                temperature=None, top_p=None)
        text = text_tok.decode(output[0][ids.shape[1]:], skip_special_tokens=True)
        latency = (time.perf_counter() - started) * 1000
        answer, error = parse_answer(text)
        rows.append(score(system, case, answer,
                          answer["decision"] if answer else None,
                          answer is not None, latency, int(output.shape[1]) - int(ids.shape[1])))
        rows[-1]["raw"] = text[:400]
        if error:
            rows[-1]["error"] = error
    return finish(system, rows, out_path)


def run_rules(cases: list[dict], out_path: str) -> dict:
    harness_db = os.environ.get("HARNESS_DB_ROOT") or os.environ.get("HARNESS_ROOT")
    if not harness_db:
        raise SystemExit("set HARNESS_ROOT (or HARNESS_DB_ROOT) to the ai-triage-agent checkout")
    sys.path.insert(0, os.environ.get("HARNESS_ROOT", harness_db))
    from agent.rules import classify  # harness venv
    rows = []
    for case in cases:
        if case["source_dataset"] == "golden":
            db_path = os.path.join(harness_db, "data/cases", case["case_id"], "triage.db")
        else:
            db_path = os.path.join(harness_db, "data/public/cases", case["case_id"], "triage.db")
        started = time.perf_counter()
        verdict = classify(case["target"], db_path=db_path)
        latency = (time.perf_counter() - started) * 1000
        # The rules baseline emits no JSON answer, so validity is not applicable
        # (None), not 1.0. summarise() reports json_validity n/a for it.
        rows.append(score("rules", case, None, verdict.decision, None, latency, 0))
        rows[-1]["raw"] = verdict.reasoning[:200]
    return finish("rules", rows, out_path)


def finish(system: str, rows: list[dict], out_path: str) -> dict:
    summary = summarise(rows)
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w") as fh:
        json.dump({"system": system, "summary": summary, "rows": rows}, fh, indent=2)
    print(json.dumps(summary, indent=2))
    return summary


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--system", choices=["lora", "base", "rules"], required=True)
    parser.add_argument("--adapter", default="outputs/lora-r16")
    parser.add_argument("--eval-file", default=EVAL_FILE)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    cases = load_cases(args.eval_file)
    out_path = args.out or os.path.join(RESULTS_DIR, f"{args.system}.json")
    if args.system == "rules":
        run_rules(cases, out_path)
    else:
        run_model(args.system, args.adapter if args.system == "lora" else None, cases, out_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
