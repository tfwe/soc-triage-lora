"""Derive eval/results/baseline-35b.json from the harness's recorded 35B runs.

The 35B figures in the README/summary must come from a committed file, not
from literals in the report script. This reads the two harness recordings,
checks their internal consistency, and writes one compact JSON that
write_failure_analysis.py reads.

    python derive_baseline.py --harness-root ../ai-triage-agent
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os

SOURCES = {
    "golden": "eval/results/agent.json",
    "holdout": "eval/results/public-holdout-ornith-final.json",
}
OUT = "eval/results/baseline-35b.json"


def _split(data: dict) -> dict:
    agent = data["agent"]
    rows = data["per_case"]
    correct = sum(1 for r in rows if r["decision"] == r["expected"])
    benign = [r for r in rows if r["expected"] == "IGNORE"]
    fp = sum(1 for r in benign if r["decision"] != "IGNORE")
    malicious = [r for r in rows if r["expected"] != "IGNORE"]
    missed = sum(1 for r in malicious if r["decision"] in (None, "IGNORE"))
    # Cross-check the recorded aggregates against the per-case rows.
    assert correct == agent["correct"], ("correct", correct, agent["correct"])
    assert len(rows) == agent["cases"], ("cases", len(rows), agent["cases"])
    assert fp == agent["false_positives"], ("fp", fp, agent["false_positives"])
    assert missed == agent["missed"], ("missed", missed, agent["missed"])
    return {
        "n": agent["cases"],
        "correct": correct,
        "accuracy": round(agent["accuracy"], 4),
        "false_positives": fp,
        "benign_cases": len(benign),
        "false_positive_rate": round(agent["false_positive_rate"], 4),
        "missed": missed,
        "malicious_cases": len(malicious),
        "missed_detection_rate": round(agent["miss_rate"], 4),
        "evidence_recall": agent["evidence_recall"],
        "p50_latency_ms": agent["latency_p50_ms"],
        "per_case": [
            {"case_id": r["id"], "expected": r["expected"], "decision": r["decision"],
             "correct": r["decision"] == r["expected"]}
            for r in rows
        ],
    }


def derive(harness_root: str) -> dict:
    out = {"model": None, "mode": "agentic (tool-using, recorded by the harness)",
           "sources": {}}
    for split, rel in SOURCES.items():
        raw = open(os.path.join(harness_root, rel), "rb").read()
        data = json.loads(raw)
        out["model"] = data["model"]
        out["sources"][split] = {
            "file": rel,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "dataset": data["dataset"],
            "recorded_at": data["recorded_at"],
        }
        out[split] = _split(data)
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harness-root", default=os.environ.get("HARNESS_ROOT"))
    args = parser.parse_args(argv)
    if not args.harness_root:
        parser.error("pass --harness-root or set HARNESS_ROOT")
    result = derive(args.harness_root)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, sort_keys=True)
        fh.write("\n")
    for split in SOURCES:
        s = result[split]
        print(f"[35b {split}] n={s['n']} correct={s['correct']} acc={s['accuracy']} "
              f"fpr={s['false_positive_rate']} miss={s['missed_detection_rate']} "
              f"recall={s['evidence_recall']} p50={s['p50_latency_ms']}ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
