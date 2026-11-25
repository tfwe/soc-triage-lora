"""Build the README figures and the failure analysis from committed results.

Every number here comes from a committed file under eval/results/:
the single-turn systems (lora.json, base.json, rules.json) and the 35B
baseline (baseline-35b.json, derived from the harness recordings by
derive_baseline.py). No figure is a literal in this script.

    python write_failure_analysis.py

Writes:
    eval/results/summary.md            the comparison table (README cites it)
    eval/results/failure-analysis.md   per-class failures with quotes
"""
from __future__ import annotations

import json
import os
from collections import Counter, defaultdict

RESULTS = "eval/results"
SYSTEMS = [
    ("lora", "LoRA (Qwen3.5-4B + adapter)"),
    ("base", "Base Qwen3.5-4B"),
    ("rules", "Deterministic rules"),
]
BASELINE = "baseline-35b.json"
HEADER = [
    "system", "n", "accuracy", "JSON validity", "evidence recall",
    "false-positive rate", "missed detections", "p50 latency",
]


def load(name: str) -> dict | None:
    path = os.path.join(RESULTS, name)
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def fmt(value, latency: bool = False):
    if value is None:
        return "n/a"
    if latency:
        return f"{value / 1000:.1f} s" if value >= 1000 else f"{value} ms"
    if isinstance(value, float) and value <= 1:
        return f"{value * 100:.1f}%"
    return str(value)


def row(cells: list[str]) -> str:
    assert len(cells) == len(HEADER), (len(cells), cells)
    return "| " + " | ".join(cells) + " |"


def summary_table() -> str:
    lines = [row(HEADER), "|" + "---|" * len(HEADER)]
    for system, label in SYSTEMS:
        data = load(f"{system}.json")
        if not data:
            continue
        s = data["summary"]
        lines.append(row([
            label, str(s["n"]), fmt(s["accuracy"]), fmt(s["json_validity"]),
            fmt(s.get("evidence_recall")), fmt(s["false_positive_rate"]),
            fmt(s["missed_detection_rate"]), fmt(s["p50_latency_ms"], latency=True),
        ]))
    base = load(BASELINE)
    if base:
        for split, label in (("golden", "35B baseline (ornith-1.5-35b, agentic, golden)"),
                             ("holdout", "35B baseline (ornith-1.5-35b, agentic, holdout)")):
            s = base[split]
            lines.append(row([
                label, str(s["n"]), fmt(s["accuracy"]), "n/a",
                fmt(s["evidence_recall"]), fmt(s["false_positive_rate"]),
                fmt(s["missed_detection_rate"]), fmt(s["p50_latency_ms"], latency=True),
            ]))
    return "\n".join(lines)


def failure_analysis() -> str:
    lines = ["# Failure analysis", ""]
    for system, label in SYSTEMS:
        data = load(f"{system}.json")
        if not data:
            continue
        rows = [r for r in data["rows"] if not r["correct"]]
        lines += [f"## {label} ({data['summary']['n']} cases, "
                  f"{fmt(data['summary']['accuracy'])} accuracy, "
                  f"results file: `eval/results/{system}.json`)", ""]
        if not rows:
            lines += ["No misclassified cases.", ""]
            continue
        per_class = Counter(r["expected"] for r in rows)
        lines += [f"{len(rows)} misclassified: " + ", ".join(
            f"{k}: {v}" for k, v in sorted(per_class.items())), ""]
        for r in rows:
            lines.append(
                f"- **{r['case_id']}** expected `{r['expected']}`, "
                f"answered `{r.get('decision')}`"
                + (f", invalid JSON ({r.get('error', 'schema')})" if r["valid_json"] is False else ""))
            raw = (r.get("raw") or "").strip().replace("\n", " ")[:220]
            if raw:
                lines.append(f"  > {raw}")
        lines.append("")
        grouped = defaultdict(list)
        for r in rows:
            grouped[(r["expected"], r.get("decision"))].append(r["case_id"])
        lines += ["### Miss groups", ""]
        for (expected, answered), ids in sorted(
                grouped.items(), key=lambda kv: -len(kv[1])):
            lines.append(f"- `{expected}` → `{answered}`: {len(ids)} case(s): "
                         + ", ".join(sorted(ids)))
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    os.makedirs(RESULTS, exist_ok=True)
    table = summary_table()
    with open(os.path.join(RESULTS, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write(table + "\n")
    print(table)
    with open(os.path.join(RESULTS, "failure-analysis.md"), "w", encoding="utf-8") as fh:
        fh.write(failure_analysis())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
