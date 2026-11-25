"""Render normalized alert summaries from triage case databases.

Reads the harness's per-case SQLite databases and the dataset label files,
emits one JSONL record per case:

    {"case_id", "target", "summary_hash", "split", "messages": [...], "answer": {...}}

- dev-split dataset cases -> data/train.jsonl
- holdout dataset cases + the 31 golden cases -> data/eval.jsonl

No golden or holdout case reaches the training file. Deterministic: the same
databases produce the same bytes, so `summary_hash` pins the split.

Usage (harness venv, from the harness root or with --harness-root):
    python build_dataset.py --harness-root ../ai-triage-agent --out data/
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import sqlite3
from collections import Counter

from prompts import EVIDENCE_TYPES, SYSTEM_PROMPT

MAX_FLOWS = 20          # evenly sampled flow rows per summary
MAX_ENDPOINT = 40       # endpoint rows rendered (post-compromise signal first)
MAX_EVIDENCE_ROWS = 60  # DESIGN §2: total evidence rows rendered per case

PC_MARKERS = ("nmap", "-enc", "encodedcommand", "downloadstring", "vssadmin",
              "/tmp/.", "chmod +x", "bash -i", "nc -e", "mimikatz", "curl",
              "wget", "invoke-", "useradd", "shadow", "powershell -nop",
              "accepted password", "accepted publickey")

# DESIGN §3 evidence type enum, keyed by the SQLite table an expected_evidence row cites.
TABLE_TO_EVIDENCE_TYPE = {
    "alerts": "alert",
    "endpoint_events": "endpoint_event",
    "network_traffic": "flow",
    "firewall_events": "firewall",
}

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/8",
)]


def is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in net for net in INTERNAL_NETS)


def _rows(db: sqlite3.Connection, table: str) -> list[dict]:
    return [dict(r) for r in db.execute(f"SELECT * FROM {table}")]


def _json_or_text(raw: str) -> dict:
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return {"message": raw}


def _even_sample(rows: list, k: int) -> list:
    """Evenly strided sample of at most k rows, original order preserved."""
    if k <= 0:
        return []
    if len(rows) <= k:
        return list(rows)
    stride = len(rows) / k
    return [rows[int(i * stride)] for i in range(k)]


def render_summary(case: dict, db_path: str) -> dict:
    """One normalized summary dict for a case. Deterministic.

    `stats` are computed over the FULL case database, before any sampling or
    truncation, so a 894-flow case reports flows_total 894 and every external
    IP is counted even if it falls outside the rendered flow sample. The
    rendered evidence lists are capped at MAX_EVIDENCE_ROWS in total
    (DESIGN §2): endpoint (post-compromise first) -> alerts -> flows -> firewall.
    """
    target = case["target_identifier"]
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    try:
        alerts, endpoint, flows, firewall = [], [], [], []

        for row in _rows(db, "alerts"):
            payload = _json_or_text(row["alert_data"])
            alerts.append({
                "source": "alert",
                "sensor": row["sensor"],
                "sig_id": payload.get("sig_id"),
                "msg": payload.get("message") or payload.get("message_id") or row["alert_data"][:200],
                "priority": payload.get("priority"),
                "src_ip": row["src_ip"],
                "dest_ip": row["dest_ip"],
            })

        for row in _rows(db, "endpoint_events"):
            payload = _json_or_text(row["event_data"])
            endpoint.append({
                "source": payload.get("source", row["source"]),
                "host": row["hostname"],
                "process": payload.get("process"),
                "msg": payload.get("message") or payload.get("cmd") or payload.get("command") or row["event_data"][:200],
            })

        for row in _rows(db, "network_traffic"):
            session = _json_or_text(row["session_data"])
            conn = session.get("connection", {})
            flows.append({
                "src_ip": row["src_ip"],
                "dest_ip": row["dest_ip"],
                "dest_port": row["dest_port"],
                "bytes_sent": conn.get("bytes_sent"),
                "bytes_received": conn.get("bytes_received"),
                "state": conn.get("state"),
            })

        for row in _rows(db, "firewall_events"):
            firewall.append({
                "source": "firewall",
                "msg_id": row["message_id"],
                "msg": row["message"][:200],
            })
    finally:
        db.close()

    # ---- stats: over the complete data, before any sampling ----
    def _msg(e):
        return (e["msg"] or "").lower()

    failed = sum(1 for e in endpoint if "failed password" in _msg(e))
    accepted = sum(1 for e in endpoint
                   if "accepted password" in _msg(e) or "accepted publickey" in _msg(e))
    external = sorted({f["dest_ip"] for f in flows if not is_internal(f["dest_ip"])}
                      | {f["src_ip"] for f in flows if not is_internal(f["src_ip"])}
                      | {a["src_ip"] for a in alerts if a["src_ip"] and not is_internal(a["src_ip"])})
    stats = {
        "alerts_total": len(alerts),
        "endpoint_events_total": len(endpoint),
        "flows_total": len(flows),
        "failed_logons": failed,
        "successful_logons": accepted,
        "external_ips": external,
        "target_is_internal": is_internal(target),
    }

    # ---- rendered evidence: capped, post-compromise endpoint signal first ----
    endpoint.sort(key=lambda e: 0 if any(m in _msg(e) for m in PC_MARKERS) else 1)
    if len(endpoint) > MAX_ENDPOINT:
        endpoint = endpoint[:MAX_ENDPOINT // 2] + endpoint[-MAX_ENDPOINT // 2:]
    budget = MAX_EVIDENCE_ROWS - len(endpoint)
    alerts = _even_sample(alerts, budget)
    budget -= len(alerts)
    flows = _even_sample(flows, min(MAX_FLOWS, budget))
    budget -= len(flows)
    firewall = _even_sample(firewall, budget)

    return {
        "alerts": alerts,
        "endpoint_events": endpoint,
        "flows": flows,
        "firewall_events": firewall,
        "stats": stats,
    }


def build_answer(case: dict) -> dict:
    """Ground-truth output record from the dataset's own labels.

    Evidence types are mapped from the SQLite table name to the DESIGN §3 enum.
    """
    evidence = []
    for item in case.get("expected_evidence", []):
        table = item.get("table", "alerts")
        if table in TABLE_TO_EVIDENCE_TYPE:
            etype = TABLE_TO_EVIDENCE_TYPE[table]
        elif table in EVIDENCE_TYPES:  # already an enum value (synthetic cases)
            etype = table
        else:
            raise ValueError(f"{case.get('id')}: unknown evidence table {table!r}")
        evidence.append({"type": etype, "quote": item["signature"]})
    return {
        "decision": case["expected_decision"],
        "confidence": 0.9,
        "rationale": case["description"],
        "evidence": evidence,
    }


def to_record(case: dict, summary: dict) -> dict:
    blob = json.dumps(summary, sort_keys=True, ensure_ascii=False)
    return {
        "case_id": case["id"],
        "target": case["target_identifier"],
        "summary_hash": hashlib.sha256(blob.encode()).hexdigest()[:16],
        "split": case.get("split", "golden"),
        "source_dataset": case.get("source_dataset", "golden"),
        "expected_decision": case["expected_decision"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(summary, ensure_ascii=False)},
            {"role": "assistant", "content": json.dumps(build_answer(case), ensure_ascii=False)},
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harness-root", default=os.environ.get("HARNESS_ROOT"),
                        help="ai-triage-agent checkout (default: $HARNESS_ROOT)")
    parser.add_argument("--out", default="data")
    args = parser.parse_args(argv)
    if not args.harness_root:
        parser.error("pass --harness-root or set HARNESS_ROOT")

    harness = args.harness_root
    golden = json.load(open(os.path.join(harness, "eval/golden_dataset.json")))
    merged = json.load(open(os.path.join(harness, "eval/datasets/public.json")))
    cases_db = os.path.join(harness, "data/cases")
    public_db = os.path.join(harness, "data/public/cases")

    train, evalr = [], []
    for case in merged:
        db_path = os.path.join(public_db, case["id"], "triage.db")
        rec = to_record(case, render_summary(case, db_path))
        (train if case.get("split") == "dev" else evalr).append(rec)
    for case in golden:
        db_path = os.path.join(cases_db, case["id"], "triage.db")
        evalr.append(to_record(case, render_summary(case, db_path)))

    os.makedirs(args.out, exist_ok=True)
    for name, records in (("train.jsonl", train), ("eval.jsonl", evalr)):
        path = os.path.join(args.out, name)
        with open(path, "w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        decisions = Counter(r["expected_decision"] for r in records)
        print(f"[{name}] {len(records)} cases, decisions: {dict(decisions)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
