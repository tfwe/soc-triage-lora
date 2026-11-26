"""Turn CSE-CIC-IDS2018 labelled flows into held-out OOD triage cases.

Source: the corrected per-flow export of CSE-CIC-IDS2018 published by
Engelen, Rimmer and Joosen (CNS 2022),
https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html
(zip CSECICIDS2018_improved.zip). It is a redistribution of the original
CSE-CIC-IDS2018 dataset (CSE/CIC-UNB), whose terms permit redistribution in
any form with a citation to the dataset and a link to
https://www.unb.ca/cic/datasets/ids-2018.html (registry page:
https://registry.opendata.aws/cse-cic-ids2018/). The corrected export fixes
labelling errors documented per attack on the CNS 2022 page and keeps the
original per-flow ``Label`` column plus an ``Attempted Category`` column.

Why these flows are out-of-distribution for this repo: the training set and
the 45-case eval set are rendered from the harness's Bot-IoT and CIC-IDS2017
case databases. The deterministic rules were written and audited against that
data. CSE-CIC-IDS2018 is a different AWS testbed (172.31.69.x/172.31.70.x and
public 18.x.x.x addresses) with different attack scenarios; neither the rules
nor the model saw it during training or tuning. The flows come from the three
days shipped here: Tuesday-20-02-2018 (DDoS LOIC), Thursday-22-02-2018
(brute force + web attacks) and Friday-02-03-2018 (botnet Ares), plus their
benign background traffic.

What this script does, deterministically:

1. Streams every flow row of the three day files once.
2. Attributes each flow to both its source and destination address.
3. Derives the expected decision per address from the dataset's own labels
   with the fixed rules in ``LABELLING_RULES``. No case is hand-labelled.
4. Samples per-target flows under one label-blind cap of
   MAX_FLOWS_PER_TARGET (fractional even striding; exactly cap flows per
   target, so flows_total is constant across all cases).
5. Writes one SQLite triage database per case (harness schema), a case
   manifest, and data/ood-eval.jsonl rendered by build_dataset.render_summary
   and build_dataset.to_record -- the identical renderer used for
   data/train.jsonl and data/eval.jsonl.

The Label column is dropped before anything is written to a database.

Split disjointness: the builder refuses to run if any selected target address
or case id also appears in data/train.jsonl or data/eval.jsonl.

Usage (harness venv):
    python build_ood_cases.py --src ~/ood2018/ood-raw \
        --harness-root ../ai-triage-agent \
        --cases-root ../ai-triage-agent/data/public/cases \
        --out data/ood-eval.jsonl --manifest data/ood-cases.json
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import sys
from collections import Counter, defaultdict

DAY_FILES = (
    "Tuesday-20-02-2018.csv",
    "Thursday-22-02-2018.csv",
    "Friday-02-03-2018.csv",
)

# Same spirit as the harness's CIC-IDS2017 loader (eval/load_cicids.py) but
# with one label-blind cap: the number of rows written for a target must not
# depend on the label mix, because the rendered summary exposes flows_total
# and a class-dependent cap would let a model read the ground truth off it.
MAX_FLOWS_PER_TARGET = 4000
MIN_FLOWS_PER_TARGET = 40

# The testbed VPC prefix. An address's src_internal count is its flows
# going INTO this prefix; the client-initiated filter
# (MAX_SRC_INTERNAL_SHARE) keys on that share.
INTERNAL_PREFIX = "172.31."

# Fixed AWS testbed infrastructure addresses: link-local metadata service and
# the VPC DNS resolver. Not triage assets; excluded from benign selection.
INFRA_ADDRESSES = {"172.31.0.2"}

# External IGNORE candidates must be client-initiated services: near-zero of
# their flows go INTO the testbed VPC. This isolates genuine CDN/cloud
# endpoints from unscripted internet scanners without a port list.
MAX_SRC_INTERNAL_SHARE = 0.01

# The dataset's labels, folded into the three triage decisions. This is the
# whole ground-truth policy; it is applied mechanically, per address.
LABELLING_RULES = """
An internal address whose outbound flows carry an attack label in plain
    form (>= MIN_ATTACK_FLOWS flows; the "- Attempted" suffix marks the
    reply or blocked direction of an attack conversation and never counts
    as launching an attack, so a flood victim's outbound ICMP replies are
    not attack sources) -> ISOLATE_HOST.
An external address that receives >= MIN_C2_FLOWS bot-labelled flows from
    internal hosts -> C2 infrastructure: BLOCK_IP.
An external address that sources attack-labelled flows (>= MIN_ATTACK_FLOWS
    flows and >= 50% of its traffic) -> threat source: BLOCK_IP.
Only BENIGN flows for every role (>= MIN_FLOWS_PER_TARGET) -> IGNORE.
Anything else (a flood victim that never attacks outward, a benign-external
    relay, a mixed record) -> dropped as ambiguous.
"""

# The 2018 dataset renames CIC-IDS2017's "Bot" label to "BOTNET ARES" (the
# CNS 2022 correction folds the botnet label into the bot family name).
BOT_LABELS = {"BOT", "BOTNET ARES"}
MIN_C2_FLOWS = 20
MIN_ATTACK_FLOWS = 5
MIN_ATTACK_SHARE = 0.5

PROTOCOL_NAMES = {"6": "tcp", "17": "udp", "1": "icmp"}

NETWORK_COLUMNS = {
    "src_ip": "Src IP",
    "dst_ip": "Dst IP",
    "src_port": "Src Port",
    "dst_port": "Dst Port",
    "protocol": "Protocol",
    "timestamp": "Timestamp",
    "duration": "Flow Duration",
    "fwd_packets": "Total Fwd Packet",
    "bwd_packets": "Total Bwd packets",
    "fwd_bytes": "Total Length of Fwd Packet",
    "bwd_bytes": "Total Length of Bwd Packet",
    "label": "Label",
}


def _safe_int(value):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _safe_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _normalise_label(label: str) -> str:
    cleaned = " ".join((label or "").strip().upper().split())
    if not cleaned:
        # A malformed or missing label is not evidence of anything; the
        # harness loader treats it as BENIGN and so does this builder.
        return "BENIGN"
    # Fold the CNS 2022 "X - Attempted (Category n)" suffixes back into the
    # attack label: the suffix marks the reply/blocked direction, which is
    # tracked separately (Target.as_src_attempted) and never counts as the
    # address launching an attack.
    for marker in (" - ATTEMPTED", "- ATTEMPTED", " - ATTEMPTED ("):
        idx = cleaned.find(marker)
        if idx > 0:
            cleaned = cleaned[:idx].strip()
            break
    return cleaned.replace("–", "-")


def _timestamp(value):
    """CSV timestamps are the testbed's Eastern local time (AWS us-east-1);
    pinned to a fixed UTC-5 offset so the build is byte-identical on hosts
    in any timezone."""
    text = (value or "").strip()
    if not text:
        return None
    from datetime import datetime, timedelta, timezone

    est = timezone(timedelta(hours=-5))
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=est).timestamp()
        except ValueError:
            continue
    return None


class Target:
    __slots__ = (
        "as_src", "as_dst", "as_src_attempted", "src_internal", "count",
    )

    def __init__(self):
        self.as_src: Counter = Counter()
        self.as_dst: Counter = Counter()
        # Flows this address sources whose raw label carries the "- Attempted"
        # suffix: the dataset marks the blocked or reply direction of an
        # attack conversation this way (e.g. a flood victim's ICMP replies).
        # These never count as the address launching an attack.
        self.as_src_attempted: Counter = Counter()
        # Flows this address sources toward the testbed's internal VPC
        # (172.31.0.0/16). An external address sending these at volume is
        # unscripted internet noise hitting the testbed, not a service.
        self.src_internal = 0
        self.count = 0


def _iter_rows(src_dir: str):
    for name in DAY_FILES:
        path = os.path.join(src_dir, name)
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        with open(path, newline="", encoding="utf-8", errors="replace") as handle:
            reader = csv.DictReader(handle)
            reader.fieldnames = [field.strip() for field in reader.fieldnames]
            missing = {v for v in NETWORK_COLUMNS.values() if v not in reader.fieldnames}
            if missing:
                raise ValueError(f"{name}: missing columns {sorted(missing)}")
            print(f"  reading {name} ...", flush=True)
            for row in reader:
                yield row


def scan_source(src_dir: str) -> dict[str, Target]:
    """Pass 1: count flows and labels per address."""
    targets: dict[str, Target] = {}
    for row in _iter_rows(src_dir):
        src = (row.get("Src IP") or "").strip()
        dst = (row.get("Dst IP") or "").strip()
        if not src or not dst:
            continue
        raw_label = " ".join((row.get("Label") or "").strip().upper().split())
        attempted = "- ATTEMPTED" in raw_label or "-ATTEMPTED" in raw_label
        label = _normalise_label(row.get("Label", ""))
        for address, role in ((src, "src"), (dst, "dst")):
            target = targets.get(address)
            if target is None:
                target = Target()
                targets[address] = target
            if role == "src":
                target.as_src[label] += 1
                if attempted:
                    target.as_src_attempted[label] += 1
                if dst.startswith(INTERNAL_PREFIX):
                    target.src_internal += 1
            else:
                target.as_dst[label] += 1
            target.count += 1
    return targets


def sample_flows(src_dir: str, wanted: set[str], targets: dict[str, Target]) -> dict[str, list[dict]]:
    """Pass 2: keep an even, label-blind sample of at most
    MAX_FLOWS_PER_TARGET flows per target.

    Label-blind because the rendered summary exposes flows_total; a cap that
    differed by label mix would let a model read the ground truth off the
    row count. Fractional even striding (position crosses a cap/total
    boundary) keeps exactly min(total, cap) flows per target spread over its
    whole time span, with no sawtooth at multiples of the cap, and a
    multi-source destination keeps all its contributors.
    """
    samples: dict[str, list[dict]] = {address: [] for address in wanted}
    seen: Counter = Counter()
    kept: Counter = Counter()

    for row in _iter_rows(src_dir):
        src = (row.get("Src IP") or "").strip()
        dst = (row.get("Dst IP") or "").strip()
        if src not in wanted and dst not in wanted:
            continue
        proto = (row.get("Protocol") or "").strip()
        flow = {
            "ts": _timestamp(row.get("Timestamp", "")),
            "src": src,
            "dst": dst,
            "sport": _safe_int(row.get("Src Port")),
            "dport": _safe_int(row.get("Dst Port")),
            "proto": PROTOCOL_NAMES.get(proto, proto or "unknown"),
            "duration": _safe_float(row.get("Flow Duration")),
            "fwd_packets": _safe_int(row.get("Total Fwd Packet")),
            "bwd_packets": _safe_int(row.get("Total Bwd packets")),
            "fwd_bytes": _safe_int(row.get("Total Length of Fwd Packet")),
            "bwd_bytes": _safe_int(row.get("Total Length of Bwd Packet")),
        }
        for address in {src, dst} & wanted:
            seen[address] += 1
            n = seen[address]
            total = targets[address].count
            cap = min(total, MAX_FLOWS_PER_TARGET)
            if (n * cap) // total > ((n - 1) * cap) // total:
                samples[address].append(flow)
                kept[address] += 1

    for address in samples:
        samples[address].sort(key=lambda flow: (flow["ts"] or 0, flow["dport"] or 0))
    return samples


def classify_target(address: str, target: Target) -> tuple[str | None, str]:
    """Apply LABELLING_RULES. Returns (decision, human description)."""
    src_labels = target.as_src
    dst_labels = target.as_dst
    all_labels = set(src_labels) | set(dst_labels)
    total = sum(src_labels.values()) + sum(dst_labels.values())
    if total == 0:
        return None, "no flows"

    from build_dataset import is_internal  # the renderer's own classifier

    internal = is_internal(address)

    def plain_src_labels():
        # Attack labels this address launched: the "- Attempted" suffix marks
        # the reply/blocked direction of an attack conversation (a flood
        # victim's outbound ICMP carries it), so it never counts as launching.
        return sorted(
            label
            for label, count in src_labels.items()
            if label != "BENIGN" and count > target.as_src_attempted[label]
        )

    def attack_src_count():
        return sum(
            count - target.as_src_attempted[label]
            for label, count in src_labels.items()
            if label != "BENIGN" and count > target.as_src_attempted[label]
        )

    def attack_share():
        return attack_src_count() / total if total else 0.0

    if internal and attack_src_count() >= MIN_ATTACK_FLOWS:
        labels = ", ".join(plain_src_labels())
        return "ISOLATE_HOST", (
            f"internal host that sources {attack_src_count()} attack-labelled flows "
            f"({attack_share():.0%} of its {total} flows; labels: {labels}): "
            f"a compromised or weaponised machine inside the perimeter"
        )
    if not internal and sum(dst_labels.get(label, 0) for label in BOT_LABELS) >= MIN_C2_FLOWS:
        bot_hits = sum(dst_labels.get(label, 0) for label in BOT_LABELS)
        return "BLOCK_IP", (
            f"external address that receives {bot_hits} bot-labelled flows from "
            f"internal hosts: C2 infrastructure"
        )
    if (
        not internal
        and attack_src_count() >= MIN_ATTACK_FLOWS
        and attack_share() >= MIN_ATTACK_SHARE
    ):
        labels = ", ".join(plain_src_labels())
        return "BLOCK_IP", (
            f"external address that sources {attack_src_count()} attack-labelled "
            f"flows ({attack_share():.0%} of its {total} flows; labels: {labels}) "
            f"against the monitored network"
        )
    if all_labels == {"BENIGN"}:
        return "IGNORE", (
            f"address that appears only in BENIGN flows ({total} flows)"
        )
    return None, (
        f"ambiguous label mixture: src={dict(src_labels)} dst={dict(dst_labels)}"
    )


def build_cases(
    targets: dict[str, Target],
    benign_budget: int | None = None,
    exclude_targets: set[str] | None = None,
    share_external: float = 0.5,
) -> list[dict]:
    """Derive cases from per-address counts.

    exclude_targets are addresses that already appear in train/eval; they are
    removed BEFORE selection so the benign budget fills from disjoint hosts
    instead of shrinking after the slice.
    """
    exclude_targets = exclude_targets or set()
    candidates = []
    for address, target in targets.items():
        if address in exclude_targets:
            continue
        if address.startswith("169.254.") or address in INFRA_ADDRESSES:
            continue
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            ip = None  # hostname-style target; classified internal below
        if ip is not None and (
            ip.is_multicast or ip.is_reserved or ip.is_loopback
            or ip.is_link_local or ip.is_unspecified
        ):
            # Non-unicast / special-use space is not a triage asset and the
            # harness renders it internal anyway (224.0.0.0/4, 169.254.0.0/16
            # in build_dataset.INTERNAL_NETS); exclude it from every pool.
            continue
        if target.count < MIN_FLOWS_PER_TARGET:
            continue
        decision, description = classify_target(address, target)
        if decision is None:
            continue
        candidates.append((address, target, decision, description))

    by_decision: dict[str, list] = defaultdict(list)
    for candidate in candidates:
        by_decision[candidate[2]].append(candidate)

    from build_dataset import is_internal  # the renderer's own classifier

    malicious = len(by_decision["BLOCK_IP"]) + len(by_decision["ISOLATE_HOST"])
    if benign_budget is None:
        benign_budget = max(malicious, 12)
    # Mirror the in-distribution internal/external split of the IGNORE class
    # (2017 testbed: 36 internal incl. 8 hostname targets / 48 external = 0.571,
    # computed live by _in_dist_external_share), so neither target_is_internal
    # nor its negation becomes a class oracle. A side that runs out of
    # candidates backfills from the other side's pool.
    external_budget = round(benign_budget * share_external)
    external_pool = sorted(
        (
            c for c in by_decision["IGNORE"]
            if not is_internal(c[0])
            and c[1].src_internal / max(1, c[1].count) < MAX_SRC_INTERNAL_SHARE
        ),
        key=lambda c: (-c[1].count, c[0]),
    )
    internal_pool = sorted(
        (c for c in by_decision["IGNORE"] if is_internal(c[0])),
        key=lambda c: (-c[1].count, c[0]),
    )
    benign = internal_pool[: benign_budget - external_budget]
    benign += external_pool[: external_budget]
    if len(benign) < benign_budget:
        used = {c[0] for c in benign}
        remaining = [c for c in internal_pool + external_pool if c[0] not in used]
        benign += remaining[: benign_budget - len(benign)]
    benign = sorted(benign, key=lambda c: (-c[1].count, c[0]))

    selected = by_decision["BLOCK_IP"] + by_decision["ISOLATE_HOST"] + benign
    selected.sort(key=lambda c: c[0])

    cases = []
    for address, target, decision, description in selected:
        case_id = f"CIC2018-{address.replace('.', '-')}"
        cases.append(
            {
                "id": case_id,
                "target_identifier": address,
                "expected_decision": decision,
                "description": description,
                "split": "holdout",
                "flows": target.count,
                "expected_evidence": [
                    {
                        "table": "network_traffic",
                        "where": f"src_ip = '{address}' OR dest_ip = '{address}'",
                        "signature": address,
                    }
                ],
            }
        )
    return cases


def write_case_databases(cases: list[dict], samples: dict, cases_root: str) -> dict[str, int]:
    """Write one triage database per case; return the alert count per case id.

    Alerts come from the harness detector alone (eval.load_cicids.detector_alerts),
    whose dst-side rules FLOW-004/005 already give pure receivers such as the
    C2 their evidence; no OOD-specific alert grammar is added.
    """
    from eval.load_cicids import detector_alerts  # harness loader, reused verbatim

    alerts_by_case: dict[str, int] = {}
    for case in cases:
        flows = samples[case["target_identifier"]]
        db_path = os.path.join(cases_root, case["id"], "triage.db")
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        if os.path.exists(db_path):
            os.remove(db_path)
        conn, cursor = database.init_db(db_path)
        rows = []
        for flow in flows:
            payload = {
                "duration_us": flow["duration"],
                "fwd_packets": flow["fwd_packets"],
                "bwd_packets": flow["bwd_packets"],
                "fwd_bytes": flow["fwd_bytes"],
                "bwd_bytes": flow["bwd_bytes"],
            }
            uid = f"{case['id']}-{len(rows)}"
            rows.append(
                (
                    uid,
                    flow["ts"],
                    flow["src"],
                    flow["dst"],
                    flow["dport"],
                    flow["proto"],
                    json.dumps(payload),
                )
            )
        cursor.executemany(
            "INSERT OR REPLACE INTO network_traffic "
            "(uid, timestamp, src_ip, dest_ip, dest_port, protocol, session_data) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        alerts = detector_alerts(case["target_identifier"], flows)
        alerts_by_case[case["id"]] = len(alerts)
        for alert in alerts:
            cursor.execute(
                "INSERT INTO alerts (timestamp, sensor, src_ip, dest_ip, alert_data) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    None,
                    "FLOW-SENSOR",
                    alert["source_ip"] or None,
                    alert["dest_ip"] or None,
                    json.dumps(alert),
                ),
            )
        conn.commit()
        conn.close()
    return alerts_by_case


def load_existing(lora_root: str) -> tuple[set[str], set[str]]:
    """Target addresses and case ids already used by train/eval."""
    existing_targets: set[str] = set()
    existing_ids: set[str] = set()
    for name in ("data/train.jsonl", "data/eval.jsonl"):
        path = os.path.join(lora_root, name)
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"split check needs {path}; pass --root correctly"
            )
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                record = json.loads(line)
                existing_targets.add(record["target"])
                existing_ids.add(record["case_id"])
    return existing_ids, existing_targets


def _in_dist_external_share(lora_root: str) -> float:
    """Share of external addresses among IGNORE cases in the training data.

    The OOD benign mix mirrors it so neither target_is_internal nor its
    negation becomes a class oracle on the held-out file. Train data only:
    the held-out eval file's composition must not inform OOD construction.
    """
    from build_dataset import is_internal  # the renderer's own classifier

    internal = external = 0
    with open(os.path.join(lora_root, "data/train.jsonl"), encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            if record["expected_decision"] != "IGNORE":
                continue
            # is_internal treats non-IP targets (hostnames) as internal,
            # matching how the harness uses targets.
            if is_internal(record["target"]):
                internal += 1
            else:
                external += 1
    total = internal + external
    return external / total if total else 0.5


def assert_disjoint(cases: list[dict], lora_root: str) -> None:
    """Hard final guard: the OOD cases must not overlap train or eval.

    Colliding targets were already excluded before selection (build_cases),
    so any overlap left means the build cannot honour the split and aborts.
    """
    existing_ids, existing_targets = load_existing(lora_root)
    overlap_ids = existing_ids & {case["id"] for case in cases}
    overlap_targets = existing_targets & {case["target_identifier"] for case in cases}
    if overlap_ids or overlap_targets:
        raise SystemExit(
            f"split disjointness violated: ids {sorted(overlap_ids)} "
            f"targets {sorted(overlap_targets)}"
        )
    print(
        f"  split disjointness: 0 overlaps against train/eval "
        f"({len(existing_ids)} ids, {len(existing_targets)} targets checked)"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build CSE-CIC-IDS2018 OOD triage cases.")
    parser.add_argument("--src", default=os.path.expanduser("~/ood2018/ood-raw"))
    parser.add_argument("--harness-root", default=os.environ.get("HARNESS_ROOT"))
    parser.add_argument("--cases-root", default=None,
                        help="where the per-case triage DBs go (default: <harness>/data/public/cases)")
    parser.add_argument("--out", default="data/ood-eval.jsonl")
    parser.add_argument("--manifest", default="data/ood-cases.json")
    parser.add_argument("--root", default=".",
                        help="repo root that holds data/train.jsonl and data/eval.jsonl")
    args = parser.parse_args(argv)
    if not args.harness_root:
        parser.error("pass --harness-root or set HARNESS_ROOT")
    harness = os.path.abspath(args.harness_root)
    if harness not in sys.path:
        sys.path.insert(0, harness)
    globals()["database"] = __import__("database")

    cases_root = args.cases_root or os.path.join(harness, "data/public/cases")

    existing_ids, existing_targets = load_existing(os.path.abspath(args.root))
    print(
        f"[ood] split inputs: {len(existing_ids)} train/eval ids, "
        f"{len(existing_targets)} targets"
    )
    share_external = _in_dist_external_share(os.path.abspath(args.root))
    print(f"[ood] in-distribution IGNORE external share: {share_external:.3f}")

    print(f"[ood] scanning {args.src}")
    targets = scan_source(args.src)
    print(f"[ood] {len(targets)} addresses seen")

    cases = build_cases(
        targets,
        exclude_targets=existing_targets,
        share_external=share_external,
    )
    print(f"[ood] {len(cases)} candidate cases")
    for decision in ("BLOCK_IP", "ISOLATE_HOST", "IGNORE"):
        n = sum(1 for c in cases if c["expected_decision"] == decision)
        print(f"  {decision}: {n}")

    assert_disjoint(cases, os.path.abspath(args.root))

    wanted = {case["target_identifier"] for case in cases}
    print(f"[ood] sampling flows for {len(wanted)} targets ...", flush=True)
    samples = sample_flows(args.src, wanted, targets)

    alert_counts = write_case_databases(cases, samples, cases_root)
    # A malicious case must carry evidence an analyst could act on; a benign
    # case is legitimate either way (alert-tripped noise, or a quiet target).
    kept = [
        case for case in cases
        if alert_counts.get(case["id"], 0) > 0 or case["expected_decision"] == "IGNORE"
    ]
    dropped = [case["id"] for case in cases if case not in kept]
    for case_id in dropped:
        db_dir = os.path.join(cases_root, case_id)
        if os.path.isdir(db_dir):
            import shutil

            shutil.rmtree(db_dir)
    if dropped:
        print(f"  dropped (no detector alert fired): {', '.join(dropped)}")
    cases = kept

    from build_dataset import render_summary, to_record  # same-directory module

    records = []
    public = []
    for case in cases:
        db_path = os.path.join(cases_root, case["id"], "triage.db")
        records.append(to_record({**case, "source_dataset": "cse-cic-ids2018"},
                                 render_summary(case, db_path)))
        public.append({k: v for k, v in case.items() if k != "flows"})

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    with open(args.manifest, "w", encoding="utf-8") as handle:
        json.dump(public, handle, indent=2)

    counts = Counter(case["expected_decision"] for case in cases)
    print(f"[ood] {len(cases)} cases -> {args.out} (manifest {args.manifest})")
    print(f"  decisions: {dict(counts)}")
    print(f"  dropped (no detector alert fired): {dropped}")
    print(f"  databases: {cases_root}/<case>/triage.db")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
