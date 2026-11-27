"""Offline tests: schema, split hygiene, determinism. No network, no GPU."""
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from eval_lora import parse_answer  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_jsonl(name):
    path = os.path.join(REPO, "data", name)
    if not os.path.exists(path):
        return []
    return [json.loads(line) for line in open(path) if line.strip()]


def valid_answer(decision="ISOLATE_HOST", quote="Failed password for deploy"):
    return json.dumps({
        "decision": decision,
        "confidence": 0.9,
        "rationale": "brute force followed by a successful logon",
        "evidence": [{"type": "endpoint_event", "quote": quote}],
    })


def test_parse_answer_accepts_schema_valid_object():
    obj, err = parse_answer(valid_answer())
    assert err is None
    assert obj["decision"] == "ISOLATE_HOST"


def test_parse_answer_rejects_bad_decision():
    _, err = parse_answer(valid_answer(decision="NUKE_SITE"))
    assert err and "bad decision" in err


def test_parse_answer_rejects_out_of_range_confidence():
    _, err = parse_answer(valid_answer().replace("0.9", "1.7"))
    assert err and "confidence" in err


def test_parse_answer_rejects_non_json():
    _, err = parse_answer("The host looks compromised, I would isolate it.")
    assert err and "no JSON" in err


def test_parse_answer_tolerates_wrapped_json():
    text = "Sure: " + valid_answer() + " Hope that helps."
    obj, err = parse_answer(text)
    assert err is None and obj["decision"] == "ISOLATE_HOST"


def test_train_eval_files_exist_and_are_disjoint():
    train = load_jsonl("train.jsonl")
    evalr = load_jsonl("eval.jsonl")
    assert train and evalr, "commit data/train.jsonl and data/eval.jsonl first"
    train_ids = {r["case_id"] for r in train}
    eval_ids = {r["case_id"] for r in evalr}
    assert not train_ids & eval_ids


def test_no_golden_case_in_train():
    train = load_jsonl("train.jsonl")
    assert not any(r["case_id"].startswith("CASE-") for r in train)


def test_class_balance_reaches_all_three_decisions():
    train = load_jsonl("train.jsonl")
    decisions = {r["expected_decision"] for r in train}
    assert decisions == {"BLOCK_IP", "ISOLATE_HOST", "IGNORE"}


def test_train_summary_hashes_are_deterministic():
    train = load_jsonl("train.jsonl")
    seen = {}
    for r in train:
        blob = json.dumps(json.loads(r["messages"][1]["content"]), sort_keys=True, ensure_ascii=False)
        assert hashlib.sha256(blob.encode()).hexdigest()[:16] == r["summary_hash"], r["case_id"]
        seen[r["summary_hash"]] = seen.get(r["summary_hash"], 0) + 1
    assert all(count == 1 for count in seen.values()), "duplicate summaries in train"


def test_eval_covers_31_golden_cases():
    evalr = load_jsonl("eval.jsonl")
    golden = [r for r in evalr if r["case_id"].startswith("CASE-")]
    assert len(golden) == 31


def test_synthetic_records_have_verbatim_evidence_and_real_rationale():
    # DESIGN §3: every evidence quote must appear verbatim in the input summary,
    # and no synthetic record may carry the old placeholder rationale.
    syn = [r for r in load_jsonl("train.jsonl") if r.get("source_dataset") == "synthetic"]
    assert syn, "no synthetic records in data/train.jsonl: run gen_scenarios.py"
    for r in syn:
        user = r["messages"][1]["content"]
        answer = json.loads(r["messages"][2]["content"])
        assert answer["evidence"], r["case_id"]
        for item in answer["evidence"]:
            assert item["quote"] and item["quote"] in user, (r["case_id"], item["quote"])
        assert "SYN-" not in answer["rationale"] and "synthetic" not in answer["rationale"].lower(), r["case_id"]


def test_dev_records_have_verbatim_evidence():
    dev = [r for r in load_jsonl("train.jsonl") if r.get("source_dataset") != "synthetic"]
    assert dev, "no dev records in data/train.jsonl"
    for r in dev:
        user = r["messages"][1]["content"]
        answer = json.loads(r["messages"][2]["content"])
        for item in answer["evidence"]:
            assert item["quote"] in user, (r["case_id"], item["quote"])


def test_summary_hashes_disjoint_between_train_and_eval():
    train_h = {r["summary_hash"] for r in load_jsonl("train.jsonl")}
    eval_h = {r["summary_hash"] for r in load_jsonl("eval.jsonl")}
    assert not train_h & eval_h, sorted(train_h & eval_h)


def test_summary_hash_unique_across_all_records():
    records = load_jsonl("train.jsonl") + load_jsonl("eval.jsonl")
    hashes = [r["summary_hash"] for r in records]
    assert len(hashes) == len(set(hashes)), "duplicate summary_hash across records"


def test_synthetic_ignore_has_external_targets():
    # Shortcut guard: an external target must not identify BLOCK_IP. At least
    # 15 synthetic IGNORE records target an external IP.
    syn_ignore = [r for r in load_jsonl("train.jsonl")
                  if r.get("source_dataset") == "synthetic" and r["expected_decision"] == "IGNORE"]
    ext = [r for r in syn_ignore
           if not json.loads(r["messages"][1]["content"])["stats"]["target_is_internal"]]
    assert len(ext) >= 15, len(ext)


def test_synthetic_rationale_names_only_rendered_entities():
    # Every IP and username the rationale names must appear in the rendered input.
    import re
    syn = [r for r in load_jsonl("train.jsonl") if r.get("source_dataset") == "synthetic"]
    assert syn
    for r in syn:
        user = r["messages"][1]["content"]
        rationale = json.loads(r["messages"][2]["content"])["rationale"]
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", rationale):
            assert ip in user, (r["case_id"], ip)
        for name in re.findall(r"account ([a-z_]+)", rationale):
            assert f'"{name}"' in user or f" {name} " in user or f"{name}" in user, (r["case_id"], name)


def test_evidence_types_are_schema_enum():
    from prompts import EVIDENCE_TYPES
    for r in load_jsonl("train.jsonl") + load_jsonl("eval.jsonl"):
        for item in json.loads(r["messages"][2]["content"])["evidence"]:
            assert item["type"] in EVIDENCE_TYPES, (r["case_id"], item["type"])


def test_system_prompt_single_source():
    # prompts.py is the only definition; every record carries exactly that text.
    from prompts import SYSTEM_PROMPT
    for r in load_jsonl("train.jsonl") + load_jsonl("eval.jsonl"):
        assert r["messages"][0]["content"] == SYSTEM_PROMPT, r["case_id"]
    src_defs = []
    for name in ("build_dataset.py", "gen_scenarios.py", "train_lora.py", "eval_lora.py"):
        text = open(os.path.join(REPO, name), encoding="utf-8").read()
        if "You are a SOC triage model" in text:
            src_defs.append(name)
    assert not src_defs, src_defs


def test_evidence_row_cap_and_stats_precede_truncation():
    # DESIGN §2: rendered evidence is capped at 60 rows total.
    for r in load_jsonl("train.jsonl") + load_jsonl("eval.jsonl"):
        s = json.loads(r["messages"][1]["content"])
        rows = len(s["alerts"]) + len(s["endpoint_events"]) + len(s["flows"]) + len(s["firewall_events"])
        assert rows <= 60, (r["case_id"], rows)
        st = s["stats"]
        assert st["flows_total"] >= len(s["flows"]), r["case_id"]
        assert st["endpoint_events_total"] >= len(s["endpoint_events"]), r["case_id"]


def test_baseline_figures_come_from_committed_file():
    base = json.load(open(os.path.join(REPO, "eval/results/baseline-35b.json")))
    assert base["golden"]["n"] == 31 and base["holdout"]["n"] == 14
    text = open(os.path.join(REPO, "write_failure_analysis.py"), encoding="utf-8").read()
    for literal in ("90.3", "78.6", "16.7%", "28.7s"):
        assert literal not in text, literal


def test_rules_json_reports_validity_not_applicable():
    path = os.path.join(REPO, "eval/results/rules.json")
    if os.path.exists(path):
        assert json.load(open(path))["summary"]["json_validity"] is None


def test_parse_answer_rejects_bool_confidence():
    _, err = parse_answer(valid_answer().replace("0.9", "true"))
    assert err and "confidence" in err


# Personal-path patterns: a home directory with a real user name (Linux, macOS,
# Windows). Built from fragments so this file never matches its own patterns.
PERSONAL_PATH_RES = [
    re.compile("/" + "home" + r"/[A-Za-z0-9_.-]+"),
    re.compile("/" + "Users" + r"/[A-Za-z0-9_.-]+"),
    re.compile("C:" + r"\\" + "Users" + r"\\[A-Za-z0-9_.-]+"),
]


def test_no_personal_paths_in_sources():
    # Machine-specific defaults must not ship. data/ is skipped: it holds simulated
    # attacker/victim log lines (fictional hosts and users in bash history), not paths
    # to this machine. This file is skipped because it spells out the patterns.
    # eval/results/ is skipped for the same reason: the recorded raw model outputs
    # quote those simulated log lines verbatim, so they carry fictional home paths
    # that are corpus content, not machine defaults.
    offenders = []
    for dirpath, dirnames, filenames in os.walk(REPO):
        rel_dir = os.path.relpath(dirpath, REPO)
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", ".venv", "synthetic", "data")]
        for name in filenames:
            if name.endswith((".pyc", ".db", ".sqlite")):
                continue
            path = os.path.join(dirpath, name)
            if os.path.relpath(path, REPO) == os.path.join("tests", "test_offline.py"):
                continue
            if os.path.relpath(path, REPO).startswith(os.path.join("eval", "results") + os.sep):
                continue
            try:
                text = open(path, encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
            if any(p.search(text) for p in PERSONAL_PATH_RES):
                offenders.append(os.path.relpath(path, REPO))
    assert not offenders, offenders


def test_synthetic_windows_only_cases_quote_windows_evidence():
    # Windows-quoting guard: at least 15 synthetic ISOLATE_HOST and 10 synthetic
    # IGNORE records carry no syslog quote and cite a Windows event row.
    import re
    syn = [r for r in load_jsonl("train.jsonl") if r.get("source_dataset") == "synthetic"]
    counts = {"ISOLATE_HOST": 0, "IGNORE": 0}
    for r in syn:
        dec = r["expected_decision"]
        if dec not in counts:
            continue
        summ = json.loads(r["messages"][1]["content"])
        quotes = [i["quote"] for i in json.loads(r["messages"][2]["content"])["evidence"]]
        syslog = " ".join(e["msg"] or "" for e in summ["endpoint_events"] if e["source"] == "syslog")
        win = " ".join(e["msg"] or "" for e in summ["endpoint_events"] if e["source"] == "windows_event")
        if win and not any(q in syslog for q in quotes) and any(q in win for q in quotes):
            counts[dec] += 1
    assert counts["ISOLATE_HOST"] >= 15, counts
    assert counts["IGNORE"] >= 10, counts


def test_synthetic_quotes_pass_character_ban():
    # Quotes must be free of double quote, backslash, and control characters so
    # the model can emit them as a single JSON string.
    import re
    ban = re.compile(r'["\\\x00-\x1f]')
    for r in load_jsonl("train.jsonl"):
        if r.get("source_dataset") != "synthetic":
            continue
        for item in json.loads(r["messages"][2]["content"])["evidence"]:
            assert not ban.search(item["quote"]), (r["case_id"], item["quote"])


def test_synthetic_evidence_not_a_block_shortcut():
    # Shortcut audit over the synthetic records. Each feature is an observable
    # the model could key on; no single feature or pair may predict BLOCK_IP
    # with precision >= 0.90 and recall >= 0.90, and the evidence must not be
    # a function of the target's location alone.
    import itertools
    syn = [r for r in load_jsonl("train.jsonl") if r.get("source_dataset") == "synthetic"]
    rows = []
    for r in syn:
        u = json.loads(r["messages"][1]["content"])
        st = u["stats"]
        rows.append({
            "block": r["expected_decision"] == "BLOCK_IP",
            "ignore": r["expected_decision"] == "IGNORE",
            "external": not st["target_is_internal"],
            "alerts": st["alerts_total"] > 0,
            "firewall": len(u["firewall_events"]) > 0,
            "endpoint": st["endpoint_events_total"] > 0,
            "flows": st["flows_total"] > 0,
            "external_ips": len(st["external_ips"]) > 0,
        })
    block = [x for x in rows if x["block"]]
    ignore = [x for x in rows if x["ignore"]]
    assert len(block) == 60 and len(ignore) == 60, (len(block), len(ignore))
    ign_ext = [x for x in ignore if x["external"]]

    assert sum(x["alerts"] for x in ignore) >= 15, "IGNORE alerts"
    assert sum(x["alerts"] for x in ign_ext) >= 10, "external IGNORE alerts"
    assert sum(x["firewall"] for x in ignore) >= 10, "IGNORE firewall rows"
    assert sum(x["firewall"] for x in ign_ext) >= 5, "external IGNORE firewall rows"
    assert sum(not x["endpoint"] for x in ign_ext) >= 10, "external IGNORE endpoint-empty"
    assert sum(x["endpoint"] for x in block) >= 15, "BLOCK endpoint telemetry"
    assert sum(x["flows"] for x in block) >= 15, "BLOCK flow-bearing"
    assert sum(x["flows"] for x in ign_ext) >= 15, "external IGNORE flow-bearing"
    assert sum(x["flows"] and x["external_ips"] for x in ign_ext) >= 15, "external IGNORE external_ips"

    def p_r(pred):
        tp = sum(1 for x in rows if pred(x) and x["block"])
        fp = sum(1 for x in rows if pred(x) and not x["block"])
        n_pred = tp + fp
        return (tp / n_pred if n_pred else 0.0), tp / len(block)

    feats = ["external", "alerts", "firewall", "endpoint", "flows", "external_ips"]
    for f in feats:
        for pol in (True, False):
            prec, rec = p_r(lambda x, f=f, pol=pol: x[f] == pol)
            assert not (prec >= 0.90 and rec >= 0.90), (f, pol, prec, rec)
    for f, g in itertools.combinations(feats, 2):
        for pf, pg in itertools.product((True, False), repeat=2):
            prec, rec = p_r(lambda x, f=f, g=g, pf=pf, pg=pg: x[f] == pf and x[g] == pg)
            assert not (prec >= 0.90 and rec >= 0.90), (f, pf, g, pg, prec, rec)

    p, _ = p_r(lambda x: x["external"] and x["alerts"])
    assert p < 0.85, ("P(BLOCK | external, alerts>0)", p)
    p, _ = p_r(lambda x: x["external"] and not x["endpoint"])
    assert p < 0.85, ("P(BLOCK | external, endpoint==0)", p)


def test_eval_max_new_tokens_is_512():
    src = open("eval_lora.py", encoding="utf-8").read()
    assert "max_new_tokens=512" in src


# ---- OOD invariants helpers (scripts/adversarial_check.py section 5) ----
_SCRIPTS = os.path.join(REPO, "scripts")
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)
import adversarial_check as ac  # noqa: E402


def _ood_rec(cid, dec, tgt, flows_total=4000, internal=None):
    from build_dataset import is_internal
    stats = {"flows_total": flows_total,
             "target_is_internal": is_internal(tgt) if internal is None else internal}
    return {"case_id": cid, "target": tgt, "expected_decision": dec,
            "messages": [{"role": "system", "content": "s"},
                         {"role": "user", "content": json.dumps({"stats": stats})}]}


def test_special_use_reason_flags_each_class():
    assert ac.special_use_reason("224.0.0.1") == "multicast"
    assert ac.special_use_reason("127.0.0.1") == "loopback"
    assert ac.special_use_reason("169.254.1.1") == "link-local"
    assert ac.special_use_reason("0.0.0.0") == "unspecified"
    assert ac.special_use_reason("240.0.0.1") == "reserved"
    assert ac.special_use_reason("8.8.8.8") is None
    assert ac.special_use_reason("10.1.2.3") is None  # private is internal, not special-use
    assert ac.special_use_reason("not-an-ip") is None


def test_rules_ood_problems_recomputes_from_rows():
    rows = [{"case_id": f"c{i}", "correct": i % 2 == 0} for i in range(4)]
    good = {"summary": {"n": 4, "accuracy": 0.5, "confusion": {"a": 2, "b": 2}}, "rows": rows}
    assert ac.rules_ood_problems(good, 4) == []
    bad_acc = {"summary": {"n": 4, "accuracy": 0.75, "confusion": {"a": 4}}, "rows": rows}
    assert any("accuracy" in p for p in ac.rules_ood_problems(bad_acc, 4))
    bad_conf = {"summary": {"n": 4, "accuracy": 0.5, "confusion": {"a": 3}}, "rows": rows}
    assert any("confusion" in p for p in ac.rules_ood_problems(bad_conf, 4))
    assert any("eval record count" in p for p in ac.rules_ood_problems(good, 5))


def test_ood_problems_clean_fixture_passes():
    recs = [
        _ood_rec("a1", "BLOCK_IP", "203.0.113.5"),
        _ood_rec("a2", "ISOLATE_HOST", "198.51.100.9"),
        _ood_rec("a3", "IGNORE", "10.0.0.7"),
        _ood_rec("a4", "IGNORE", "203.0.113.200"),
    ]
    # 4 records, not 42: patch the count constant for this fixture only.
    manifest = [{"id": r["case_id"], "expected_decision": r["expected_decision"],
                 "target_identifier": r["target"]} for r in recs]
    orig = ac.OOD_N
    ac.OOD_N = 4
    try:
        problems, _ = ac.ood_problems(recs, manifest, [], [])
    finally:
        ac.OOD_N = orig
    assert problems == [], problems


def test_ood_problems_catches_oracle_and_cap_and_overlap():
    recs = [
        _ood_rec("a2", "BLOCK_IP", "203.0.113.5", flows_total=4000),
        _ood_rec("a1", "ISOLATE_HOST", "198.51.100.9", flows_total=3999),
        _ood_rec("a3", "IGNORE", "10.0.0.7", internal=False),  # wrong oracle value
        _ood_rec("a4", "IGNORE", "203.0.113.200"),
    ]
    manifest = [{"id": r["case_id"], "expected_decision": r["expected_decision"],
                 "target_identifier": r["target"]} for r in recs]
    train = [{"case_id": "a4", "target": "203.0.113.200"}]
    orig = ac.OOD_N
    ac.OOD_N = 4
    try:
        problems, _ = ac.ood_problems(recs, manifest, train, [])
    finally:
        ac.OOD_N = orig
    text = " | ".join(problems)
    assert "not sorted" in text
    assert "flows_total not constant" in text
    assert "target_is_internal=False" in text
    assert "case_id overlap" in text and "target overlap" in text


def test_ood_problems_flags_special_use_and_missing_location():
    recs = [
        _ood_rec("b1", "BLOCK_IP", "224.0.0.251"),
        _ood_rec("b2", "ISOLATE_HOST", "198.51.100.9"),
        _ood_rec("b3", "IGNORE", "10.1.1.1"),
    ]
    manifest = [{"id": r["case_id"], "expected_decision": r["expected_decision"],
                 "target_identifier": r["target"]} for r in recs]
    orig = ac.OOD_N
    ac.OOD_N = 3
    try:
        problems, _ = ac.ood_problems(recs, manifest, [], [])
    finally:
        ac.OOD_N = orig
    text = " | ".join(problems)
    assert "special-use" in text
    assert "lacks both locations" in text
