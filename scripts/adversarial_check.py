#!/usr/bin/env python3
"""Adversarial CI check: exercises the pipeline's real contract, independent of unit tests.

Run from the repo root:  python3 scripts/adversarial_check.py

Five sections, each printing one PASS or FAIL verdict line:
  1. DATA INVARIANTS    committed data/train.jsonl and data/eval.jsonl
  2. TOY END-TO-END     gen_scenarios.py -> eval_lora.py --system rules, in a temp dir
  3. RESULT CORROBORATION  eval/results/rules.json vs eval/results/summary.md
  4. SELF-CHECK        the toy run produced rows and all three classes (non-vacuous)
  5. OOD INVARIANTS    committed data/ood-eval.jsonl, data/ood-cases.json and
                       eval/results/rules-ood.json. Committed artifacts only, no
                       raw CSVs and no rebuild, so it runs on CI. Checks the OOD
                       contract: class coverage, split disjointness, no
                       internal/external oracle, a label-blind flows_total cap,
                       no special-use targets, and rules-ood result consistency.

Exit status is non-zero if any section FAILs.

Options / environment:
  --harness-root PATH  ai-triage-agent checkout. Defaults to env HARNESS_ROOT.
                    Required for sections 2 and 4: the generator and the rules
                    baseline import agent.rules from it. It is passed as
                    HARNESS_ROOT into both subprocesses. If missing, the script
                    exits 1 before running anything (it never skips silently).
  HARNESS_PYTHON    interpreter for the generator and rules baseline subprocesses
                    (needs the harness deps, e.g. pydantic-settings). Defaults to
                    the interpreter running this script.

Stdlib only. Writes nothing outside a temp dir, which is removed on exit.
Bytecode writing is disabled for subprocesses so the checkouts are not touched.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRAIN = os.path.join(REPO, "data", "train.jsonl")
EVAL = os.path.join(REPO, "data", "eval.jsonl")
EVAL_LORA = os.path.join(REPO, "eval_lora.py")
GEN = os.path.join(REPO, "gen_scenarios.py")
RULES_JSON = os.path.join(REPO, "eval", "results", "rules.json")
SUMMARY_MD = os.path.join(REPO, "eval", "results", "summary.md")

LEGAL = ("BLOCK_IP", "ISOLATE_HOST", "IGNORE")

# Toy set: 3 per class -> 9 rows (task asks for 9-12).
TOY_N_PER_CLASS = 3
TOY_SEED = 7

# Accuracy bounds for the rules baseline on the toy set.
# Floor 0.34 = 1/3, the chance level of a 3-class classifier.
# Ceiling 1.0 = perfect. The generator labels each scenario using agent.rules
# (gen_scenarios.py logs "rules agreement 12/12" on its own output), so a
# healthy pipeline is expected to land at 1.0. The floor is deliberately
# chance-level, so this assertion only fails if the rules baseline is worse
# than guessing, which means the pipeline has rotted.
ACC_FLOOR = 0.34
ACC_CEIL = 1.0

SUBPROCESS_TIMEOUT = 240

verdicts: dict[str, bool] = {}


def emit(section: str, ok: bool, details: list[str]) -> None:
    for line in details:
        print(f"    {line}")
    verdicts[section] = ok
    print(f"{'PASS' if ok else 'FAIL'} [{section}]")


def load_jsonl(path: str) -> list[dict]:
    recs = []
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if line.strip():
                try:
                    recs.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
    return recs


# ---------------------------------------------------------------- section 1
def section_data_invariants() -> None:
    name = "1 data invariants"
    problems: list[str] = []
    info: list[str] = []
    try:
        train = load_jsonl(TRAIN)
        evalr = load_jsonl(EVAL)
    except (OSError, ValueError) as exc:
        emit(name, False, [f"cannot load jsonl: {exc}"])
        return

    info.append(f"train={len(train)} records, eval={len(evalr)} records")
    if not train or not evalr:
        problems.append("train or eval file is empty")

    for label, recs in (("train", train), ("eval", evalr)):
        ids = [r.get("case_id") for r in recs]
        if any(not c for c in ids):
            problems.append(f"{label}: record without case_id")
        dup = [c for c, n in Counter(ids).items() if n > 1]
        if dup:
            problems.append(f"{label}: duplicate case_ids: {dup[:5]}")
        for r in recs:
            cid = r.get("case_id", "?")
            dec = r.get("expected_decision")
            if dec not in LEGAL:
                problems.append(f"{label}: {cid} illegal expected_decision {dec!r}")
            msgs = r.get("messages")
            if not isinstance(msgs, list) or not msgs:
                problems.append(f"{label}: {cid} empty messages")
            elif any(not isinstance(m, dict) or not m.get("content") for m in msgs):
                problems.append(f"{label}: {cid} message without role/content")

    train_hashes = {r.get("summary_hash") for r in train}
    eval_hashes = {r.get("summary_hash") for r in evalr}
    if None in train_hashes or None in eval_hashes:
        problems.append("record without summary_hash")
    overlap = (train_hashes & eval_hashes) - {None}
    if overlap:
        problems.append(f"train/eval share {len(overlap)} summary_hash values")
    else:
        info.append(f"train/eval summary_hash sets disjoint ({len(train_hashes)} vs {len(eval_hashes)})")

    balance = Counter(r.get("expected_decision") for r in evalr)
    info.append("eval class balance: " + ", ".join(f"{c}={balance.get(c, 0)}" for c in LEGAL))
    for c in LEGAL:
        if balance.get(c, 0) == 0:
            problems.append(f"eval has no {c} cases")

    if problems:
        emit(name, False, info + ["problem: " + p for p in problems])
    else:
        emit(name, True, info)


# ------------------------------------------------------- sections 2 and 4
def run_toy(tmp: str, harness: str, problems: list[str], info: list[str]) -> tuple[str, str] | None:
    """Generate toy set and run the rules baseline on it. Returns (toy_train, rules_out)."""
    py = os.environ.get("HARNESS_PYTHON", sys.executable)
    env = dict(os.environ, HARNESS_ROOT=harness, PYTHONDONTWRITEBYTECODE="1")

    out_dir = os.path.join(tmp, "gen")
    toy_train = os.path.join(tmp, "toy.jsonl")
    gen = subprocess.run(
        [py, GEN, "--out", out_dir, "--train-out", toy_train,
         "--n-per-class", str(TOY_N_PER_CLASS), "--seed", str(TOY_SEED),
         "--harness-root", harness],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
    )
    if gen.returncode != 0 or not os.path.exists(toy_train):
        problems.append(f"gen_scenarios.py exit {gen.returncode}: {gen.stderr.strip()[-300:]}")
        return None
    info.append(f"gen_scenarios.py ran (exit 0), wrote {toy_train}")

    # eval_lora.py resolves case DBs as <HARNESS_DB_ROOT>/data/public/cases/<id>/triage.db.
    # Point that at the toy case DBs via symlinks inside the temp dir.
    db_root = os.path.join(tmp, "dbroot", "data", "public", "cases")
    os.makedirs(db_root)
    for cid in os.listdir(out_dir):
        src = os.path.join(out_dir, cid)
        if os.path.isdir(src):
            os.symlink(src, os.path.join(db_root, cid))
    env["HARNESS_DB_ROOT"] = os.path.join(tmp, "dbroot")

    rules_out = os.path.join(tmp, "rules-toy.json")
    ev = subprocess.run(
        [py, EVAL_LORA, "--system", "rules", "--eval-file", toy_train, "--out", rules_out],
        cwd=REPO, env=env, capture_output=True, text=True, timeout=SUBPROCESS_TIMEOUT,
    )
    if ev.returncode != 0 or not os.path.exists(rules_out):
        problems.append(f"eval_lora.py --system rules exit {ev.returncode}: {ev.stderr.strip()[-300:]}")
        return None
    info.append("eval_lora.py --system rules ran as subprocess (exit 0)")
    return toy_train, rules_out


def section_toy_e2e(tmp: str, harness: str, state: dict) -> None:
    name = "2 toy end-to-end"
    problems: list[str] = []
    info: list[str] = []
    paths = run_toy(tmp, harness, problems, info)
    if paths is None:
        state["toy_ok"] = False
        emit(name, False, info + problems)
        return
    toy_train, rules_out = paths
    try:
        with open(rules_out, encoding="utf-8") as fh:
            out = json.load(fh)
    except (OSError, ValueError) as exc:
        emit(name, False, info + [f"rules output does not parse: {exc}"])
        state["toy_ok"] = False
        return

    rows = out.get("rows", [])
    summary = out.get("summary", {})
    toy_recs = load_jsonl(toy_train)
    state["toy_rows"] = len(rows)
    state["toy_classes"] = Counter(r.get("expected_decision") for r in toy_recs)
    state["toy_ok"] = True

    if out.get("system") != "rules":
        problems.append(f"output system={out.get('system')!r}, expected 'rules'")
    if summary.get("n") != len(rows):
        problems.append(f"summary.n={summary.get('n')} != len(rows)={len(rows)}")
    bad = [r.get("decision") for r in rows if r.get("decision") not in LEGAL]
    if bad:
        problems.append(f"illegal decisions from rules: {sorted(set(map(str, bad)))}")
    acc = summary.get("accuracy")
    if not isinstance(acc, (int, float)) or not (ACC_FLOOR <= acc <= ACC_CEIL):
        problems.append(f"accuracy {acc} outside [{ACC_FLOOR}, {ACC_CEIL}]")
    info.append(f"toy rows={len(rows)}, accuracy={acc}, bounds=[{ACC_FLOOR}, {ACC_CEIL}]")
    info.append(f"toy decisions: {dict(Counter(r.get('expected') for r in rows))}")
    emit(name, not problems, info + problems)


def section_self_check(state: dict) -> None:
    name = "4 self-check"
    problems: list[str] = []
    info: list[str] = []
    rows = state.get("toy_rows", 0)
    if not state.get("toy_ok"):
        problems.append("toy end-to-end did not run, so the check is not alive")
    if rows <= 0:
        problems.append(f"toy run produced {rows} rows (must be > 0)")
    classes = state.get("toy_classes", Counter())
    missing = [c for c in LEGAL if classes.get(c, 0) == 0]
    if missing:
        problems.append(f"generator emitted no {missing} cases")
    info.append(f"toy rows={rows}, generator classes={dict(classes)}")
    emit(name, not problems, info + problems)


# ---------------------------------------------------------------- section 3
def _pct(cell: str) -> float:
    return float(cell.strip().rstrip("%"))


def section_result_corroboration() -> None:
    name = "3 result corroboration"
    problems: list[str] = []
    info: list[str] = []
    try:
        with open(RULES_JSON, encoding="utf-8") as fh:
            rj = json.load(fh)
        with open(SUMMARY_MD, encoding="utf-8") as fh:
            md_lines = fh.read().splitlines()
    except (OSError, ValueError) as exc:
        emit(name, False, [f"cannot load result files: {exc}"])
        return

    header = None
    row = None
    for line in md_lines:
        if not line.lstrip().startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if header is None:
            if "accuracy" in [c.lower() for c in cells]:
                header = [c.lower() for c in cells]
            continue
        if set("".join(cells)) <= set("-: "):
            continue
        if cells and "deterministic rules" in cells[0].lower():
            row = dict(zip(header, cells))
            break

    if header is None or row is None:
        emit(name, False, ["could not find 'Deterministic rules' row in summary.md table"])
        return

    s = rj.get("summary", {})
    try:
        md_n = int(row["n"])
        md_acc = _pct(row["accuracy"])
        md_fpr = _pct(row["false-positive rate"])
        md_mdr = _pct(row["missed detections"])
    except (KeyError, ValueError) as exc:
        emit(name, False, [f"cannot parse rules row {row}: {exc}"])
        return

    if md_n != s.get("n"):
        problems.append(f"n: md={md_n} json={s.get('n')}")
    if round(s["accuracy"] * 100, 1) != md_acc:
        problems.append(f"accuracy: md={md_acc} json={round(s['accuracy'] * 100, 1)}")
    if round(s["false_positive_rate"] * 100, 1) != md_fpr:
        problems.append(f"FPR: md={md_fpr} json={round(s['false_positive_rate'] * 100, 1)}")
    if round(s["missed_detection_rate"] * 100, 1) != md_mdr:
        problems.append(f"missed: md={md_mdr} json={round(s['missed_detection_rate'] * 100, 1)}")
    info.append(
        f"compared md vs json: n={md_n}/{s.get('n')}, accuracy={md_acc}%/"
        f"{round(s['accuracy'] * 100, 1)}%, FPR={md_fpr}%/"
        f"{round(s['false_positive_rate'] * 100, 1)}%, missed={md_mdr}%/"
        f"{round(s['missed_detection_rate'] * 100, 1)}%"
    )

    rows = rj.get("rows", [])
    if len(rows) != s.get("n"):
        problems.append(f"len(rows)={len(rows)} != summary.n={s.get('n')}")
    correct = sum(1 for r in rows if r.get("correct"))
    if rows and round(correct / len(rows), 3) != s.get("accuracy"):
        problems.append(f"accuracy {s.get('accuracy')} != {correct}/{len(rows)} from rows")
    info.append(f"rows={len(rows)}, correct={correct} -> {round(correct / max(len(rows), 1), 3)}")
    emit(name, not problems, info + problems)


# ---------------------------------------------------------------- section 5
OOD_EVAL = os.path.join(REPO, "data", "ood-eval.jsonl")
OOD_CASES = os.path.join(REPO, "data", "ood-cases.json")
RULES_OOD = os.path.join(REPO, "eval", "results", "rules-ood.json")
OOD_N = 42
OOD_CLASSES = LEGAL


def special_use_reason(target: str) -> str | None:
    """Return why an IP literal is special-use, or None if it is ordinary."""
    import ipaddress

    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        return None
    if addr.is_multicast:
        return "multicast"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_reserved:
        return "reserved"
    return None


def stats_of(record: dict) -> dict:
    """The rendered stats object from messages[1].content (a JSON string)."""
    return json.loads(record["messages"][1]["content"])["stats"]


def rules_ood_problems(rj: dict, n_expected: int) -> list[str]:
    """Recompute rules-ood.json consistency from rows; no hardcoded figures."""
    problems: list[str] = []
    s = rj.get("summary", {})
    rows = rj.get("rows", [])
    if s.get("n") != n_expected:
        problems.append(f"summary.n={s.get('n')} != eval record count {n_expected}")
    if len(rows) != s.get("n"):
        problems.append(f"len(rows)={len(rows)} != summary.n={s.get('n')}")
    correct = sum(1 for r in rows if r.get("correct"))
    if rows:
        want = round(correct / len(rows), 3)
        if s.get("accuracy") != want:
            problems.append(f"accuracy {s.get('accuracy')} != round({correct}/{len(rows)}, 3) = {want}")
    conf = s.get("confusion", {})
    if sum(conf.values()) != s.get("n"):
        problems.append(f"confusion sums to {sum(conf.values())} != summary.n={s.get('n')}")
    return problems


def ood_problems(records: list[dict], manifest: list[dict], train: list[dict], evalr: list[dict]) -> tuple[list[str], list[str]]:
    """Return (problems, info) for the committed OOD artifacts. Pure function."""
    from build_dataset import is_internal

    problems: list[str] = []
    info: list[str] = []

    # (b) count, legal labels, class coverage
    if len(records) != OOD_N:
        problems.append(f"{len(records)} records, expected {OOD_N}")
    bad = sorted({str(r.get("expected_decision")) for r in records} - set(OOD_CLASSES))
    if bad:
        problems.append(f"illegal expected_decision values: {bad}")
    balance = Counter(r.get("expected_decision") for r in records)
    info.append("ood class balance: " + ", ".join(f"{c}={balance.get(c, 0)}" for c in OOD_CLASSES))
    for c in OOD_CLASSES:
        if balance.get(c, 0) == 0:
            problems.append(f"ood has no {c} cases")

    # (c) ordering, uniqueness, manifest <-> eval id parity
    ids = [r.get("case_id") for r in records]
    if ids != sorted(ids):
        problems.append("case_ids are not sorted")
    dup = sorted(c for c, n in Counter(ids).items() if n > 1)
    if dup:
        problems.append(f"duplicate case_ids: {dup[:5]}")
    man_ids = [m.get("id") for m in manifest]
    if sorted(man_ids) != sorted(ids):
        only_m = sorted(set(man_ids) - set(ids))[:5]
        only_e = sorted(set(ids) - set(man_ids))[:5]
        problems.append(f"manifest ids != eval case_ids (manifest-only {only_m}, eval-only {only_e})")
    if len(man_ids) != len(set(man_ids)):
        problems.append("manifest has duplicate ids")
    by_id = {m.get("id"): m for m in manifest}
    for r in records:
        m = by_id.get(r.get("case_id"))
        if m and m.get("expected_decision") != r.get("expected_decision"):
            problems.append(f"{r.get('case_id')}: manifest decision != eval decision")

    # (d) split disjointness, against train and eval
    train_ids = {r.get("case_id") for r in train}
    eval_ids = {r.get("case_id") for r in evalr}
    train_tgts = {r.get("target") for r in train}
    eval_tgts = {r.get("target") for r in evalr}
    id_overlap = sorted(set(ids) & (train_ids | eval_ids))
    tgt_overlap = sorted({r.get("target") for r in records} & (train_tgts | eval_tgts))
    if id_overlap:
        problems.append(f"case_id overlap with train/eval: {id_overlap[:5]}")
    if tgt_overlap:
        problems.append(f"target overlap with train/eval: {tgt_overlap[:5]}")
    info.append(f"split overlap: case_id={len(id_overlap)}, target={len(tgt_overlap)}")

    # (e) IGNORE split has both locations; rendered stats match the renderer's oracle
    ignore = [r for r in records if r.get("expected_decision") == "IGNORE"]
    ign_int = sum(1 for r in ignore if is_internal(r.get("target", "")))
    ign_ext = len(ignore) - ign_int
    info.append(f"IGNORE internal={ign_int}, external={ign_ext}")
    if ign_int == 0 or ign_ext == 0:
        problems.append(f"IGNORE lacks both locations (internal={ign_int}, external={ign_ext})")
    for r in records:
        tgt = r.get("target", "")
        try:
            st = stats_of(r)
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            problems.append(f"{r.get('case_id')}: cannot read stats: {exc}")
            continue
        if st.get("target_is_internal") != is_internal(tgt):
            problems.append(
                f"{r.get('case_id')}: stats.target_is_internal={st.get('target_is_internal')} "
                f"!= is_internal({tgt})={is_internal(tgt)}"
            )

    # (f) label-blind constant cap
    totals = set()
    for r in records:
        try:
            totals.add(stats_of(r).get("flows_total"))
        except (KeyError, IndexError, TypeError, ValueError):
            totals.add("<unreadable>")  # already reported under (e)
    if len(totals) != 1:
        problems.append(f"flows_total not constant across records: {sorted(map(str, totals))[:5]}")
    else:
        info.append(f"flows_total constant = {next(iter(totals))}")

    # (g) no special-use targets, in records or manifest
    special = [(r.get("case_id"), r.get("target"), special_use_reason(r.get("target", ""))) for r in records]
    special += [(m.get("id"), m.get("target_identifier"), special_use_reason(m.get("target_identifier", "")))
                for m in manifest]
    special = [s for s in special if s[2]]
    if special:
        problems.append(f"special-use targets: {special[:5]}")

    return problems, info


def _import_renderer():
    """Import build_dataset.is_internal from the repo root (the oracle for section 5)."""
    if REPO not in sys.path:
        sys.path.insert(0, REPO)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # keep the checkout free of __pycache__
    try:
        import build_dataset  # noqa: F401
    finally:
        sys.dont_write_bytecode = prev


def section_ood_invariants() -> None:
    name = "5 OOD invariants"
    problems: list[str] = []
    info: list[str] = []
    try:
        _import_renderer()
    except ImportError as exc:
        emit(name, False, [f"cannot import build_dataset.is_internal oracle: {exc}"])
        return
    try:
        records = load_jsonl(OOD_EVAL)
        with open(OOD_CASES, encoding="utf-8") as fh:
            manifest = json.load(fh)
        with open(RULES_OOD, encoding="utf-8") as fh:
            rj = json.load(fh)
        train = load_jsonl(TRAIN)
        evalr = load_jsonl(EVAL)
    except (OSError, ValueError) as exc:
        emit(name, False, [f"cannot load OOD artifacts: {exc}"])
        return
    if not isinstance(manifest, list):
        emit(name, False, ["data/ood-cases.json is not a list"])
        return

    info.append(f"ood-eval={len(records)} records, manifest={len(manifest)} entries")
    p, i = ood_problems(records, manifest, train, evalr)
    problems += p
    info += i

    # (h) rules-ood.json corroborates the record count and recomputes from rows
    rp = rules_ood_problems(rj, len(records))
    problems += rp
    rows = rj.get("rows", [])
    if {r.get("case_id") for r in rows} != {r.get("case_id") for r in records}:
        problems.append("rules-ood rows case_ids != ood-eval case_ids")
    info.append(f"rules-ood rows={len(rows)}, summary.n={rj.get('summary', {}).get('n')}")
    emit(name, not problems, info + ["problem: " + x for x in problems])


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Adversarial contract check (see module docstring).")
    ap.add_argument("--harness-root", default=None,
                    help="ai-triage-agent checkout (default: env HARNESS_ROOT)")
    return ap.parse_args(argv)


def resolve_harness(cli_value: str | None) -> str | None:
    harness = cli_value or os.environ.get("HARNESS_ROOT")
    if not harness or not os.path.isdir(harness):
        return None
    return os.path.abspath(harness)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    harness = resolve_harness(args.harness_root)
    if harness is None:
        given = args.harness_root or os.environ.get("HARNESS_ROOT") or "<unset>"
        print(
            "ERROR: harness root missing (given: "
            f"{given!r}). Sections 2 and 4 need the ai-triage-agent checkout. "
            "CI must set HARNESS_ROOT or pass --harness-root to the checked-out "
            "tfwe/ai-triage-agent directory (e.g. --harness-root ai-triage-agent). "
            "Refusing to skip."
        )
        return 1
    print(f"harness root: {harness}")
    t0 = time.monotonic()
    state: dict = {}
    tmp = tempfile.mkdtemp(prefix="adv-check-")
    try:
        section_data_invariants()
        section_toy_e2e(tmp, harness, state)
        section_result_corroboration()
        section_self_check(state)
        section_ood_invariants()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"elapsed {time.monotonic() - t0:.1f}s")
    failed = [k for k, v in verdicts.items() if not v]
    missing = {
        "1 data invariants", "2 toy end-to-end", "3 result corroboration",
        "4 self-check", "5 OOD invariants",
    } - set(verdicts)
    if failed or missing:
        print(f"RESULT: FAIL ({', '.join(failed + sorted(missing))})")
        return 1
    print("RESULT: PASS (all five sections)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
