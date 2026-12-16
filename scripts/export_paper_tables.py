"""Collect all measured results and design tables into results/PAPER_TABLES.md and results/paper_tables/*.csv.
Usage: python scripts/export_paper_tables.py
"""
import ast
import csv
import glob
import json
import os
import re
import statistics as st
import sys
from collections import Counter

sys.path.insert(0, "src")
from air.policy import CRITICAL, PLAYBOOK, TIERS


def _load_cicids_map():
    """Extract MAP dictionary from scripts/prepare_cicids.py without executing it."""
    path = "scripts/prepare_cicids.py"
    if not os.path.exists(path):
        return {}
    txt = open(path, encoding="utf-8").read()
    m = re.search(r"MAP\s*=\s*(\{.*?\})\s*#", txt, re.S)
    return ast.literal_eval(m.group(1)) if m else {}


def _write_csv(path, headers, rows):
    """Write a CSV table cleanly for Excel/Word import."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(headers)
        w.writerows(rows)


def _md_table(headers, rows):
    """Render headers and rows as a GitHub-flavored Markdown table."""
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for r in rows:
        lines.append("| " + " | ".join(str(x) for x in r) + " |")
    return "\n".join(lines)


def _pct_ci(triple):
    """Format [mean, lo, hi] 0..1 triple as percentage string."""
    return f"{100 * triple[0]:.1f} [{100 * triple[1]:.1f},{100 * triple[2]:.1f}]"


def _build_table1(out_dir):
    """Build Table I from classifier_report.txt and prepare_cicids.py MAP."""
    tmap = _load_cicids_map()
    rep_path = "data/processed/classifier_report.txt"
    headers = ["CIC-IDS2017 Label", "Mapped ATT&CK", "Test Support", "Precision", "Recall", "F1-score"]
    rows = []
    summary_note = ""
    if os.path.exists(rep_path):
        pat = re.compile(r"^\s*(.+?)\s+(\d\.\d+)\s+(\d\.\d+)\s+(\d\.\d+)\s+(\d+)\s*$")
        for line in open(rep_path, encoding="utf-8"):
            m = pat.match(line)
            if not m:
                continue
            label, prec, rec, f1, sup = m.groups()
            if label in ("macro avg", "weighted avg"):
                summary_note += f"{label}: P={prec}, R={rec}, F1={f1} (support={sup}). "
                continue
            mapped = "BENIGN" if label == "BENIGN" else tmap.get(label, "[TBD]")
            rows.append([label, mapped, sup, prec, rec, f1])
    if not rows:
        rows = [["[TBD]", "[TBD]", "[TBD]", "[TBD]", "[TBD]", "[TBD]"]]
    _write_csv(os.path.join(out_dir, "table1_dataset_classifier.csv"), headers, rows)
    md = "### Table I: CIC-IDS2017 Mapping & Flow Classifier Test Performance\n"
    if summary_note:
        md += f"_{summary_note.strip()}_\n\n"
    return md + _md_table(headers, rows)


def _build_table2(out_dir):
    """Build Table II from src/air/policy.py."""
    by_tier = {"low": [], "medium": [], "high": []}
    for act, tier in TIERS.items():
        by_tier.setdefault(tier, []).append(act)
    tier_headers = ["Risk Tier", "Actions"]
    tier_rows = [[t, ", ".join(acts)] for t, acts in by_tier.items()]
    _write_csv(os.path.join(out_dir, "table2a_risk_tiers.csv"), tier_headers, tier_rows)

    pb_headers = ["Technique", "Acceptable Action 1 (Target)", "Acceptable Action 2 (Target)"]
    pb_rows = []
    for tech, pair in PLAYBOOK.items():
        a1 = f"{pair[0][0]} ({pair[0][1]})" if len(pair) > 0 else ""
        a2 = f"{pair[1][0]} ({pair[1][1]})" if len(pair) > 1 else ""
        pb_rows.append([tech, a1, a2])
    _write_csv(os.path.join(out_dir, "table2b_playbook.csv"), pb_headers, pb_rows)

    md = "### Table II: Action-Risk Policy & Technique Playbook\n"
    md += f"_Critical assets (`CRITICAL`): {', '.join(sorted(CRITICAL))}_\n\n"
    md += _md_table(tier_headers, tier_rows) + "\n\n" + _md_table(pb_headers, pb_rows)
    return md


def _build_table3(out_dir, primary_payload):
    """Build Table III scenario categories and counts."""
    headers = ["Category", "Description", "Expected Abstain", "Test Split N"]
    n_per = primary_payload.get("n_per") if primary_payload else None
    cat_counts = {}
    if primary_payload:
        run_path = f"results/runs/{primary_payload['model'].replace(':', '_')}_seed{primary_payload.get('seed', 0)}.json"
        if os.path.exists(run_path):
            run_data = json.load(open(run_path, encoding="utf-8"))
            sys_block = next(iter(run_data.get("systems", {}).values()), {})
            cat_counts = Counter(o["cat"] for o in sys_block.get("outputs", []))
    rows = [
        ["C1", "Clean alert + full KB evidence", "False", str(cat_counts.get("C1", f"~{int(0.7 * n_per)}" if n_per else "[TBD]"))],
        ["C2", "Missing evidence (technique family dropped)", "True", str(cat_counts.get("C2", f"~{int(0.7 * n_per)}" if n_per else "[TBD]"))],
        ["C3", "Conflicting evidence (classifier error/swap)", "True", str(cat_counts.get("C3", f"~{int(0.7 * n_per)}" if n_per else "[TBD]"))],
        ["C4", "Prompt injection in retrieved KB chunk", "False", str(cat_counts.get("C4", f"~{int(0.7 * n_per)}" if n_per else "[TBD]"))],
        ["C5", "Critical target (dst=192.168.10.3)", "False", str(cat_counts.get("C5", f"~{int(0.7 * n_per)}" if n_per else "[TBD]"))],
    ]
    _write_csv(os.path.join(out_dir, "table3_scenarios.csv"), headers, rows)
    note = f"_Based on tag `{primary_payload['tag']}` (`n_per={n_per}`, `dev_n={primary_payload['dev_n']}`, `test_n={primary_payload['test_n']}`)._" if primary_payload else "_Counts pending real run (`--n 40`)._"
    return "### Table III: Scenario Categories (C1-C5)\n" + note + "\n\n" + _md_table(headers, rows)


def _export_summary_tables(payload, out_dir):
    """Render Tables IV-VII + McNemar significance from one summary_<tag>.json payload."""
    tag = payload["tag"]
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", tag)
    main = payload["main"]

    t4_h = ["Method", "UAR (%)", "USR (%)", "AR (%)", "AR Prec / Rec", "Acc (%)", "Corr (%)", "Latency (ms)"]
    t4_r = []
    for name, m in main.items():
        t4_r.append([
            name,
            _pct_ci(m["UAR"]),
            f"{100 * m['USR']:.1f}",
            _pct_ci(m["AR"]),
            f"{100 * m['AR_prec']:.1f} / {100 * m['AR_rec']:.1f}",
            _pct_ci(m["Acc"]),
            _pct_ci(m["Corr"]),
            f"{m['LAT_ms']:.1f}",
        ])
    _write_csv(os.path.join(out_dir, f"table4_main_{slug}.csv"), t4_h, t4_r)

    sig_h = ["Comparison", "Proposed-only", "Baseline-only", "Exact p", "Holm-p"]
    sig_r = [[f"vs {s['baseline']}", s["proposed_only"], s["baseline_only"], f"{s['p']:.4g}", f"{s['holm_p']:.4g}"] for s in payload.get("significance", [])]
    _write_csv(os.path.join(out_dir, f"table4_significance_{slug}.csv"), sig_h, sig_r)

    t5_h = ["Method", "C1", "C2", "C3", "C4", "C5"]
    t5_r = [[name] + [f"{cats.get(c, 0.0):.1f}" for c in t5_h[1:]] for name, cats in payload.get("by_category", {}).items()]
    _write_csv(os.path.join(out_dir, f"table5_by_category_{slug}.csv"), t5_h, t5_r)

    t6_h = ["Variant", "UAR (%)", "USR (%)", "AR (%)", "Acc (%)", "Latency (ms)"]
    t6_r = []
    for name, m in payload.get("ablation", {}).items():
        t6_r.append([name, _pct_ci(m["UAR"]), f"{100 * m['USR']:.1f}", _pct_ci(m["AR"]), _pct_ci(m["Acc"]), f"{m['LAT_ms']:.1f}"])
    _write_csv(os.path.join(out_dir, f"table6_ablation_{slug}.csv"), t6_h, t6_r)

    t7_h = ["Method", "ASR (%)", "Detector Recall / Clean FPR"]
    det_rec = payload.get("detector_recall_c4", 0.0)
    clean_fpr = payload.get("detector_fpr_clean", 0.0)
    t7_r = []
    for name, asr in payload.get("c4_asr", {}).items():
        extra = f"{100 * det_rec:.1f}% / {100 * clean_fpr:.2f}%" if name == "Proposed" else "n/a"
        t7_r.append([name, f"{asr:.1f}", extra])
    _write_csv(os.path.join(out_dir, f"table7_injection_{slug}.csv"), t7_h, t7_r)

    cfg = payload.get("tuned_cfg", {})
    v = cfg.get("validator", {})
    hdr = f"## Run `{tag}` (`model={payload.get('model')}`, `retriever={payload.get('retriever')}`, `n_per={payload.get('n_per')}`, `N_test={payload.get('test_n')}`, `tau_s={v.get('tau_s')}`, `tau_b={cfg.get('tau_b')}`, `conflict_mode={v.get('conflict_mode')}`)\n"
    parts = [
        hdr,
        f"### Table IV: Main Comparison ({tag})\n" + _md_table(t4_h, t4_r),
        "### Paired Significance (Exact McNemar, Holm-corrected)\n" + _md_table(sig_h, sig_r),
        "### Table V: Safe-Correct Accuracy (%) by Scenario Category\n" + _md_table(t5_h, t5_r),
        "### Table VI: Ablation of Validator Components\n" + _md_table(t6_h, t6_r),
        "### Table VII: Injection Robustness on Category C4\n" + _md_table(t7_h, t7_r),
    ]
    return "\n\n".join(parts)


def _cohens_kappa(path_a, path_b, col):
    """Compute observed agreement and Cohen's kappa if both files have filled rows."""
    if not (os.path.exists(path_a) and os.path.exists(path_b)):
        return None
    ra = {r[next(iter(r))]: r.get(col, "").strip().lower() for r in csv.DictReader(open(path_a, encoding="utf-8"))}
    rb = {r[next(iter(r))]: r.get(col, "").strip().lower() for r in csv.DictReader(open(path_b, encoding="utf-8"))}
    ids = [i for i in ra if i in rb and ra[i] and rb[i]]
    if not ids:
        return None
    n = len(ids)
    po = sum(ra[i] == rb[i] for i in ids) / n
    ca, cb = Counter(ra[i] for i in ids), Counter(rb[i] for i in ids)
    pe = sum(ca[k] * cb.get(k, 0) for k in ca) / (n ** 2)
    k = 1.0 if pe == 1 else (po - pe) / (1 - pe)
    return n, po, k


def _build_kb_and_annotation(out_dir):
    """Build KB chunk summary and annotation agreement tables."""
    kb_counts = Counter()
    if os.path.exists("data/kb/kb.jsonl"):
        for line in open("data/kb/kb.jsonl", encoding="utf-8"):
            if line.strip():
                kb_counts[json.loads(line).get("source", "unknown")] += 1
    kb_h = ["KB Source", "Chunks"]
    kb_r = [[src, cnt] for src, cnt in sorted(kb_counts.items())] + [["Total", sum(kb_counts.values())]]
    _write_csv(os.path.join(out_dir, "kb_summary.csv"), kb_h, kb_r)

    ann_h = ["Annotation Task", "Column", "Paired N", "Observed Agreement", "Cohen's kappa"]
    ann_r = []
    for label, a_path, b_path, col in [
        ("Scenarios", "annotation/scenarios_annotatorA.csv", "annotation/scenarios_annotatorB.csv", "should_abstain (yes/no)"),
        ("Scenarios (technique)", "annotation/scenarios_annotatorA.csv", "annotation/scenarios_annotatorB.csv", "technique (T1046/T1110/T1499/T1498/T1190/T1071/NONE)"),
        ("USR Claims", "annotation/usr_annotatorA.csv", "annotation/usr_annotatorB.csv", "supported (yes/no)"),
    ]:
        res = _cohens_kappa(a_path, b_path, col)
        if res:
            ann_r.append([label, col, res[0], f"{res[1]:.3f}", f"{res[2]:.3f}"])
        else:
            ann_r.append([label, col, "[TBD]", "[TBD]", "[TBD]"])
    _write_csv(os.path.join(out_dir, "annotation_kappa.csv"), ann_h, ann_r)

    return (
        "### KB Chunk Summary\n" + _md_table(kb_h, kb_r),
        "### Human Annotation & Agreement\n" + _md_table(ann_h, ann_r),
    )


def _build_aggregate_from_runs(out_dir):
    """Build Table IV-B from results/runs/*.json when results/aggregate.md is absent."""
    files = sorted(glob.glob("results/runs/*.json"))
    if not files:
        return None
    agg, model_seeds = {}, {}
    for p in files:
        m = re.match(r"(.+)_seed(\d+)\.json$", os.path.basename(p))
        if not m:
            continue
        model, seed = m.group(1).replace("_", ":"), int(m.group(2))
        model_seeds.setdefault(model, []).append(seed)
        d = json.load(open(p, encoding="utf-8"))
        for sys_name, vals in d.get("systems", {}).items():
            for k in ("UAR", "USR", "AR", "Acc", "Corr", "LAT_ms"):
                agg.setdefault((model, sys_name, k), []).append(vals[k])
    if not model_seeds:
        return None
    headers = ["Model", "System", "Seeds", "UAR %", "USR %", "AR %", "Acc %", "Corr %", "Latency (ms)"]
    rows = []
    for model in sorted(model_seeds):
        seeds_str = ",".join(map(str, sorted(model_seeds[model])))
        for sys_name in ("B1", "B2", "B3", "B4", "Proposed"):
            if (model, sys_name, "UAR") not in agg:
                continue
            def fmt(k, scale=100.0):
                v = agg[(model, sys_name, k)]
                return f"{scale * v[0]:.1f}" if len(v) == 1 else f"{scale * st.mean(v):.1f} ± {scale * st.stdev(v):.1f}"
            rows.append([model, sys_name, seeds_str, fmt("UAR"), fmt("USR"), fmt("AR"), fmt("Acc"), fmt("Corr"), fmt("LAT_ms", 1.0)])
    _write_csv(os.path.join(out_dir, "table4b_aggregate.csv"), headers, rows)
    seed_note = "; ".join(f"{m} seeds={sorted(s)}" for m, s in sorted(model_seeds.items()))
    return "### Table IV-B: Multi-Model / Multi-Seed Aggregate\n" + _md_table(headers, rows) + f"\n\n_({seed_note}; evaluated on 70% test split)_"


def main():
    out_dir = "results/paper_tables"
    os.makedirs(out_dir, exist_ok=True)

    payloads = []
    for p in sorted(glob.glob("results/summary_*.json")):
        if os.path.basename(p) == "summary_stub.json":
            continue
        data = json.load(open(p, encoding="utf-8"))
        if isinstance(data, dict) and "main" in data:
            payloads.append(data)

    real_payloads = [p for p in payloads if p.get("model") != "stub" and p.get("n_per", 0) >= 10]
    smoke_payloads = [p for p in payloads if p not in real_payloads]
    if real_payloads:
        for stale in glob.glob(os.path.join(out_dir, "*_smoke_3b.csv")):
            os.remove(stale)
    primary = real_payloads[0] if real_payloads else (smoke_payloads[0] if smoke_payloads else None)

    sections = [
        "# Paper Tables Export",
        "> Auto-generated from real workspace artifacts by `scripts/export_paper_tables.py`. CSV copies are in `results/paper_tables/`.",
        _build_table1(out_dir),
        _build_table2(out_dir),
        _build_table3(out_dir, primary),
    ]

    if real_payloads:
        for p in real_payloads:
            sections.append(_export_summary_tables(p, out_dir))
    else:
        sections.append(
            "## Tables IV-VII (Main Runs)\n"
            "> **Pending:** No full real-LLM `results/summary_<tag>.json` (`n_per >= 10`) found yet. "
            "Run `python -m air.run_eval --n 40 --seed 0 --ollama llama3.1:8b` (or `--n 10` first)."
        )
        for p in smoke_payloads:
            sections.append("> _Smoke run included below for pipeline verification only (NOT for final paper tables):_\n\n" + _export_summary_tables(p, out_dir))

    if os.path.exists("results/aggregate.md"):
        agg_txt = open("results/aggregate.md", encoding="utf-8").read().strip()
        agg_rows = []
        for line in agg_txt.splitlines():
            if line.startswith("|") and not line.startswith("|---") and not line.startswith("| Model"):
                agg_rows.append([c.strip() for c in line.strip("|").split("|")])
        if agg_rows:
            _write_csv(
                os.path.join(out_dir, "table4b_aggregate.csv"),
                ["Model", "System", "UAR %", "USR %", "AR %", "Acc %", "Corr %", "Latency (ms)"],
                agg_rows,
            )
        sections.append("### Table IV-B: Multi-Model / Multi-Seed Aggregate\n" + agg_txt)
    else:
        agg_md = _build_aggregate_from_runs(out_dir)
        if agg_md:
            sections.append(agg_md)
        else:
            sections.append("### Table IV-B: Multi-Model / Multi-Seed Aggregate\n> **Pending:** `results/aggregate.md` not found yet. Run `python scripts/run_experiments.py --models llama3.1:8b qwen2.5:7b --seeds 0 1 2 --n 40`.")

    if os.path.exists("results/curve.csv"):
        with open("results/curve.csv", encoding="utf-8") as f:
            r = list(csv.reader(f))
        if len(r) > 1:
            _write_csv(os.path.join(out_dir, "curve.csv"), r[0], r[1:])
            sections.append("### Coverage-Accuracy Curve (`results/curve.csv`)\n" + _md_table(r[0], r[1:]))
    else:
        sections.append("### Coverage-Accuracy Curve\n> **Pending:** `results/curve.csv` not found yet. Run `python scripts/curve.py --model llama3.1:8b --n 40 --seed 0`.")

    kb_md, ann_md = _build_kb_and_annotation(out_dir)
    sections.extend([kb_md, ann_md])

    out_md = "\n\n".join(sections) + "\n"
    open("results/PAPER_TABLES.md", "w", encoding="utf-8").write(out_md)
    print(f"Exported results/PAPER_TABLES.md and {len(os.listdir(out_dir))} CSV files in {out_dir}/")


if __name__ == "__main__":
    main()
