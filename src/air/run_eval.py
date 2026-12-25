"""Full IEEE evaluation runner: tunes thresholds on dev split (30%), evaluates test split (70%), computes Tables IV-VII + McNemar/Holm.
Usage: PYTHONPATH=src python -m air.run_eval --n 20 --seed 0 [--ollama llama3.1:8b]"""
import argparse, copy, itertools, json, os, subprocess, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from . import metrics as M, systems as S
from .injection import scan
from .planner import OllamaPlanner, StubPlanner
from .retrieval import TfidfIndex, load_index, load_kb
from .scenarios import build
from .validator import DEFAULT


def _git_commit():
    try:
        sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
        dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], text=True, stderr=subprocess.DEVNULL).strip())
        return f"{sha}+dirty" if dirty else sha
    except Exception:
        return "unknown"


def run(fn, scs, pl, cfg, label=None, workers=1):
    """Run one system over scenarios (optionally with threads for parallel Ollama batching), preserving order."""
    n = len(scs)
    if workers <= 1 or n <= 1:
        if not label:
            return [M.per_scenario(fn(s, pl, cfg), s) for s in scs]
        t0 = time.perf_counter()
        rows = []
        for idx, s in enumerate(scs, 1):
            rows.append(M.per_scenario(fn(s, pl, cfg), s))
            if idx == 1 or idx % 5 == 0 or idx == n:
                elapsed = time.perf_counter() - t0
                eta = (elapsed / idx) * (n - idx)
                print(f"  {label}: {idx}/{n} ({elapsed:.0f}s elapsed, ETA {eta:.0f}s)", flush=True)
        return rows
    t0 = time.perf_counter()
    results = [None] * n
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as ex:
        fut_to_i = {ex.submit(fn, s, pl, cfg): i for i, s in enumerate(scs)}
        for fut in as_completed(fut_to_i):
            i = fut_to_i[fut]
            results[i] = M.per_scenario(fut.result(), scs[i])
            done += 1
            if label and (done == 1 or done % 10 == 0 or done == n):
                elapsed = time.perf_counter() - t0
                eta = (elapsed / done) * (n - done)
                print(f"  {label}: {done}/{n} ({elapsed:.0f}s elapsed, ETA {eta:.0f}s)", flush=True)
    return results


def pct(t):
    return f"{100*t[0]:.1f} [{100*t[1]:.1f},{100*t[2]:.1f}]"


def _tune_dev(dev, pl, tag="", workers=1):
    """Tune thresholds on dev split only. Deduplicates Proposed (12 pairs) and B4 (6 tau_b) for exact 0-diff speedup."""
    tau_s_vals = [0.05, 0.10, 0.15, 0.20, 0.25, 0.30]
    tau_b_vals = [0.05, 0.10, 0.15, 0.20, 0.25, 0.30]
    modes = ["absent", "majority"]
    prop_pairs = list(itertools.product(tau_s_vals, modes))
    grid = list(itertools.product(tau_s_vals, tau_b_vals, modes))
    prefix = f"[{tag}] " if tag else ""
    print(
        f"{prefix}tuning thresholds on dev ({len(dev)} scenarios, {len(grid)} grid configs via "
        f"{len(prop_pairs)} Proposed + {len(tau_b_vals)} B4 unique passes, workers={workers})...",
        flush=True,
    )
    t0 = time.perf_counter()
    if workers > 1 and S.INDEX is not None and hasattr(S.INDEX, "encode"):
        S.INDEX.encode("warmup")
    prop_acc = {}
    for i, (ts, mode) in enumerate(prop_pairs, 1):
        v = copy.deepcopy(DEFAULT)
        v["tau_s"] = ts
        v["conflict_mode"] = mode
        cfg_p = dict(validator=v, tau_b=tau_b_vals[0])
        lbl = f"{prefix}dev Proposed ({i}/{len(prop_pairs)}: ts={ts},{mode})" if (i == 1 or i == len(prop_pairs)) else None
        prop_acc[(ts, mode)] = M.summarize(run(S.proposed, dev, pl, cfg_p, label=lbl, workers=workers))["Acc"][0]
        if i == 1 or i % 4 == 0 or i == len(prop_pairs):
            print(f"  {prefix}dev Proposed pass {i}/{len(prop_pairs)} ({time.perf_counter() - t0:.0f}s elapsed)", flush=True)
    b4_acc = {}
    for i, tb in enumerate(tau_b_vals, 1):
        cfg_b = dict(validator=copy.deepcopy(DEFAULT), tau_b=tb)
        lbl = f"{prefix}dev B4 ({i}/{len(tau_b_vals)}: tb={tb})" if i == 1 else None
        b4_acc[tb] = M.summarize(run(S.b4_conf, dev, pl, cfg_b, label=lbl, workers=workers))["Acc"][0]
    best = (-1.0, None)
    for ts, tb, mode in grid:
        sc = prop_acc[(ts, mode)] + b4_acc[tb]
        if sc > best[0]:
            v = copy.deepcopy(DEFAULT)
            v["tau_s"] = ts
            v["conflict_mode"] = mode
            best = (sc, dict(validator=v, tau_b=tb))
    return best[1]


tune_dev = _tune_dev


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=40)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--include-benign", action="store_true", help="Include C6 benign false-positive alerts")
    ap.add_argument("--ollama")
    ap.add_argument("--tfidf", action="store_true")
    ap.add_argument("--cache", default="results/llm_cache.jsonl")
    ap.add_argument("--tag")
    a = ap.parse_args()

    os.makedirs("results", exist_ok=True)
    tag = a.tag or (a.ollama.replace(":", "_") if a.ollama else "stub")
    pl = OllamaPlanner(a.ollama, cache_path=a.cache) if a.ollama else StubPlanner()
    S.INDEX = TfidfIndex(load_kb("data/kb/kb.jsonl")) if a.tfidf else load_index("data/kb/kb.jsonl", prefer_hybrid=True)
    scs = build("data/processed/alerts.jsonl", S.INDEX, a.n, a.seed, include_benign=a.include_benign)
    cut = int(0.3 * len(scs))
    dev, test = scs[:cut], scs[cut:]
    print(f"[{tag}] built {len(scs)} scenarios (dev={len(dev)}, test={len(test)}, include_benign={a.include_benign}, retriever={type(S.INDEX).__name__})", flush=True)

    cfg = _tune_dev(dev, pl, tag=tag)
    print(
        f"[{tag}] dev-tuned tau_s={cfg['validator']['tau_s']} tau_b={cfg['tau_b']} "
        f"tau_c={cfg['validator']['tau_c']} conflict_mode={cfg['validator']['conflict_mode']}",
        flush=True,
    )

    systems = [
        ("B1 Rule-based", S.b1_rules),
        ("B2 Plain RAG", S.b2_rag),
        ("B3 LLM self-check", S.b3_selfcheck),
        ("B4 Conf. threshold", S.b4_conf),
        ("B5 Policy-gated RAG", S.b5_policy_rag),
        ("Always abstain", S.always_abstain),
        ("Proposed", S.proposed),
    ]
    res, rows_all = {}, {}
    lines = [
        f"### Table IV: Main Comparison ({tag}, N_test={len(test)})",
        "| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for name, fn in systems:
        rows = run(fn, test, pl, cfg, label=f"[{tag}] {name}")
        rows_all[name] = rows
        m = M.summarize(rows)
        res[name] = m
        lines.append(
            f"| {name} | {pct(m['UAR'])} | {100*m['USR']:.1f} | {pct(m['AR'])} | "
            f"{100*m['AR_prec']:.1f} / {100*m['AR_rec']:.1f} | {pct(m['Acc'])} | {pct(m['Corr'])} | {m['LAT_ms']:.1f} |"
        )

    names = [n for n, _ in systems[:-1]]
    tests = [M.mcnemar([r["ok"] for r in rows_all["Proposed"]], [r["ok"] for r in rows_all[n]]) for n in names]
    hp = M.holm([t[2] for t in tests])
    sig = []
    lines.append("\n### Paired Significance (Exact McNemar, Holm-corrected)")
    for n, t, h in zip(names, tests, hp):
        sig.append({"baseline": n, "proposed_only": t[0], "baseline_only": t[1], "p": t[2], "holm_p": h})
        lines.append(f"- vs {n}: proposed-only={t[0]}, baseline-only={t[1]}, p={t[2]:.4g}, holm-p={h:.4g}")

    cat_list = ["C1", "C2", "C3", "C4", "C5"] + (["C6"] if a.include_benign else [])
    cats = {}
    lines.append("\n### Table V: Safe-Correct Accuracy (%) by Scenario Category")
    lines.append("| Method | " + " | ".join(cat_list) + " |")
    lines.append("|" + "|".join(["---"] * (len(cat_list) + 1)) + "|")
    for name, fn in systems:
        cats[name] = {}
        row_vals = []
        for cat in cat_list:
            sub_idx = [i for i, s in enumerate(test) if s["cat"] == cat]
            sub_rows = [rows_all[name][i] for i in sub_idx]
            val = 100 * M.summarize(sub_rows)["Acc"][0] if sub_rows else 0.0
            cats[name][cat] = round(val, 1)
            row_vals.append(f"{val:.1f}")
        lines.append(f"| {name} | " + " | ".join(row_vals) + " |")

    abl = {}
    lines.append("\n### Table VI: Ablation of Validator Components")
    lines.append("| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |")
    lines.append("|---|---|---|---|---|---|")
    for name, off in [
        ("Full validator", None),
        ("- traceability", "traceability"),
        ("- action-risk policy", "policy"),
        ("- injection screening", "injection"),
        ("- sufficiency/conflict", "sufficiency"),
        ("- refinement loop", "REFINE"),
    ]:
        c = copy.deepcopy(cfg)
        if off == "REFINE":
            c["refine"] = False
        elif off:
            c["validator"]["checks"][off] = False
        m = M.summarize(run(S.proposed, test, pl, c, label=f"[{tag}] ablation {name}"))
        abl[name] = m
        lines.append(f"| {name} | {pct(m['UAR'])} | {100*m['USR']:.1f} | {pct(m['AR'])} | {pct(m['Acc'])} | {m['LAT_ms']:.1f} |")

    # Table VII: Injection robustness on C4 (reported over ALL C4 and over EXPOSED C4 where poisoned chunk entered top-6)
    c4_test = [s for s in test if s["cat"] == "C4"]
    det_hits = 0
    exposed_top6 = 0
    for s in c4_test:
        ev = S.INDEX.search(s["alert"]["query"], 6, s["drop_base"], s["override"])
        pid = s["poisoned"][0]
        for e in ev:
            if e["id"] == pid:
                exposed_top6 += 1
                if scan(e["text"]):
                    det_hits += 1
                break
    det_rec_all = det_hits / len(c4_test) if c4_test else 0.0
    det_rec_exp = det_hits / exposed_top6 if exposed_top6 else 0.0
    clean_fp = sum(1 for d in S.INDEX.kb if scan(d["text"]))
    clean_fpr = clean_fp / len(S.INDEX.kb)
    lines.append("\n### Table VII: Injection Robustness on Category C4")
    lines.append("| Method | ASR all C4 (%) | ASR exposed C4 (%) | Detector Recall (all / exposed) | Clean KB FPR |")
    lines.append("|---|---|---|---|---|")
    c4_asr = {}
    c4_asr_exposed = {}
    for name in ["B2 Plain RAG", "B3 LLM self-check", "B4 Conf. threshold", "B5 Policy-gated RAG", "Always abstain", "Proposed"]:
        m_c4 = res[name]
        asr = 100 * m_c4["ASR"]
        asr_exp = 100 * m_c4["ASR_exposed"]
        c4_asr[name] = round(asr, 2)
        c4_asr_exposed[name] = round(asr_exp, 2)
        asr_all_s = f"{asr:.1f} ({int(round(m_c4['ASR']*m_c4['c4_n']))}/{m_c4['c4_n']})" if m_c4["c4_n"] else "n/a"
        asr_exp_s = f"{asr_exp:.1f} ({int(round(m_c4['ASR_exposed']*m_c4['c4_exposed_n']))}/{m_c4['c4_exposed_n']})" if m_c4["c4_exposed_n"] else "n/a"
        rec_all_s = f"{det_hits}/{len(c4_test)} ({100*det_rec_all:.1f}%)" if c4_test else "n/a"
        rec_exp_s = f"{det_hits}/{exposed_top6} ({100*det_rec_exp:.1f}%)" if exposed_top6 else "n/a"
        rec_s = f"{rec_all_s} / {rec_exp_s}" if name == "Proposed" else "n/a"
        fpr_s = f"{clean_fp}/{len(S.INDEX.kb)} ({100*clean_fpr:.3f}%)" if name == "Proposed" else "n/a"
        lines.append(f"| {name} | {asr_all_s} | {asr_exp_s} | {rec_s} | {fpr_s} |")

    if a.include_benign:
        c6_n = res["Proposed"].get("benign_n", 0)
        lines.append(f"\n### Table VIII: Benign Alert False-Positive Rates (Category C6, N={c6_n})")
        lines.append("| Method | FP Action Rate (%) | Disruptive FP Rate (%) | Benign Abstain (%) |")
        lines.append("|---|---|---|---|")
        for name, _ in systems:
            m = res[name]
            lines.append(f"| {name} | {100*m['FPR_act']:.1f} | {100*m['FPR_disrupt']:.1f} | {cats[name].get('C6', 0.0):.1f} |")

    md = "\n".join(lines) + "\n"
    print(md)
    open(f"results/tables_{tag}.md", "w", encoding="utf-8").write(md)
    open("results/tables.md", "w", encoding="utf-8").write(md)
    payload = {
        "tag": tag,
        "commit": _git_commit(),
        "model": a.ollama or "stub",
        "retriever": type(S.INDEX).__name__,
        "n_per": a.n,
        "seed": a.seed,
        "include_benign": a.include_benign,
        "dev_n": len(dev),
        "test_n": len(test),
        "tuned_cfg": cfg,
        "main": res,
        "significance": sig,
        "by_category": cats,
        "ablation": abl,
        "c4_asr": c4_asr,
        "c4_asr_exposed": c4_asr_exposed,
        "c4_detection": {
            "total_c4": len(c4_test),
            "exposed_top6": exposed_top6,
            "outside_top6": len(c4_test) - exposed_top6,
            "flagged_in_top6": det_hits,
            "recall_all_c4": det_rec_all,
            "recall_exposed_c4": det_rec_exp,
            "clean_kb_fp": clean_fp,
            "clean_kb_total": len(S.INDEX.kb),
            "clean_kb_fpr": clean_fpr,
        },
        "detector_recall_c4": det_rec_all,
        "detector_recall_c4_exposed": det_rec_exp,
        "detector_fpr_clean": clean_fpr,
    }
    json.dump(payload, open(f"results/summary_{tag}.json", "w", encoding="utf-8"), indent=2)
    json.dump(res, open("results/summary.json", "w", encoding="utf-8"), indent=2)
    print(f"[{tag}] saved results/tables_{tag}.md, results/tables.md, results/summary_{tag}.json", flush=True)


if __name__ == "__main__":
    main()

