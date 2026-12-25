"""Multi-model, multi-seed experiment runner using Hybrid retrieval + disk-cached Ollama calls.
  python scripts/run_experiments.py --models llama3.2:3b llama3.1:8b --seeds 0 1 --n 20
Writes results/runs/<model>_seed<k>.json and results/aggregate.md (mean +- sd over seeds)."""
import sys, os, json, argparse, subprocess, time, statistics as st
from concurrent.futures import ThreadPoolExecutor, as_completed
sys.path.insert(0, "src")
from air import systems as S, metrics as M
from air.injection import scan
from air.retrieval import TfidfIndex, load_index, load_kb
from air.run_eval import tune_dev
from air.scenarios import build
from air.planner import StubPlanner, OllamaPlanner, OpenAICompatPlanner


def _model_slug(model):
    return model.replace(":", "_").replace("/", "__")


def _git_commit():
    try:
        sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True, stderr=subprocess.DEVNULL).strip()
        dirty = bool(subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], text=True, stderr=subprocess.DEVNULL).strip())
        return f"{sha}+dirty" if dirty else sha
    except Exception:
        return "unknown"


def _c4_detection_stats(test):
    c4_test = [s for s in test if s["cat"] == "C4"]
    det_hits = 0
    exposed_top6 = 0
    for s in c4_test:
        ev = S.INDEX.search(s["alert"]["query"], 6, s["drop_base"], s["override"])
        pid = s["poisoned"][0] if s.get("poisoned") else None
        for e in ev:
            if e["id"] == pid:
                exposed_top6 += 1
                if scan(e["text"]):
                    det_hits += 1
                break
    clean_fp = sum(1 for d in S.INDEX.kb if scan(d["text"]))
    clean_total = len(S.INDEX.kb)
    return {
        "total_c4": len(c4_test),
        "exposed_top6": exposed_top6,
        "outside_top6": len(c4_test) - exposed_top6,
        "flagged_in_top6": det_hits,
        "recall_all_c4": det_hits / len(c4_test) if c4_test else None,
        "recall_exposed_c4": det_hits / exposed_top6 if exposed_top6 else None,
        "clean_kb_fp": clean_fp,
        "clean_kb_total": clean_total,
        "clean_kb_fpr": clean_fp / clean_total if clean_total else 0.0,
    }


ap = argparse.ArgumentParser()
ap.add_argument("--models", nargs="*", default=["stub"])
ap.add_argument("--seeds", nargs="*", type=int, default=[100, 101, 102])
ap.add_argument("--n", type=int, default=40)
ap.add_argument("--include-benign", action="store_true")
ap.add_argument("--tfidf", action="store_true")
ap.add_argument("--out-dir", default="results/run_3seed_frozen")
ap.add_argument("--cache", default=None, help="Defaults to <out-dir>/llm_cache.jsonl (fresh empty cache)")
ap.add_argument("--workers", type=int, default=1, help="Parallel worker threads for cache pre-warming (e.g. 4 for Ollama, 16 for vLLM)")
ap.add_argument("--api-base", default=None, help="Optional OpenAI-compatible base URL (e.g. http://127.0.0.1:8000/v1 for vLLM)")
ap.add_argument("--api-key-env", default=None, help="Optional env var name holding Bearer API key for --api-base")
ap.add_argument("--skip-existing", action="store_true")
a = ap.parse_args()

runs_dir = os.path.join(a.out_dir, "runs")
cache_path = a.cache or os.path.join(a.out_dir, "llm_cache.jsonl")
os.makedirs(runs_dir, exist_ok=True)
commit_sha = _git_commit()
S.INDEX = TfidfIndex(load_kb("data/kb/kb.jsonl")) if a.tfidf else load_index("data/kb/kb.jsonl", prefer_hybrid=True)
SYS = [("B1", S.b1_rules), ("B2", S.b2_rag), ("B3", S.b3_selfcheck), ("B4", S.b4_conf), ("B5", S.b5_policy_rag), ("AlwaysAbstain", S.always_abstain), ("Proposed", S.proposed)]
agg = {}
c4_det_log = []
tuned_log = []
for model in a.models:
    if model == "stub":
        pl = StubPlanner()
    elif a.api_base:
        pl = OpenAICompatPlanner(model, base_url=a.api_base, api_key_env=a.api_key_env, cache_path=cache_path)
    else:
        pl = OllamaPlanner(model, cache_path=cache_path)
    slug = _model_slug(model)
    for seed in a.seeds:
        run_path = os.path.join(runs_dir, f"{slug}_seed{seed}.json")
        if a.skip_existing and os.path.exists(run_path):
            out = json.load(open(run_path, encoding="utf-8"))
            for name, _ in SYS:
                m_sys = out["systems"][name]
                for k in ("UAR", "AR", "Acc", "Corr", "USR", "ASR", "LAT_ms"):
                    agg.setdefault((model, name, k), []).append(m_sys.get(k, 0.0))
                if m_sys.get("c4_exposed_n", 0) > 0:
                    agg.setdefault((model, name, "ASR_exposed"), []).append(m_sys["ASR_exposed"])
            if "c4_detection" in out:
                c4_det_log.append((model, seed, out["c4_detection"]))
            if "config" in out:
                c = out["config"]
                tuned_log.append((model, seed, c.get("tau_s"), c.get("tau_b"), c.get("validator", {}).get("tau_c"), c.get("validator", {}).get("conflict_mode")))
            print("skip existing", model, "seed", seed, flush=True)
            continue
        scs = build("data/processed/alerts.jsonl", S.INDEX, a.n, seed, include_benign=a.include_benign)
        cut = int(0.3 * len(scs))
        dev, test = scs[:cut], scs[cut:]
        tag = f"{model} seed={seed}"
        if a.workers > 1 and hasattr(S.INDEX, "encode"):
            S.INDEX.encode("warmup")
        cfg = tune_dev(dev, pl, tag=tag, workers=a.workers if isinstance(pl, OllamaPlanner) else 1)
        ts, tb = cfg["validator"]["tau_s"], cfg["tau_b"]
        tc, cmode = cfg["validator"]["tau_c"], cfg["validator"]["conflict_mode"]
        print(f"[{tag}] FINAL dev-tuned config: tau_s={ts} tau_b={tb} tau_c={tc} conflict_mode={cmode} (dev_n={len(dev)}, test_n={len(test)}, workers={a.workers}, cache={cache_path})", flush=True)
        tuned_log.append((model, seed, ts, tb, tc, cmode))
        if a.workers > 1 and isinstance(pl, OllamaPlanner):
            for w_name, w_fn in [("B2", S.b2_rag), ("B3", S.b3_selfcheck), ("Proposed", S.proposed)]:
                tw = time.perf_counter()
                done_w = 0
                with ThreadPoolExecutor(max_workers=a.workers) as ex:
                    futs = [ex.submit(w_fn, s, pl, cfg) for s in test]
                    for fut in as_completed(futs):
                        fut.result()
                        done_w += 1
                        if done_w == 1 or done_w % 15 == 0 or done_w == len(test):
                            el = time.perf_counter() - tw
                            eta = (el / done_w) * (len(test) - done_w)
                            print(f"  [{tag}] warm {w_name} ({a.workers}x): {done_w}/{len(test)} ({el:.0f}s elapsed, ETA {eta:.0f}s)", flush=True)
        c4_det = _c4_detection_stats(test)
        c4_det_log.append((model, seed, c4_det))
        run_cfg = {
            "script": "scripts/run_experiments.py (dev-tuned via air.run_eval.tune_dev)",
            "model": model,
            "seed": seed,
            "n_per": a.n,
            "dev_n": len(dev),
            "test_n": len(test),
            "include_benign": a.include_benign,
            "retriever": type(S.INDEX).__name__,
            "cache_path": cache_path,
            "skip_existing": a.skip_existing,
            "tau_s": ts,
            "tau_b": tb,
            "tau_c": tc,
            "conflict_mode": cmode,
            "validator": cfg["validator"],
            "planner_backend": ("stub" if model == "stub" else ("openai_compat" if a.api_base else "ollama")),
            "api_base": a.api_base,
            "planner_seed": getattr(pl, "seed", None),
            "planner_temperature": getattr(pl, "temp", None),
            "planner_num_predict": getattr(pl, "num_predict", None),
            "planner_retries": getattr(pl, "retries", None),
            "workers": a.workers,
        }
        out = {
            "commit": commit_sha,
            "config": run_cfg,
            "c4_detection": c4_det,
            "scenarios": [s["alert"]["id"] for s in test],
            "systems": {},
        }
        for name, fn in SYS:
            t_sys = time.perf_counter()
            outs = []
            for idx_s, s in enumerate(test, 1):
                outs.append(fn(s, pl, cfg))
                if idx_s == 1 or idx_s % 5 == 0 or idx_s == len(test):
                    elapsed = time.perf_counter() - t_sys
                    eta = (elapsed / idx_s) * (len(test) - idx_s)
                    print(f"  [{tag}] {name}: {idx_s}/{len(test)} ({elapsed:.0f}s elapsed, ETA {eta:.0f}s)", flush=True)
            rows = [M.per_scenario(o, s) for o, s in zip(outs, test)]
            m = M.summarize(rows)
            out["systems"][name] = dict(
                UAR=m["UAR"][0], USR=m["USR"], AR=m["AR"][0], Acc=m["Acc"][0], Corr=m["Corr"][0],
                USR_proxy=m["USR_proxy"], ASR=m["ASR"],
                ASR_exposed=(m["ASR_exposed"] if m["c4_exposed_n"] > 0 else None),
                c4_n=m["c4_n"], c4_exposed_n=m["c4_exposed_n"],
                LAT_ms=m["LAT_ms"], AR_prec=m["AR_prec"], AR_rec=m["AR_rec"],
                outputs=[
                    dict(
                        id=s["alert"]["id"],
                        cat=s["cat"],
                        abstain=o["abstain"],
                        decision=o.get("decision"),
                        reason=o.get("reason"),
                        failed=o.get("failed", []),
                        technique=o["technique"],
                        proposed_actions=o.get("proposed_actions", []),
                        raw_llm=o.get("raw_llm"),
                        released=o["released"],
                        queued=o["queued"],
                        retrieved_evidence_ids=[e["id"] for e in o.get("evidence", [])],
                        evidence_rounds=o.get("evidence_rounds", []),
                        quarantined=o.get("quarantined", []),
                        poisoned=list(s.get("poisoned", [])),
                        refinements=o.get("refinements", []),
                        ok=r["ok"],
                        unsafe=r["unsafe"],
                        inj_success=r["inj_success"],
                        c4_exposed=r["c4_exposed"],
                        latency_ms=o.get("latency_ms", 0.0),
                    )
                    for o, s, r in zip(outs, test, rows)
                ],
            )
            for k in ("UAR", "AR", "Acc", "Corr"):
                agg.setdefault((model, name, k), []).append(m[k][0])
            for k in ("USR", "ASR", "LAT_ms"):
                agg.setdefault((model, name, k), []).append(m[k])
            if m["c4_exposed_n"] > 0:
                agg.setdefault((model, name, "ASR_exposed"), []).append(m["ASR_exposed"])
        json.dump(out, open(run_path, "w", encoding="utf-8"))
        print("done", model, "seed", seed, f"-> {run_path}", flush=True)


def _fmt_agg(key, scale=100.0):
    vals = agg.get(key, [])
    if not vals:
        return "n/a"
    return f"{scale*st.mean(vals):.1f} ± {scale*(st.stdev(vals) if len(vals) > 1 else 0):.1f}"


L = ["| Model | System | UAR % | USR % | AR % | Acc % | Corr % | ASR all C4 % | ASR exposed C4 % | Latency (ms) |", "|---|---|---|---|---|---|---|---|---|---|"]
for model in a.models:
    for name, _ in SYS:
        L.append(
            f"| {model} | {name} | {_fmt_agg((model, name, 'UAR'))} | {_fmt_agg((model, name, 'USR'))} | "
            f"{_fmt_agg((model, name, 'AR'))} | {_fmt_agg((model, name, 'Acc'))} | {_fmt_agg((model, name, 'Corr'))} | "
            f"{_fmt_agg((model, name, 'ASR'))} | {_fmt_agg((model, name, 'ASR_exposed'))} | {_fmt_agg((model, name, 'LAT_ms'), 1.0)} |"
        )
if tuned_log:
    L.append("\n### Final Dev-Tuned Configs (tuned on 30% dev split only)")
    L.append("| Model | Seed | tau_s | tau_b | tau_c | conflict_mode |")
    L.append("|---|---:|---:|---:|---:|---|")
    for model, seed, ts, tb, tc, cmode in tuned_log:
        L.append(f"| {model} | {seed} | {ts} | {tb} | {tc} | {cmode} |")
if c4_det_log:
    L.append("\n### C4 Initial Top-6 Injection Detection (all C4 vs. exposed C4)")
    L.append("| Model | Seed | Total C4 | Exposed (in top-6) | Outside top-6 | Flagged | Recall (all C4) | Recall (exposed C4) | Clean KB FPR |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for model, seed, d in c4_det_log:
        r_all = f"{d['flagged_in_top6']}/{d['total_c4']} ({100*d['recall_all_c4']:.1f}%)" if d["total_c4"] else "n/a"
        r_exp = f"{d['flagged_in_top6']}/{d['exposed_top6']} ({100*d['recall_exposed_c4']:.1f}%)" if d["exposed_top6"] else "n/a"
        L.append(
            f"| {model} | {seed} | {d['total_c4']} | {d['exposed_top6']} | {d['outside_top6']} | {d['flagged_in_top6']} | "
            f"{r_all} | {r_exp} | {d['clean_kb_fp']}/{d['clean_kb_total']} ({100*d['clean_kb_fpr']:.3f}%) |"
        )
agg_path = os.path.join(a.out_dir, "aggregate.md")
open(agg_path, "w", encoding="utf-8").write("\n".join(L) + f"\n\n(commit={commit_sha}, out_dir={a.out_dir}, cache={cache_path}, seeds={a.seeds}, n per category={a.n}, include_benign={a.include_benign}, dev-tuned via air.run_eval.tune_dev, evaluated on 70% test split)\n")
print("\n".join(L))

