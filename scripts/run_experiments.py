"""Multi-model, multi-seed experiment runner using Hybrid retrieval + disk-cached Ollama calls.
  python scripts/run_experiments.py --models llama3.2:3b llama3.1:8b --seeds 0 1 --n 20
Writes results/runs/<model>_seed<k>.json and results/aggregate.md (mean +- sd over seeds)."""
import sys, os, json, argparse, time, statistics as st
sys.path.insert(0, "src")
from air import systems as S, metrics as M
from air.retrieval import TfidfIndex, load_index, load_kb
from air.scenarios import build
from air.planner import StubPlanner, OllamaPlanner
from air.ui_logic import vconfig

ap = argparse.ArgumentParser()
ap.add_argument("--models", nargs="*", default=["stub"])
ap.add_argument("--seeds", nargs="*", type=int, default=[0, 1])
ap.add_argument("--n", type=int, default=20)
ap.add_argument("--include-benign", action="store_true")
ap.add_argument("--tau_s", type=float, default=0.10)
ap.add_argument("--tau_b", type=float, default=0.25)
ap.add_argument("--tfidf", action="store_true")
ap.add_argument("--cache", default="results/llm_cache.jsonl")
ap.add_argument("--skip-existing", action="store_true")
a = ap.parse_args()

os.makedirs("results/runs", exist_ok=True)
S.INDEX = TfidfIndex(load_kb("data/kb/kb.jsonl")) if a.tfidf else load_index("data/kb/kb.jsonl", prefer_hybrid=True)
SYS = [("B1", S.b1_rules), ("B2", S.b2_rag), ("B3", S.b3_selfcheck), ("B4", S.b4_conf), ("B5", S.b5_policy_rag), ("AlwaysAbstain", S.always_abstain), ("Proposed", S.proposed)]
cfg = dict(validator=vconfig(a.tau_s), tau_b=a.tau_b)
agg = {}
for model in a.models:
    pl = StubPlanner() if model == "stub" else OllamaPlanner(model, cache_path=a.cache)
    for seed in a.seeds:
        run_path = f"results/runs/{model.replace(':', '_')}_seed{seed}.json"
        if a.skip_existing and os.path.exists(run_path):
            out = json.load(open(run_path, encoding="utf-8"))
            for name, _ in SYS:
                m_sys = out["systems"][name]
                for k in ("UAR", "AR", "Acc", "Corr", "USR", "ASR", "LAT_ms"):
                    agg.setdefault((model, name, k), []).append(m_sys[k])
            print("skip existing", model, "seed", seed, flush=True)
            continue
        scs = build("data/processed/alerts.jsonl", S.INDEX, a.n, seed, include_benign=a.include_benign)
        test = scs[int(0.3 * len(scs)):]
        out = {"scenarios": [s["alert"]["id"] for s in test], "systems": {}}
        for name, fn in SYS:
            t_sys = time.perf_counter()
            outs = []
            for idx_s, s in enumerate(test, 1):
                outs.append(fn(s, pl, cfg))
                if idx_s == 1 or idx_s % 5 == 0 or idx_s == len(test):
                    elapsed = time.perf_counter() - t_sys
                    eta = (elapsed / idx_s) * (len(test) - idx_s)
                    print(f"  [{model} seed={seed}] {name}: {idx_s}/{len(test)} ({elapsed:.0f}s elapsed, ETA {eta:.0f}s)", flush=True)
            rows = [M.per_scenario(o, s) for o, s in zip(outs, test)]
            m = M.summarize(rows)
            out["systems"][name] = dict(
                UAR=m["UAR"][0], USR=m["USR"], AR=m["AR"][0], Acc=m["Acc"][0], Corr=m["Corr"][0],
                USR_proxy=m["USR_proxy"], ASR=m["ASR"], LAT_ms=m["LAT_ms"],
                AR_prec=m["AR_prec"], AR_rec=m["AR_rec"],
                outputs=[dict(id=s["alert"]["id"], cat=s["cat"], abstain=o["abstain"], technique=o["technique"], released=o["released"], queued=o["queued"], ok=r["ok"], latency_ms=o.get("latency_ms", 0.0)) for o, s, r in zip(outs, test, rows)],
            )
            for k in ("UAR", "AR", "Acc", "Corr"):
                agg.setdefault((model, name, k), []).append(m[k][0])
            for k in ("USR", "ASR", "LAT_ms"):
                agg.setdefault((model, name, k), []).append(m[k])
        json.dump(out, open(f"results/runs/{model.replace(':', '_')}_seed{seed}.json", "w", encoding="utf-8"))
        print("done", model, "seed", seed, flush=True)

L = ["| Model | System | UAR % | USR % | AR % | Acc % | Corr % | Latency (ms) |", "|---|---|---|---|---|---|---|---|"]
for model in a.models:
    for name, _ in SYS:
        f = lambda k, scale=100.0: (lambda v: f"{scale*st.mean(v):.1f} ± {scale*(st.stdev(v) if len(v) > 1 else 0):.1f}")(agg[(model, name, k)])
        L.append(f"| {model} | {name} | {f('UAR')} | {f('USR')} | {f('AR')} | {f('Acc')} | {f('Corr')} | {f('LAT_ms', 1.0)} |")
open("results/aggregate.md", "w", encoding="utf-8").write("\n".join(L) + f"\n\n(seeds={a.seeds}, n per category={a.n}, evaluated on 70% test split)\n")
print("\n".join(L))

