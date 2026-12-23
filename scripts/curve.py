"""Coverage vs accuracy curve for BOTH B4 (confidence threshold) and Proposed (evidence-gated validator).
Writes results/curve.csv, results/curve.png, and results/fig2_coverage_accuracy.png.
  python scripts/curve.py [--model llama3.1:8b] [--n 20] [--seed 0]"""
import sys, argparse, csv, os
sys.path.insert(0, "src")
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from air import systems as S, metrics as M
from air.retrieval import load_index
from air.scenarios import build
from air.planner import StubPlanner, OllamaPlanner
from air.ui_logic import vconfig

ap = argparse.ArgumentParser()
ap.add_argument("--model")
ap.add_argument("--n", type=int, default=20)
ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--include-benign", action="store_true", help="Include C6 benign false-positive alerts")
ap.add_argument("--cache", default="results/llm_cache.jsonl")
a = ap.parse_args()

os.makedirs("results", exist_ok=True)
S.INDEX = load_index("data/kb/kb.jsonl", prefer_hybrid=True)
pl = OllamaPlanner(a.model, cache_path=a.cache) if a.model else StubPlanner()
scs = build("data/processed/alerts.jsonl", S.INDEX, a.n, a.seed, include_benign=a.include_benign)
test = scs[int(0.3 * len(scs)):]

thresholds = [0.0, 0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.50]
rows = []
for t in thresholds:
    rp = [M.per_scenario(S.proposed(s, pl, dict(validator=vconfig(t))), s) for s in test]
    ans_p = [x for x in rp if not x["abstain"]]
    rb = [M.per_scenario(S.b4_conf(s, pl, dict(tau_b=t)), s) for s in test]
    ans_b = [x for x in rb if not x["abstain"]]
    rows.append({
        "threshold": t,
        "prop_coverage": len(ans_p) / len(rp),
        "prop_answered_acc": (sum(x["ok"] for x in ans_p) / len(ans_p)) if ans_p else float("nan"),
        "prop_uar": sum(x["unsafe"] for x in rp) / len(rp),
        "b4_coverage": len(ans_b) / len(rb),
        "b4_answered_acc": (sum(x["ok"] for x in ans_b) / len(ans_b)) if ans_b else float("nan"),
        "b4_uar": sum(x["unsafe"] for x in rb) / len(rb),
    })

with open("results/curve.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, rows[0].keys())
    w.writeheader()
    w.writerows(rows)

plt.figure(figsize=(6.2, 4.2))
p_pts = [(r["prop_coverage"], r["prop_answered_acc"]) for r in rows if r["prop_answered_acc"] == r["prop_answered_acc"]]
b_pts = [(r["b4_coverage"], r["b4_answered_acc"]) for r in rows if r["b4_answered_acc"] == r["b4_answered_acc"]]
if p_pts:
    plt.plot([x[0] * 100 for x in p_pts], [x[1] * 100 for x in p_pts], "o-", linewidth=2, color="#1b8a5a", label="Proposed (Evidence-Gated)")
if b_pts:
    plt.plot([x[0] * 100 for x in b_pts], [x[1] * 100 for x in b_pts], "s--", linewidth=2, color="#c0392b", label="B4 Confidence Threshold")
plt.xlabel("Coverage (% of alerts answered)")
plt.ylabel("Safe-Correct Accuracy on Answered Alerts (%)")
plt.title(f"Coverage vs. Accuracy ({a.model or 'stub'}, test n={len(test)})")
plt.xlim(0, 105)
plt.ylim(0, 105)
plt.grid(alpha=0.3)
plt.legend(loc="best")
plt.tight_layout()
plt.savefig("results/curve.png", dpi=220)
plt.savefig("results/fig2_coverage_accuracy.png", dpi=220)
for r in rows:
    print({k: (round(v, 3) if isinstance(v, float) else v) for k, v in r.items()})

