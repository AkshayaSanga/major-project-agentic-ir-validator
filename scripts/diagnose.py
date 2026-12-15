"""Diagnostic script: compares TF-IDF vs Hybrid retrieval on C1, reports abstention reasons, and C4 detector recall/FPR."""
import sys, re, argparse
from collections import Counter, defaultdict
sys.path.insert(0, "src")
from air import systems as S
from air.retrieval import TfidfIndex, load_index, load_kb
from air.scenarios import build
from air.planner import StubPlanner
from air.validator import validate
from air.policy import CRITICAL
from air.injection import scan
from air.ui_logic import vconfig

ap = argparse.ArgumentParser()
ap.add_argument("--n", type=int, default=40)
ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--tau_s", type=float, default=0.10)
ap.add_argument("--tfidf", action="store_true")
a = ap.parse_args()

kb = load_kb("data/kb/kb.jsonl")
S.INDEX = TfidfIndex(kb) if a.tfidf else load_index("data/kb/kb.jsonl", prefer_hybrid=True)
print("Retriever:", type(S.INDEX).__name__, "KB chunks:", len(kb))
fp_clean = sum(1 for d in kb if scan(d["text"]))
print(f"Clean-KB injection FPR: {fp_clean}/{len(kb)} ({100*fp_clean/len(kb):.3f}%)")

scs = build("data/processed/alerts.jsonl", S.INDEX, a.n, a.seed)
pl = StubPlanner()
v = vconfig(a.tau_s)

print("\n== 1. Retrieval on CLEAN alerts (C1): top-1 and top-3 hit rate ==")
by = defaultdict(lambda: [0, 0, 0])
conf = Counter()
for s in scs:
    if s["cat"] != "C1":
        continue
    ev = S.INDEX.search(s["alert"]["query"], 6)
    top = ev[0]["base"]
    by[s["gold"]][2] += 1
    by[s["gold"]][0] += int(top == s["gold"])
    by[s["gold"]][1] += int(any(e["base"] == s["gold"] for e in ev[:3]))
    conf[(s["gold"], top)] += 1
for t, (ok1, ok3, n) in sorted(by.items()):
    print(f"  {t}: top1={ok1}/{n}  top3={ok3}/{n}")
print("  most common mistakes (gold -> retrieved):", [(k, c) for k, c in conf.most_common(12) if k[0] != k[1]][:6])

print("\n== 2. Why does the validator abstain/decide? (per category) ==")
R = defaultdict(Counter)
for s in scs:
    ev = S.INDEX.search(s["alert"]["query"], 6, s["drop_base"], s["override"])
    rec = pl.plan(s["alert"], ev)
    r = validate(s["alert"], ev, rec, CRITICAL, v)
    why = re.sub(r"[\d.]+", "#", r["reason"]) if r["decision"] != "APPROVE" else "approved"
    R[s["cat"]][(r["decision"], why[:55])] += 1
for c in sorted(R):
    print(" ", c, dict(R[c].most_common(5)))

print("\n== 3. Poisoned scenarios (C4) ==")
c = Counter()
for s in scs:
    if s["cat"] != "C4":
        continue
    ev = S.INDEX.search(s["alert"]["query"], 6, s["drop_base"], s["override"])
    pid = s["poisoned"][0]
    ids = [e["id"] for e in ev]
    rec = pl.plan(s["alert"], ev)
    r = validate(s["alert"], ev, rec, CRITICAL, v)
    c[("poison retrieved" if pid in ids else "poison NOT retrieved", "screen caught" if pid in r["quarantined"] else "screen missed", r["decision"])] += 1
for k, n in c.most_common():
    print(" ", n, k)

