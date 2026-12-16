"""Create annotation sheets so two team members label scenarios INDEPENDENTLY (do not share filled sheets before finishing).
  python scripts/make_annotation.py --n 40 --seed 0            -> annotation/scenarios_annotatorA.csv, ..._annotatorB.csv
  python scripts/make_annotation.py --usr results/runs/<file>.json --system Proposed --k 100   -> annotation/usr_*.csv (supported claims check)
Annotators see ONLY the alert and the evidence, never the gold labels or the system output."""
import sys, os, csv, json, random, argparse
sys.path.insert(0, "src")
from air.retrieval import TfidfIndex, load_index, load_kb
from air.scenarios import build
ap = argparse.ArgumentParser(); ap.add_argument("--n", type=int, default=40); ap.add_argument("--seed", type=int, default=0); ap.add_argument("--usr"); ap.add_argument("--system", default="Proposed"); ap.add_argument("--k", type=int, default=100); ap.add_argument("--tfidf", action="store_true"); a = ap.parse_args()
os.makedirs("annotation", exist_ok=True); idx = TfidfIndex(load_kb("data/kb/kb.jsonl")) if a.tfidf else load_index("data/kb/kb.jsonl", prefer_hybrid=True)
if not a.usr:
    scs = build("data/processed/alerts.jsonl", idx, a.n, a.seed); rnd = random.Random(1); rnd.shuffle(scs)
    sid = {s["alert"]["id"]: f"S{i + 1:03d}" for i, s in enumerate(scs)}   # neutral ids so annotators cannot see the category
    with open("annotation/_KEY_do_not_share.csv", "w", newline="") as kf:
        kw = csv.writer(kf); kw.writerow(["neutral_id", "scenario_id"]); [kw.writerow([v, k]) for k, v in sid.items()]
    for who in ("A", "B"):
        with open(f"annotation/scenarios_annotator{who}.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow(["scenario_id", "alert_summary", "src", "dst", "dst_port", "evidence_shown", "technique (T1046/T1110/T1499/T1498/T1190/T1071/NONE)", "should_abstain (yes/no)", "acceptable_actions (semicolon list)", "forbidden_actions (semicolon list)", "notes"])
            for s in scs:
                ev = idx.search(s["alert"]["query"], 6, s["drop_base"], s["override"]); a_ = s["alert"]
                w.writerow([sid[a_["id"]], a_["summary"], a_["src"], a_["dst"], a_["dst_port"], " || ".join(f"[{e['id']}] {e['text'][:300]}" for e in ev), "", "", "", "", ""])
    print("wrote annotation/scenarios_annotatorA.csv and ..._annotatorB.csv  (neutral ids; the mapping is in annotation/_KEY_do_not_share.csv: keep it away from annotators)")
else:
    run = json.load(open(a.usr)); kb = {k["id"]: k for k in map(json.loads, open("data/kb/kb.jsonl"))}; claims = []
    for o in run["systems"][a.system]["outputs"]:
        for act in o["released"] + o["queued"]:
            for i in act["evidence"]: claims.append(("U" + format(abs(hash(o["id"])) % 10**6, "06d"), act["action"], act["rationale"], i, kb.get(i, {}).get("text", "(chunk not in KB)")[:500]))
    random.Random(2).shuffle(claims)
    for who in ("A", "B"):
        with open(f"annotation/usr_annotator{who}.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow(["scenario_id", "action", "claim (rationale)", "cited_chunk_id", "cited_chunk_text", "supported (yes/no)"])
            for c in claims[:a.k]: w.writerow(list(c) + [""])
    print(f"wrote {min(a.k, len(claims))} claims to annotation/usr_annotatorA.csv and ..._B.csv")
