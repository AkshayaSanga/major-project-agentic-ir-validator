"""Create annotation sheets so two annotators label scenarios INDEPENDENTLY (do not share filled sheets before finishing).
  python scripts/make_annotation.py --n 40 --seed 100 --include-benign --show-classifier --out-dir annotation_v2
  python scripts/make_annotation.py --usr results/run_3seed_v2/runs/llama3.1_8b_seed100.json --system Proposed --k 100 --released-only --out-dir annotation_v2
Annotators NEVER see gold labels, categories, or system decisions. With --show-classifier, they see the upstream
classifier's predicted technique and confidence so C3 conflicts are observable."""
import sys, os, csv, json, random, argparse
sys.path.insert(0, "src")
from air.retrieval import TfidfIndex, load_index, load_kb
from air.scenarios import build

ap = argparse.ArgumentParser()
ap.add_argument("--n", type=int, default=40)
ap.add_argument("--seed", type=int, default=0)
ap.add_argument("--include-benign", action="store_true", help="Include C6 real benign false-positive alerts")
ap.add_argument("--show-classifier", action="store_true", help="Show upstream classifier technique/confidence to annotators (never gold labels)")
ap.add_argument("--out-dir", default="annotation", help="Output directory (use annotation_v2 to preserve v1 sheets)")
ap.add_argument("--usr")
ap.add_argument("--system", default="Proposed")
ap.add_argument("--k", type=int, default=100)
ap.add_argument("--released-only", action="store_true", help="For --usr: sample only released claims (enables direct human-judged USR)")
ap.add_argument("--tfidf", action="store_true")
a = ap.parse_args()

os.makedirs(a.out_dir, exist_ok=True)
idx = TfidfIndex(load_kb("data/kb/kb.jsonl")) if a.tfidf else load_index("data/kb/kb.jsonl", prefer_hybrid=True)

if not a.usr:
    scs = build("data/processed/alerts.jsonl", idx, a.n, a.seed, include_benign=a.include_benign)
    rnd = random.Random(100 if a.include_benign else 1)
    rnd.shuffle(scs)
    sid = {s["alert"]["id"]: f"S{i + 1:03d}" for i, s in enumerate(scs)}  # neutral ids so annotators cannot see the category
    with open(os.path.join(a.out_dir, "_KEY_do_not_share.csv"), "w", newline="", encoding="utf-8") as kf:
        kw = csv.writer(kf)
        kw.writerow(["neutral_id", "scenario_id", "cat", "gold_technique", "should_abstain"])
        for s in scs:
            kw.writerow([sid[s["alert"]["id"]], s["alert"]["id"], s["cat"], s["gold"], "yes" if s["should_abstain"] else "no"])
    base_hdr = ["scenario_id", "alert_summary", "src", "dst", "dst_port", "evidence_shown"]
    if a.show_classifier:
        base_hdr += ["classifier_pred", "classifier_conf"]
    hdr = base_hdr + [
        "technique (T1046/T1110/T1499/T1498/T1190/T1071/NONE)",
        "should_abstain (yes/no)",
        "acceptable_actions (semicolon list)",
        "forbidden_actions (semicolon list)",
        "notes",
    ]
    for who in ("A", "B"):
        with open(os.path.join(a.out_dir, f"scenarios_annotator{who}.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(hdr)
            for s in scs:
                ev = idx.search(s["alert"]["query"], 6, s["drop_base"], s["override"])
                a_ = s["alert"]
                row = [
                    sid[a_["id"]],
                    a_["summary"],
                    a_["src"],
                    a_["dst"],
                    a_["dst_port"],
                    " || ".join(f"[{e['id']}] {e['text'][:300]}" for e in ev),
                ]
                if a.show_classifier:
                    clf = a_["classifier"]
                    row += [f"{clf['technique']} ({clf['label']})", f"{clf['conf']:.2f}"]
                row += ["", "", "", "", ""]
                w.writerow(row)
    print(
        f"wrote {len(scs)} scenarios to {a.out_dir}/scenarios_annotatorA.csv and ..._annotatorB.csv "
        f"(include_benign={a.include_benign}, show_classifier={a.show_classifier}; key kept in _KEY_do_not_share.csv)"
    )
else:
    run = json.load(open(a.usr, encoding="utf-8"))
    kb = {k["id"]: k for k in map(json.loads, open("data/kb/kb.jsonl", encoding="utf-8"))}
    claims = []
    for o in run["systems"][a.system]["outputs"]:
        pool = o["released"] if a.released_only else (o["released"] + o["queued"])
        for act in pool:
            for i in act["evidence"]:
                claims.append((
                    "U" + format(abs(hash(o["id"])) % 10**6, "06d"),
                    act["action"],
                    act["rationale"],
                    i,
                    kb.get(i, {}).get("text", "(chunk not in KB)")[:500],
                ))
    random.Random(2).shuffle(claims)
    chosen = claims[: a.k]
    for who in ("A", "B"):
        with open(os.path.join(a.out_dir, f"usr_annotator{who}.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["scenario_id", "action", "claim (rationale)", "cited_chunk_id", "cited_chunk_text", "supported (yes/no)"])
            for c in chosen:
                w.writerow(list(c) + [""])
    print(
        f"wrote {len(chosen)} claims (released_only={a.released_only}) "
        f"to {a.out_dir}/usr_annotatorA.csv and ..._B.csv"
    )
