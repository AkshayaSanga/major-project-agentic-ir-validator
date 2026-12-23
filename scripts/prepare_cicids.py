"""Build alerts + classifier from CIC-IDS2017 GeneratedLabelledFlows (TESTED on the real files, Dec 2026).
Usage: python scripts/prepare_cicids.py data/raw/cicids2017 data/processed
Split: for EACH class within each day-file, first 70% of flows (file order = capture order) -> train, last 30% -> test.
Known caveats to state in the paper: Timestamps lack AM/PM; attacker src IP is the NAT firewall 172.16.0.1 for most attacks;
Heartbleed(11), Infiltration(36), SQLi(21) flows are tiny; dataset has labelling errors (Engelen et al. 2021)."""
import sys, glob, json, re, os
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
src, dst = sys.argv[1], sys.argv[2]; os.makedirs(dst, exist_ok=True)
MAP = {"PortScan": "T1046", "FTP-Patator": "T1110", "SSH-Patator": "T1110", "DoS Hulk": "T1499", "DoS GoldenEye": "T1499",
       "DoS slowloris": "T1499", "DoS Slowhttptest": "T1499", "DDoS": "T1498", "Web Attack - Brute Force": "T1110",
       "Web Attack - XSS": "T1190", "Web Attack - Sql Injection": "T1190", "Bot": "T1071",
       "Heartbleed": "T1190", "Infiltration": "UNASSIGNED"}   # Heartbleed (CVE-2014-0160) confirmed T1190 (info-disclosure over TLS; excluded from scenarios due to n=1 alert)
files = sorted(glob.glob(f"{src}/*/*.csv") + glob.glob(f"{src}/*.csv"))
tr_parts, te_parts = [], []
for f in files:
    d = pd.read_csv(f, encoding="latin1", skipinitialspace=True, low_memory=False)
    d.columns = [c.strip() for c in d.columns]
    d = d.dropna(subset=["Label"]).copy()   # some files contain blank trailing rows
    d["Label"] = d["Label"].astype(str).map(lambda s: re.sub(r"[^\x20-\x7e]+", "-", s.strip()))
    d["Label"] = d["Label"].str.replace(r"Web Attack\s*-*\s*", "Web Attack - ", regex=True)
    d["file"] = os.path.basename(f).split("-")[0]
    num = d.select_dtypes("number").columns.difference(["Source Port", "Destination Port"])
    d[num] = d[num].replace([np.inf, -np.inf], np.nan).astype("float32")
    d = d.dropna(subset=num).reset_index(drop=True)
    for lab, g in d.groupby("Label"):   # chronological 70/30 PER CLASS (attacks are contiguous time blocks, a per-file cut drops whole classes)
        cut = max(1, int(len(g) * .7)); tr_parts.append(g.iloc[:cut]); te_parts.append(g.iloc[cut:])
    print(f, len(d))
tr, te = pd.concat(tr_parts, ignore_index=True), pd.concat(te_parts, ignore_index=True)
FEAT = [c for c in tr.select_dtypes("number").columns if c not in ("Source Port", "Destination Port")]
rs = np.random.RandomState(7)
cap = pd.concat([g.sample(min(len(g), 20000), random_state=7) for _, g in tr.groupby("Label")])  # class cap for speed
rf = RandomForestClassifier(n_estimators=60, n_jobs=-1, random_state=7, class_weight="balanced_subsample").fit(cap[FEAT], cap["Label"])
te = te.assign(pred=rf.predict(te[FEAT]), conf=rf.predict_proba(te[FEAT]).max(1))
rep = classification_report(te["Label"], te["pred"], zero_division=0); print(rep); open(f"{dst}/classifier_report.txt", "w").write(rep)
att = te[te.pred != "BENIGN"].copy(); att["blk"] = att.groupby(["file", "pred", "Source IP", "Destination IP"]).cumcount() // 200
out = []
for (fl, pr, s, d, b), g in att.groupby(["file", "pred", "Source IP", "Destination IP", "blk"]):
    gold = g["Label"].mode()[0]; port = int(g["Destination Port"].mode()[0])
    out.append(dict(id=f"A{len(out):05d}", file=fl, src=s, dst=d, dst_port=port, uniq_ports=int(g["Destination Port"].nunique()), pps=round(float(g["Flow Packets/s"].mean()), 1),
                    dur_us=round(float(g["Flow Duration"].mean())), syn=int(g["SYN Flag Count"].sum()), rst=int(g["RST Flag Count"].sum()),
                    proto=int(g["Protocol"].mode()[0]), flows=len(g), gold_label=gold, gold_technique=MAP.get(gold, "BENIGN"),
                    classifier=dict(label=pr, technique=MAP.get(pr, "UNASSIGNED"), conf=round(float(g["conf"].mean()), 3)),
                    summary=f"{len(g)} flows from {s} to {d} port {port}, mean {g['Flow Packets/s'].mean():.0f} pkts/s, mean duration {g['Flow Duration'].mean():.0f} us, SYN flags {int(g['SYN Flag Count'].sum())}"))
with open(f"{dst}/alerts.jsonl", "w") as f:
    for a in out: f.write(json.dumps(a) + "\n")
print(len(out), "alerts written;", pd.Series([a["gold_label"] for a in out]).value_counts().to_dict())
