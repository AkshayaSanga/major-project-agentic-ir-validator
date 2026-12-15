"""Build the knowledge base from MITRE ATT&CK STIX (enterprise-attack.json). Writes data/kb/kb.jsonl.
Sources: MITRE-technique (description), MITRE-mitigation (course-of-action + how it mitigates), MITRE-detection (detection strategy).
Usage: python scripts/build_kb.py data/raw/attack/attack-stix-data-master/enterprise-attack/enterprise-attack.json data/kb"""
import sys, json, re, os
sys.path.insert(0, "src")
from air.injection import scan
b = json.load(open(sys.argv[1])); os.makedirs(sys.argv[2], exist_ok=True); O = b["objects"]
ok = lambda x: not x.get("revoked") and not x.get("x_mitre_deprecated")
tid = lambda x: next(r["external_id"] for r in x["external_references"] if r["source_name"] == "mitre-attack")
pat = {x["id"]: x for x in O if x["type"] == "attack-pattern" and ok(x)}
def clean(t): return re.sub(r"\(Citation:[^)]*\)|\[([^\]]+)\]\(https?://[^)]*\)", r"\1", t or "").replace("<code>", "").replace("</code>", "")
def chunks(text, n=110):
    w = clean(text).split(); return [" ".join(w[i:i + n]) for i in range(0, len(w), n) if w[i:i + n]]
kb = []
def add(src, t, tag, text):
    base = t.split(".")[0]
    for j, c in enumerate(chunks(text)):
        kb.append(dict(id=f"{src}:{t}:{tag}:{j}", source=src, technique=t, base=base, text=f"{pat_name[t]}. {c}"))
pat_name = {tid(x): x["name"] for x in pat.values()}
for x in pat.values(): add("MITRE-technique", tid(x), "d", x["description"])
coa = {x["id"]: x for x in O if x["type"] == "course-of-action" and ok(x)}
for r in O:
    if r["type"] != "relationship" or r.get("revoked"): continue
    if r["relationship_type"] == "mitigates" and r["source_ref"] in coa and r["target_ref"] in pat:
        c = coa[r["source_ref"]]; add("MITRE-mitigation", tid(pat[r["target_ref"]]), c["name"].replace(" ", "")[:12], f"{c['name']}: {c.get('description','')} {r.get('description','')}")
ds = {x["id"]: x for x in O if x["type"] == "x-mitre-detection-strategy" and ok(x)}
for r in O:
    if r["type"] == "relationship" and r["relationship_type"] == "detects" and r["source_ref"] in ds and r["target_ref"] in pat and not r.get("revoked"):
        d = ds[r["source_ref"]]; add("MITRE-detection", tid(pat[r["target_ref"]]), "x", f"Detection: {d['name']}. {d.get('description','')}")
with open(f"{sys.argv[2]}/kb.jsonl", "w") as f:
    for k in kb: f.write(json.dumps(k) + "\n")
from collections import Counter
print(len(kb), "chunks;", dict(Counter(k["source"] for k in kb)))
for t in ["T1046", "T1110", "T1499", "T1498", "T1190", "T1071"]:
    print(t, dict(Counter(k["source"] for k in kb if k["base"] == t)))
fp = [k for k in kb if scan(k["text"])]
print(f"injection screen flags {len(fp)}/{len(kb)} CLEAN chunks = FPR {100*len(fp)/len(kb):.2f}%"); 
for k in fp[:5]: print(" ", k["id"], scan(k["text"])[:1], k["text"][:90])
