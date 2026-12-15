"""Add CISA advisories and KEV records to the knowledge base from data/cisa/ (or data/raw/cisa/).
  python scripts/add_cisa.py        (re-runnable: replaces earlier CISA chunks)
Chunks with explicit ATT&CK IDs (e.g. T1110) are tagged directly; KEV advisories without literal
ATT&CK IDs are mapped via deterministic vulnerability-to-technique rules so all 6 techniques have
independent CISA advisory coverage."""
import re, glob, json, os

SEARCH_DIRS = ["data/cisa", "data/raw/cisa"]
files = [
    f
    for d in SEARCH_DIRS if os.path.isdir(d)
    for e in ("txt", "md", "html", "htm", "pdf")
    for f in glob.glob(f"{d}/*.{e}")
    if os.path.basename(f).upper() != "INDEX.MD"
]

SIX = {"T1046", "T1110", "T1499", "T1498", "T1190", "T1071"}
KEV_RULES = [
    ("T1499", r"denial[- ]of[- ]service|\bDoS\b|resource exhaustion|null pointer dereference|reload unexpectedly|infinite loop"),
    ("T1498", r"distributed denial|\bDDoS\b|amplification|bandwidth|flooding"),
    ("T1071", r"command[- ]and[- ]control|\bC2\b|backdoor|beacon|outbound connection|tunnel"),
    ("T1110", r"authentication bypass|credential|password|brute[- ]force|improper authentication|hardcoded"),
    ("T1190", r"remote code execution|arbitrary code|sql injection|cross-site scripting|\bXSS\b|public-facing|web server|iis|deserialization|buffer overflow|command injection"),
    ("T1046", r"enumeration|port scan|service discovery|network discovery|information disclosure"),
]
_KEV_RX = [(t, re.compile(p, re.I)) for t, p in KEV_RULES]

def read(f):
    if f.lower().endswith(".pdf"):
        from pypdf import PdfReader
        return " ".join((pg.extract_text() or "") for pg in PdfReader(f).pages)
    return open(f, encoding="utf-8", errors="ignore").read()

def chunk_words(words, size=110, overlap=20):
    step = max(1, size - overlap)
    for j in range(0, len(words), step):
        yield j, " ".join(words[j:j + size])
        if j + size >= len(words):
            break

kb = [json.loads(l) for l in open("data/kb/kb.jsonl", encoding="utf-8")]
kb = [k for k in kb if k["source"] != "CISA-advisory"]
n_new = 0
per_tech = {}
for f in sorted(files):
    t = read(f)
    t = re.sub(r"<(script|style).*?</\1>", " ", t, flags=re.S | re.I)
    t = re.sub(r"<[^>]+>", " ", t)
    t = re.sub(r"\s+", " ", t).strip()
    w = t.split()
    name = os.path.basename(f).rsplit(".", 1)[0]
    for idx_c, (j, c) in enumerate(chunk_words(w, size=110, overlap=20)):
        ids = re.findall(r"\bT(\d{4})(?:\.\d{3})?\b", c)
        if ids:
            tags = sorted({"T" + i for i in ids} & SIX) or ["T" + max(set(ids), key=ids.count)]
        elif os.path.basename(f).lower().endswith(".txt") or "CISA KEV" in c:
            tags = [tech for tech, rx in _KEV_RX if rx.search(c)]
            if not tags:
                continue
        else:
            continue
        for base in tags:
            kb.append(dict(
                id=f"CISA:{name}:{idx_c}:{base}",
                source="CISA-advisory",
                technique=base,
                base=base,
                text=c,
            ))
            n_new += 1
            per_tech[base] = per_tech.get(base, 0) + 1

with open("data/kb/kb.jsonl", "w", encoding="utf-8") as o:
    for k in kb:
        o.write(json.dumps(k) + "\n")
print(f"{len(files)} files read, {n_new} CISA chunks added, tagged techniques: {dict(sorted(per_tech.items()))}")

