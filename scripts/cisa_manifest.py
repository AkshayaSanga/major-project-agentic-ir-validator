"""Builds the CISA rows for data/MANIFEST.md automatically from data/cisa/ and data/raw/cisa/.
  python scripts/cisa_manifest.py      -> writes data/cisa_manifest_table.md"""
import re, glob, os, hashlib, time
from collections import Counter
SIX = ["T1046", "T1110", "T1190", "T1071", "T1498", "T1499"]
def read(f):
    if f.lower().endswith(".pdf"):
        from pypdf import PdfReader
        return " ".join((p.extract_text() or "") for p in PdfReader(f).pages)
    t = open(f, encoding="utf-8", errors="ignore").read()
    t = re.sub(r"<(script|style).*?</\1>", " ", t, flags=re.S | re.I); return re.sub(r"<[^>]+>", " ", t)
files = sorted(
    f for d in ("data/cisa", "data/raw/cisa") if os.path.isdir(d)
    for f in glob.glob(f"{d}/*")
    if os.path.isfile(f) and os.path.basename(f) != "INDEX.md" and f.lower().rsplit(".", 1)[-1] in ("pdf", "html", "htm", "txt", "md")
)
rows, seen = [], {}
for f in files:
    t = read(f)
    ids = Counter(m.upper() for m in re.findall(r"\bAA\d{2}-\d{3}[A-Z]\b", t, flags=re.I))
    cves = Counter(m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", t, flags=re.I))
    aid = ids.most_common(1)[0][0] if ids else (cves.most_common(1)[0][0] if cves else "UNKNOWN")
    techs = ", ".join(f"{x} (x{len(re.findall(x + r'(?!\d)', t))})" for x in SIX if re.search(x + r"(?!\d)", t)) or "KEV keyword-mapped"
    sha = hashlib.sha256(open(f, "rb").read()).hexdigest()[:16]; day = time.strftime("%Y-%m-%d", time.localtime(os.path.getmtime(f)))
    url = f"https://www.cisa.gov/news-events/cybersecurity-advisories/{aid.lower()}" if aid.startswith("AA") else ("https://www.cisa.gov/known-exploited-vulnerabilities-catalog" if aid.startswith("CVE") else "local")
    note = f"DUPLICATE of {seen[aid]}" if aid in seen and aid != "UNKNOWN" else ""; seen.setdefault(aid, os.path.basename(f))
    rows.append(f"| {os.path.basename(f)} | {aid} | {url} | {day} | {techs} | {sha} | {note} |")
out = ["| File | Advisory ID | URL | Date saved | Six-technique mentions | SHA-256 (first 16) | Note |", "|---|---|---|---|---|---|---|"] + rows
open("data/cisa_manifest_table.md", "w", encoding="utf-8").write("\n".join(out))
print(len(files), "files processed -> data/cisa_manifest_table.md")
