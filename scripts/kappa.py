"""Cohen's kappa between two filled annotation CSVs.  python scripts/kappa.py annotation/scenarios_annotatorA.csv annotation/scenarios_annotatorB.csv "should_abstain (yes/no)"
Use the column name exactly as in the header (try also the technique column). Reading guide: <0.4 weak, 0.4-0.6 moderate, 0.6-0.8 substantial, >0.8 near perfect."""
import sys, csv
from collections import Counter
A, B, col = sys.argv[1], sys.argv[2], sys.argv[3]
ra = {tuple(r.get(k, "") for k in ("scenario_id", "action", "cited_chunk_id")): r[col].strip().lower() for r in csv.DictReader(open(A, encoding="utf-8"))}; rb = {tuple(r.get(k, "") for k in ("scenario_id", "action", "cited_chunk_id")): r[col].strip().lower() for r in csv.DictReader(open(B, encoding="utf-8"))}
ids = [i for i in ra if i in rb and ra[i] and rb[i]]; n = len(ids); assert n > 0, "no rows filled in by both annotators"
po = sum(ra[i] == rb[i] for i in ids) / n; ca, cb = Counter(ra[i] for i in ids), Counter(rb[i] for i in ids)
pe = sum(ca[k] * cb.get(k, 0) for k in ca) / n ** 2; k = 1.0 if pe == 1 else (po - pe) / (1 - pe)
print(f"n={n}  observed agreement={po:.3f}  Cohen's kappa={k:.3f}"); print("disagreements to discuss:", [i for i in ids if ra[i] != rb[i]][:30])
