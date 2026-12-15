# Plan to publication (dates are suggestions)
1. Data (wk1): download CIC-IDS2017 TrafficLabelling, ATT&CK STIX, 100+ CISA advisories; write MANIFEST.md.
2. Classifier (wk1-2): run scripts/prepare_cicids.py, fix labels per Engelen et al., time-based split.
3. KB + retrieval (wk2): chunk, embed, ChromaDB; keep chunk ids.
4. Scenarios (wk2-3): 100+ per category is ideal (min 40). Two annotators, Cohen's kappa, resolve disagreements.
5. Experiments (wk3-4): 2-3 open models, temperature 0, fixed seeds; dev split for thresholds, test split untouched.
6. Stats: bootstrap CI + McNemar with Holm correction (add to metrics.py).
7. Paper (wk4-5): fill every [ ] from results/; redraw Fig 1; verify all 16 refs; add AI-assistance disclosure.
8. Release: GitHub + Zenodo DOI (code + scenarios, no raw CIC data). Post arXiv preprint (cs.CR) after guide approves.
9. Submit: pick a workshop/conference (see reply), cover letter, plagiarism check, guide sign-off.
