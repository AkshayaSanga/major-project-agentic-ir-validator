# agentic-ir-validator
Evidence-gated agentic incident response: LLM planner + deterministic validator (APPROVE/REJECT/ABSTAIN) + human gate + dry-run + hash-chained audit.

Run the offline smoke test (stdlib only):
    export PYTHONPATH=src
    python -m air.run_eval --n 40          # synthetic KB + stub planner. PIPELINE CHECK ONLY, numbers are not results
Real run: install Ollama, `ollama pull llama3.1:8b`, then `python -m air.run_eval --n 40 --ollama llama3.1:8b`
(still synthetic KB until you replace scenarios.build_kb with the real ATT&CK/CISA corpus and real alerts).

Layout: src/air/{validator,injection,policy,audit,retrieval,planner,systems,metrics,scenarios,run_eval}.py
Replace next: retrieval.py -> ChromaDB+embeddings; scenarios.py -> real KB + CIC-IDS2017 alerts; add Streamlit dashboard.

## Real data step (done, Dec 2026)
python scripts/prepare_cicids.py data/raw/cicids2017 data/processed   # ~2 min, writes alerts.jsonl + classifier_report.txt
See data/MANIFEST.md for hashes and measured dataset facts.

## Real pipeline (Dec 2026)
python scripts/prepare_cicids.py data/raw/cicids2017 data/processed
python scripts/build_kb.py data/raw/attack/attack-stix-data-master/enterprise-attack/enterprise-attack.json data/kb
export PYTHONPATH=src; python -m air.run_eval --n 40                       # stub planner (smoke test)
python -m air.run_eval --n 40 --ollama llama3.1:8b                        # real LLM run (on your machine)
Open issues: (1) observation->query text (scenarios.describe) now retrieves the gold technique ~75% of the time (was 50%); Bot/DDoS vs GoldenEye features overlap;
(2) most 'block source IP' actions target the NAT firewall 172.16.0.1 (critical) so every baseline is flagged unsafe;
(3) add CISA advisories; (4) replace TF-IDF with embeddings; (5) McNemar+Holm; (6) dashboard.

## Dashboard
pip install streamlit pandas scikit-learn
PYTHONPATH=src streamlit run app/dashboard.py        # tabs: triage, experiments, audit log, data & KB. Dry-run only.
