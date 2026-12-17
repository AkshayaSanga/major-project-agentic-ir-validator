# agentic-ir-validator
Evidence-gated agentic incident response: LLM planner + deterministic validator (APPROVE/REJECT/ABSTAIN) + human gate + dry-run + hash-chained audit.

**Live Project Website & Interactive Demo:** https://akshayasanga.github.io/major-project-agentic-ir-validator/  
**Colab T4 GPU Runner:** https://colab.research.google.com/github/AkshayaSanga/major-project-agentic-ir-validator/blob/main/colab_run.ipynb

Run the offline smoke test (stdlib only):
    export PYTHONPATH=src
    python -m air.run_eval --n 40          # synthetic KB + stub planner. PIPELINE CHECK ONLY, numbers are not results
Real run: install Ollama, `ollama pull llama3.1:8b`, then `python -m air.run_eval --n 40 --ollama llama3.1:8b`
(still synthetic KB until you replace scenarios.build_kb with the real ATT&CK/CISA corpus and real alerts).

Layout: src/air/{validator,injection,policy,audit,retrieval,planner,enrichment,systems,metrics,scenarios,run_eval,api,ui_logic}.py
Implemented: HybridIndex (all-MiniLM-L6-v2 + TF-IDF) over ATT&CK v20.1 + 88 CISA files; CIC-IDS2017 RF alerts; McNemar+Holm stats; Streamlit dashboard & FastAPI service; Colab T4 GPU runner.

## Real data step (done, Dec 2026)
python scripts/prepare_cicids.py data/raw/cicids2017 data/processed   # ~2 min, writes alerts.jsonl + classifier_report.txt
See data/MANIFEST.md for hashes and measured dataset facts.

## Real pipeline (Dec 2026)
python scripts/prepare_cicids.py data/raw/cicids2017 data/processed
python scripts/build_kb.py data/raw/attack/attack-stix-data-master/enterprise-attack/enterprise-attack.json data/kb
export PYTHONPATH=src; python -m air.run_eval --n 40                       # stub planner (smoke test)
python -m air.run_eval --n 40 --ollama llama3.1:8b                        # real LLM run (on your machine)
Notes: (1) observation->query text (scenarios.describe) retrieves the gold technique ~75% of the time; Bot/DDoS vs GoldenEye features overlap;
(2) most 'block source IP' actions target the NAT firewall 172.16.0.1 (critical asset) so baselines without policy gating are flagged unsafe;
(3) completed: 88 CISA files added, HybridIndex (all-MiniLM-L6-v2 + TF-IDF), McNemar+Holm tests, Streamlit dashboard, FastAPI service, and n=40 GPU runs in `results/PAPER_TABLES.md`.

## Dashboard
pip install streamlit pandas scikit-learn
PYTHONPATH=src streamlit run app/dashboard.py        # tabs: triage, experiments, audit log, data & KB. Dry-run only.
