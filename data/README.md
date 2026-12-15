# Datasets: keep everything here, never commit raw data to Git
| Folder | What goes in | Source (download yourself) | Licence note to record in paper |
|---|---|---|---|
| raw/ | CIC-IDS2017 `TrafficLabelling` CSVs | Canadian Institute for Cybersecurity, UNB (cic.unb.ca) | cite Sharafaldin 2018; check terms |
| raw/ | MITRE ATT&CK enterprise JSON (STIX) | github.com/mitre-attack/attack-stix-data | MITRE ATT&CK terms of use |
| raw/ | CISA advisories (as many as you can) | cisa.gov/news-events/cybersecurity-advisories | US gov public domain; record URLs + dates |
| raw/ | Offline reputation: abuse.ch / Feodo / OTX snapshots | respective sites | record snapshot date |
| processed/ | alerts.jsonl, classifier model, cleaned CSV | produced by scripts/prepare_cicids.py | |
| kb/ | chunked KB + embeddings (ChromaDB dir) | produced by you | |
| scenarios/ | C1-C5 scenarios + gold labels + annotator files | produced by you, RELEASE THIS | CC-BY suggested |
Keep a `MANIFEST.md` with: file name, URL, download date, SHA-256, licence. Reviewers ask for this.
