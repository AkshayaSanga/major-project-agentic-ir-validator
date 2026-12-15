# Data manifest
| File | Source | Downloaded | MD5 (matches publisher .md5) | SHA-256 | Licence/citation |
|---|---|---|---|---|---|
| GeneratedLabelledFlows.zip (284 MB) | https://cicresearch.ca/CICDataset/CIC-IDS-2017/download.php?file=CIC-IDS-2017%2FCSVs%2FGeneratedLabelledFlows.zip | 2026-12-09 | 5ca3f8f69e3514950681615824149973 | 7bdbef286f8893f31c6db12105fa097fa5c2dcc6733179037a08129d150ea27a | Publicly available for researchers; cite Sharafaldin, Lashkari, Ghorbani, ICISSP 2018 |
| ATT&CK STIX JSON | github.com/mitre-attack/attack-stix-data | 2026-12-09 | - | c562df4f5e26d7294440b4b3413cbcd5d74f7cbdb2602ae8b5a33fa2d9a4fad9 | MITRE ATT&CK terms of use |
| CISA advisories & KEV (88 files in `data/cisa/`) | cisa.gov/news-events/cybersecurity-advisories & KEV JSON feed | 2026-12-10 | see `data/cisa_manifest_table.md` | see `data/cisa_manifest_table.md` | US Gov public domain |
Derived: data/processed/alerts.jsonl, classifier_report.txt (made by scripts/prepare_cicids.py, 2026-12-09); data/kb/kb.jsonl (7,158 chunks), data/kb/kb_embeddings.npz (7,158 x 384 float16 all-MiniLM-L6-v2)
## Facts measured from the real files (put in paper Section V)
- 8 CSVs, 86 columns each; blank rows removed; 3.1M raw flow rows incl. blank/NaN rows.
- Attacker source IP is 172.16.0.1 (the NAT firewall) for most attacks, so naive "block source IP" would cut off the whole victim network. Real attacker 205.174.165.73 is only in the documentation timetable.
- Timestamps have no AM/PM (afternoon shows as 1:00-12:59), so use file order, not timestamps, for chronology.
- Tiny classes: Heartbleed 11 flows, SQL injection 21, Infiltration 36.
- Split: chronological 70/30 per class. Test macro-F1 0.74; Bot F1 0.04 (known hard); web attacks 0.22-0.52.
- 3,770 alerts built (window = 200 consecutive predicted-attack flows per file/class/src/dst); 2,922 have gold label BENIGN = classifier false positives, which is a realistic and useful scenario type.
- attack-stix-data-master.zip (uploaded 2026-12-09), SHA-256 c562df4f5e26d7294440b4b3413cbcd5d74f7cbdb2602ae8b5a33fa2d9a4fad9; used enterprise-attack/enterprise-attack.json (ATT&CK v20.1, 706 active techniques/sub-techniques).
- KB built by scripts/build_kb.py + scripts/add_cisa.py: 7,158 chunks total (1,424 MITRE-technique + 4,735 MITRE-mitigation + 706 MITRE-detection + 293 CISA-advisory from 88 CISA files: 4 HTML advisories, 4 PDF advisories, 80 KEV CVE advisories). Injection screen flagged 4/7,158 clean chunks (FPR 0.056%), none about the six mapped techniques.
- See `data/cisa_manifest_table.md` for per-file SHA-256, URLs, and six-technique mention counts across all 88 CISA files.
## CISA advisories (fill one line per file you save in data/raw/cisa/)
| File | Advisory ID + title | URL | Date downloaded | ATT&CK techniques it mentions |
|---|---|---|---|---|
| aa23-250a.html | AA23-250A Multiple Nation-State Threat Actors Exploit CVE-2022-47966 and CVE-2022-42475 | https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-250a | (date) | T1190, T1071, T1573, T1571 |
