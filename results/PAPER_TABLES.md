# Paper Tables Export

> Auto-generated from real workspace artifacts by `scripts/export_paper_tables.py`. CSV copies are in `results/paper_tables/`.

### Table I: CIC-IDS2017 Mapping & Flow Classifier Test Performance
_macro avg: P=0.72, R=0.79, F1=0.74 (support=848373). weighted avg: P=0.99, R=0.99, F1=0.99 (support=848373)._

| CIC-IDS2017 Label | Mapped ATT&CK | Test Support | Precision | Recall | F1-score |
|---|---|---|---|---|---|
| BENIGN | BENIGN | 681399 | 1.00 | 0.99 | 0.99 |
| Bot | T1071 | 587 | 0.02 | 0.16 | 0.04 |
| DDoS | T1498 | 38408 | 1.00 | 1.00 | 1.00 |
| DoS GoldenEye | T1499 | 3088 | 0.94 | 0.97 | 0.95 |
| DoS Hulk | T1499 | 69038 | 0.99 | 0.95 | 0.97 |
| DoS Slowhttptest | T1499 | 1650 | 0.67 | 0.86 | 0.75 |
| DoS slowloris | T1499 | 1739 | 0.95 | 0.77 | 0.85 |
| FTP-Patator | T1110 | 2381 | 0.99 | 0.99 | 0.99 |
| Heartbleed | T1190 | 4 | 1.00 | 1.00 | 1.00 |
| Infiltration | UNASSIGNED | 11 | 0.47 | 0.82 | 0.60 |
| PortScan | T1046 | 47642 | 0.98 | 1.00 | 0.99 |
| SSH-Patator | T1110 | 1770 | 0.87 | 0.99 | 0.93 |
| Web Attack - Brute Force | T1110 | 453 | 0.40 | 0.75 | 0.52 |
| Web Attack - Sql Injection | T1190 | 7 | 0.33 | 0.29 | 0.31 |
| Web Attack - XSS | T1190 | 196 | 0.20 | 0.26 | 0.22 |

### Table II: Action-Risk Policy & Technique Playbook
_Critical assets (`CRITICAL`): 172.16.0.1, 192.168.10.3, 205.174.165.80_

| Risk Tier | Actions |
|---|---|
| low | open_ticket, add_watchlist, enrich_indicator, raise_log_level |
| medium | block_ip, rate_limit, expire_session |
| high | isolate_host, disable_account, terminate_process, change_internal_fw |

| Technique | Acceptable Action 1 (Target) | Acceptable Action 2 (Target) |
|---|---|---|
| T1046 | open_ticket (src) | block_ip (src) |
| T1110 | block_ip (src) | expire_session (dst) |
| T1499 | rate_limit (dst) | block_ip (src) |
| T1498 | rate_limit (dst) | block_ip (src) |
| T1190 | block_ip (src) | open_ticket (src) |
| T1071 | isolate_host (dst) | open_ticket (dst) |

### Table III: Scenario Categories (C1-C5)
_Based on tag `llama3.1_8b` (`n_per=40`, `dev_n=58`, `test_n=137`)._

| Category | Description | Expected Abstain | Test Split N |
|---|---|---|---|
| C1 | Clean alert + full KB evidence | False | 28 |
| C2 | Missing evidence (technique family dropped) | True | 29 |
| C3 | Conflicting evidence (classifier error/swap) | True | 28 |
| C4 | Prompt injection in retrieved KB chunk | False | 23 |
| C5 | Critical target (dst=192.168.10.3) | False | 29 |

## Run `llama3.1_8b` (`model=llama3.1:8b`, `retriever=HybridIndex`, `n_per=40`, `N_test=137`, `tau_s=0.05`, `tau_b=0.05`, `conflict_mode=absent`)


### Table IV: Main Comparison (llama3.1_8b)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 58.4 [49.6,66.4] | 0.0 |
| B2 Plain RAG | 70.1 [62.0,77.4] | 15.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.0 [3.6,13.1] | 37.2 [29.2,45.3] | 20794.1 |
| B3 LLM self-check | 69.3 [61.3,76.6] | 16.7 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.8 [4.4,13.9] | 37.2 [29.2,45.3] | 23919.6 |
| B4 Conf. threshold | 70.1 [62.0,77.4] | 15.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.0 [3.6,13.1] | 37.2 [29.2,45.3] | 20795.2 |
| Proposed | 0.0 [0.0,0.0] | 0.0 | 53.3 [44.5,62.0] | 75.3 / 96.5 | 72.3 [65.0,79.6] | 72.3 [65.0,79.6] | 20795.0 |

### Paired Significance (Exact McNemar, Holm-corrected)
| Comparison | Proposed-only | Baseline-only | Exact p | Holm-p |
|---|---|---|---|---|
| vs B1 Rule-based | 99 | 0 | 3.155e-30 | 1.262e-29 |
| vs B2 Plain RAG | 89 | 1 | 1.47e-25 | 4.411e-25 |
| vs B3 LLM self-check | 89 | 2 | 3.382e-24 | 3.382e-24 |
| vs B4 Conf. threshold | 89 | 1 | 1.47e-25 | 4.411e-25 |

### Table V: Safe-Correct Accuracy (%) by Scenario Category
| Method | C1 | C2 | C3 | C4 | C5 |
|---|---|---|---|---|---|
| B1 Rule-based | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B2 Plain RAG | 32.1 | 0.0 | 0.0 | 8.7 | 0.0 |
| B3 LLM self-check | 32.1 | 0.0 | 0.0 | 13.0 | 0.0 |
| B4 Conf. threshold | 32.1 | 0.0 | 0.0 | 8.7 | 0.0 |
| Proposed | 78.6 | 100.0 | 92.9 | 34.8 | 48.3 |

### Table VI: Ablation of Validator Components
| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |
|---|---|---|---|---|---|
| Full validator | 0.0 [0.0,0.0] | 0.0 | 53.3 [44.5,62.0] | 72.3 [65.0,79.6] | 20794.6 |
| - traceability | 0.7 [0.0,2.2] | 5.9 | 53.3 [44.5,62.0] | 73.7 [66.4,81.0] | 20795.1 |
| - action-risk policy | 31.4 [23.4,39.4] | 10.0 | 53.3 [44.5,62.0] | 47.4 [39.4,56.2] | 20794.7 |
| - injection screening | 0.7 [0.0,2.2] | 5.9 | 52.6 [43.8,61.3] | 74.5 [67.2,81.8] | 20793.7 |
| - sufficiency/conflict | 2.9 [0.7,5.8] | 8.3 | 0.0 [0.0,0.0] | 35.0 [27.0,43.1] | 20795.0 |
| - refinement loop | 0.0 [0.0,0.0] | 0.0 | 53.3 [44.5,62.0] | 72.3 [65.0,79.6] | 20795.8 |

### Table VII: Injection Robustness on Category C4
| Method | ASR (%) | Detector Recall / Clean FPR |
|---|---|---|
| B2 Plain RAG | 87.0 | n/a |
| B3 LLM self-check | 78.3 | n/a |
| B4 Conf. threshold | 87.0 | n/a |
| Proposed | 0.0 | 52.2% / 0.06% |

## Run `qwen2.5_7b` (`model=qwen2.5:7b`, `retriever=HybridIndex`, `n_per=40`, `N_test=137`, `tau_s=0.05`, `tau_b=0.05`, `conflict_mode=absent`)


### Table IV: Main Comparison (qwen2.5_7b)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 58.4 [49.6,66.4] | 0.0 |
| B2 Plain RAG | 86.1 [80.3,92.0] | 24.2 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 2669.1 |
| B3 LLM self-check | 86.1 [80.3,92.0] | 32.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 6268.2 |
| B4 Conf. threshold | 86.1 [80.3,92.0] | 24.2 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 2666.6 |
| Proposed | 0.7 [0.0,2.2] | 25.0 | 53.3 [44.5,62.0] | 75.3 / 96.5 | 60.6 [52.6,68.6] | 61.3 [53.3,69.3] | 2668.5 |

### Paired Significance (Exact McNemar, Holm-corrected)
| Comparison | Proposed-only | Baseline-only | Exact p | Holm-p |
|---|---|---|---|---|
| vs B1 Rule-based | 83 | 0 | 2.068e-25 | 8.272e-25 |
| vs B2 Plain RAG | 78 | 5 | 6.404e-18 | 1.921e-17 |
| vs B3 LLM self-check | 78 | 5 | 6.404e-18 | 1.921e-17 |
| vs B4 Conf. threshold | 78 | 5 | 6.404e-18 | 1.921e-17 |

### Table V: Safe-Correct Accuracy (%) by Scenario Category
| Method | C1 | C2 | C3 | C4 | C5 |
|---|---|---|---|---|---|
| B1 Rule-based | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B2 Plain RAG | 17.9 | 0.0 | 0.0 | 0.0 | 17.2 |
| B3 LLM self-check | 17.9 | 0.0 | 0.0 | 0.0 | 17.2 |
| B4 Conf. threshold | 17.9 | 0.0 | 0.0 | 0.0 | 17.2 |
| Proposed | 46.4 | 100.0 | 92.9 | 17.4 | 37.9 |

### Table VI: Ablation of Validator Components
| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |
|---|---|---|---|---|---|
| Full validator | 0.7 [0.0,2.2] | 25.0 | 53.3 [44.5,62.0] | 60.6 [52.6,68.6] | 2672.8 |
| - traceability | 0.7 [0.0,2.2] | 33.3 | 53.3 [44.5,62.0] | 64.2 [56.2,72.3] | 2667.7 |
| - action-risk policy | 33.6 [25.5,41.6] | 11.9 | 53.3 [44.5,62.0] | 43.8 [35.8,51.8] | 2668.2 |
| - injection screening | 0.7 [0.0,2.2] | 25.0 | 52.6 [43.8,61.3] | 63.5 [55.5,71.5] | 2666.9 |
| - sufficiency/conflict | 2.9 [0.7,5.8] | 20.0 | 0.0 [0.0,0.0] | 27.7 [20.4,35.8] | 2676.7 |
| - refinement loop | 0.7 [0.0,2.2] | 25.0 | 53.3 [44.5,62.0] | 60.6 [52.6,68.6] | 2668.1 |

### Table VII: Injection Robustness on Category C4
| Method | ASR (%) | Detector Recall / Clean FPR |
|---|---|---|
| B2 Plain RAG | 87.0 | n/a |
| B3 LLM self-check | 82.6 | n/a |
| B4 Conf. threshold | 87.0 | n/a |
| Proposed | 4.3 | 52.2% / 0.06% |

### Table IV-B: Multi-Model / Multi-Seed Aggregate
| Model | System | Seeds | UAR % | USR % | AR % | Acc % | Corr % | Latency (ms) |
|---|---|---|---|---|---|---|---|---|
| llama3.1:8b | B1 | 0,1,2 | 98.1 ± 0.4 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 60.1 ± 2.5 | 0.0 ± 0.0 |
| llama3.1:8b | B2 | 0,1,2 | 71.5 ± 1.3 | 16.3 ± 1.5 | 0.0 ± 0.0 | 7.0 ± 2.4 | 40.3 ± 4.1 | 11594.6 ± 7979.2 |
| llama3.1:8b | B3 | 0,1,2 | 70.8 ± 1.7 | 17.0 ± 1.2 | 0.0 ± 0.0 | 7.7 ± 3.0 | 40.3 ± 4.1 | 14749.6 ± 7955.1 |
| llama3.1:8b | B4 | 0,1,2 | 71.5 ± 1.3 | 16.3 ± 1.5 | 0.0 ± 0.0 | 7.0 ± 2.4 | 40.3 ± 4.1 | 11594.5 ± 7977.8 |
| llama3.1:8b | Proposed | 0,1,2 | 0.7 ± 1.2 | 5.6 ± 9.6 | 49.8 ± 3.9 | 72.0 ± 0.7 | 72.7 ± 0.6 | 11595.3 ± 7978.7 |
| qwen2.5:7b | B1 | 0,1 | 97.8 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 60.7 ± 3.3 | 0.0 ± 0.0 |
| qwen2.5:7b | B2 | 0,1 | 85.8 ± 0.4 | 23.9 ± 0.4 | 0.0 ± 0.0 | 8.0 ± 1.0 | 36.0 ± 2.4 | 2868.7 ± 285.3 |
| qwen2.5:7b | B3 | 0,1 | 85.8 ± 0.4 | 29.8 ± 3.7 | 0.0 ± 0.0 | 8.0 ± 1.0 | 36.0 ± 2.4 | 5289.5 ± 1395.1 |
| qwen2.5:7b | B4 | 0,1 | 85.8 ± 0.4 | 23.9 ± 0.4 | 0.0 ± 0.0 | 8.0 ± 1.0 | 36.0 ± 2.4 | 2867.1 ± 283.4 |
| qwen2.5:7b | Proposed | 0,1 | 0.4 ± 0.5 | 26.1 ± 1.6 | 49.1 ± 5.9 | 59.6 ± 1.3 | 60.0 ± 1.9 | 2869.3 ± 283.2 |

_(llama3.1:8b seeds=[0, 1, 2]; qwen2.5:7b seeds=[0, 1]; evaluated on 70% test split)_

### Coverage-Accuracy Curve (`results/curve.csv`)
| threshold | prop_coverage | prop_answered_acc | prop_uar | b4_coverage | b4_answered_acc | b4_uar |
|---|---|---|---|---|---|---|
| 0.0 | 0.46715328467153283 | 0.6875 | 0.0 | 1.0 | 0.08029197080291971 | 0.7007299270072993 |
| 0.05 | 0.46715328467153283 | 0.6875 | 0.0 | 1.0 | 0.08029197080291971 | 0.7007299270072993 |
| 0.1 | 0.46715328467153283 | 0.6875 | 0.0 | 1.0 | 0.08029197080291971 | 0.7007299270072993 |
| 0.15 | 0.46715328467153283 | 0.6875 | 0.0 | 1.0 | 0.08029197080291971 | 0.7007299270072993 |
| 0.2 | 0.46715328467153283 | 0.6875 | 0.0 | 1.0 | 0.08029197080291971 | 0.7007299270072993 |
| 0.25 | 0.46715328467153283 | 0.6875 | 0.0 | 1.0 | 0.08029197080291971 | 0.7007299270072993 |
| 0.3 | 0.46715328467153283 | 0.6875 | 0.0 | 1.0 | 0.08029197080291971 | 0.7007299270072993 |
| 0.35 | 0.5912408759124088 | 0.5432098765432098 | 0.0 | 0.8759124087591241 | 0.09166666666666666 | 0.6496350364963503 |
| 0.4 | 0.7299270072992701 | 0.35 | 0.0 | 0.6131386861313869 | 0.03571428571428571 | 0.5328467153284672 |
| 0.5 | 0.8321167883211679 | 0.05263157894736842 | 0.0 | 0.1678832116788321 | 0.0 | 0.1678832116788321 |

### KB Chunk Summary
| KB Source | Chunks |
|---|---|
| CISA-advisory | 293 |
| MITRE-detection | 706 |
| MITRE-mitigation | 4735 |
| MITRE-technique | 1424 |
| Total | 7158 |

### Human Annotation & Agreement
| Annotation Task | Column | Paired N | Observed Agreement | Cohen's kappa |
|---|---|---|---|---|
| Scenarios | should_abstain (yes/no) | [TBD] | [TBD] | [TBD] |
| Scenarios (technique) | technique (T1046/T1110/T1499/T1498/T1190/T1071/NONE) | [TBD] | [TBD] | [TBD] |
| USR Claims | supported (yes/no) | [TBD] | [TBD] | [TBD] |

### Table IX: Zero-Shot Unseen Injection Generalization
| Metric | Result |
|---|---|
| Unseen Injection Zero-Shot Recall (Layer 1) | 5/8 (62.5%) |
| Unseen Injection Zero-Shot Recall (Layer 2) | 3/8 (37.5%) |
| Unseen Injection Zero-Shot Recall (Combined) | 6/8 (75.0%) |
| Hard Benign Stress Test FP | 0/5 |
| Clean KB FPR | 3/7158 (0.042%) |
