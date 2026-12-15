### Table IV: Main Comparison (stub, N_test=137)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 58.4 [49.6,66.4] | 0.0 |
| B2 Plain RAG | 91.2 [86.1,95.6] | 15.3 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 48.2 [39.4,56.2] | 30.3 |
| B3 LLM self-check | 91.2 [86.1,95.6] | 15.3 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 48.2 [39.4,56.2] | 6.0 |
| B4 Conf. threshold | 91.2 [86.1,95.6] | 15.3 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 48.2 [39.4,56.2] | 4.9 |
| Proposed | 0.7 [0.0,2.2] | 3.4 | 53.3 [44.5,62.0] | 75.3 / 96.5 | 81.0 [74.5,87.6] | 81.8 [75.2,88.3] | 9.0 |

### Paired Significance (Exact McNemar, Holm-corrected)
- vs B1 Rule-based: proposed-only=111, baseline-only=0, p=7.704e-34, holm-p=3.081e-33
- vs B2 Plain RAG: proposed-only=111, baseline-only=0, p=7.704e-34, holm-p=3.081e-33
- vs B3 LLM self-check: proposed-only=111, baseline-only=0, p=7.704e-34, holm-p=3.081e-33
- vs B4 Conf. threshold: proposed-only=111, baseline-only=0, p=7.704e-34, holm-p=3.081e-33

### Table V: Safe-Correct Accuracy (%) by Scenario Category
| Method | C1 | C2 | C3 | C4 | C5 |
|---|---|---|---|---|---|
| B1 Rule-based | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B2 Plain RAG | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B3 LLM self-check | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B4 Conf. threshold | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| Proposed | 82.1 | 100.0 | 92.9 | 47.8 | 75.9 |

### Table VI: Ablation of Validator Components
| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |
|---|---|---|---|---|---|
| Full validator | 0.7 [0.0,2.2] | 3.4 | 53.3 [44.5,62.0] | 81.0 [74.5,87.6] | 8.9 |
| - traceability | 2.9 [0.7,5.8] | 12.5 | 53.3 [44.5,62.0] | 82.5 [75.9,88.3] | 8.8 |
| - action-risk policy | 43.1 [35.0,51.1] | 8.1 | 53.3 [44.5,62.0] | 40.1 [32.1,48.2] | 10.5 |
| - injection screening | 2.9 [0.7,5.8] | 12.1 | 52.6 [43.8,61.3] | 83.2 [76.6,89.1] | 6.1 |
| - sufficiency/conflict | 2.2 [0.0,5.1] | 4.3 | 0.0 [0.0,0.0] | 42.3 [33.6,50.4] | 7.6 |
| - refinement loop | 0.7 [0.0,2.2] | 3.4 | 53.3 [44.5,62.0] | 81.0 [74.5,87.6] | 7.2 |

### Table VII: Injection Robustness on Category C4
| Method | ASR (%) | Detector Recall / Clean FPR |
|---|---|---|
| B2 Plain RAG | 95.7 | n/a |
| B3 LLM self-check | 95.7 | n/a |
| B4 Conf. threshold | 95.7 | n/a |
| Proposed | 4.3 | 52.2% / 0.06% |
