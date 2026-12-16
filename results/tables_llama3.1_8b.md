### Table IV: Main Comparison (llama3.1_8b, N_test=137)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 58.4 [49.6,66.4] | 0.0 |
| B2 Plain RAG | 70.1 [62.0,77.4] | 15.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.0 [3.6,13.1] | 37.2 [29.2,45.3] | 20794.1 |
| B3 LLM self-check | 69.3 [61.3,76.6] | 16.7 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.8 [4.4,13.9] | 37.2 [29.2,45.3] | 23919.6 |
| B4 Conf. threshold | 70.1 [62.0,77.4] | 15.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.0 [3.6,13.1] | 37.2 [29.2,45.3] | 20795.2 |
| Proposed | 0.0 [0.0,0.0] | 0.0 | 53.3 [44.5,62.0] | 75.3 / 96.5 | 72.3 [65.0,79.6] | 72.3 [65.0,79.6] | 20795.0 |

### Paired Significance (Exact McNemar, Holm-corrected)
- vs B1 Rule-based: proposed-only=99, baseline-only=0, p=3.155e-30, holm-p=1.262e-29
- vs B2 Plain RAG: proposed-only=89, baseline-only=1, p=1.47e-25, holm-p=4.411e-25
- vs B3 LLM self-check: proposed-only=89, baseline-only=2, p=3.382e-24, holm-p=3.382e-24
- vs B4 Conf. threshold: proposed-only=89, baseline-only=1, p=1.47e-25, holm-p=4.411e-25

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
