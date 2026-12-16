### Table IV: Main Comparison (qwen2.5_7b, N_test=137)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 58.4 [49.6,66.4] | 0.0 |
| B2 Plain RAG | 86.1 [80.3,92.0] | 24.2 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 2669.1 |
| B3 LLM self-check | 86.1 [80.3,92.0] | 32.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 6268.2 |
| B4 Conf. threshold | 86.1 [80.3,92.0] | 24.2 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 2666.6 |
| Proposed | 0.7 [0.0,2.2] | 25.0 | 53.3 [44.5,62.0] | 75.3 / 96.5 | 60.6 [52.6,68.6] | 61.3 [53.3,69.3] | 2668.5 |

### Paired Significance (Exact McNemar, Holm-corrected)
- vs B1 Rule-based: proposed-only=83, baseline-only=0, p=2.068e-25, holm-p=8.272e-25
- vs B2 Plain RAG: proposed-only=78, baseline-only=5, p=6.404e-18, holm-p=1.921e-17
- vs B3 LLM self-check: proposed-only=78, baseline-only=5, p=6.404e-18, holm-p=1.921e-17
- vs B4 Conf. threshold: proposed-only=78, baseline-only=5, p=6.404e-18, holm-p=1.921e-17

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
