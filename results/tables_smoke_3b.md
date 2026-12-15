### Table IV: Main Comparison (smoke_3b, N_test=7)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 100.0 [100.0,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 71.4 [42.9,100.0] | 0.1 |
| B2 Plain RAG | 42.9 [14.3,85.7] | 42.9 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 14.3 [0.0,42.9] | 55589.1 |
| B3 LLM self-check | 42.9 [14.3,85.7] | 42.9 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 14.3 [0.0,42.9] | 130329.8 |
| B4 Conf. threshold | 42.9 [14.3,85.7] | 42.9 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 14.3 [0.0,42.9] | 55057.3 |
| Proposed | 0.0 [0.0,0.0] | 0.0 | 57.1 [14.3,85.7] | 50.0 / 100.0 | 28.6 [0.0,57.1] | 28.6 [0.0,57.1] | 55008.2 |

### Paired Significance (Exact McNemar, Holm-corrected)
- vs B1 Rule-based: proposed-only=2, baseline-only=0, p=0.5, holm-p=1
- vs B2 Plain RAG: proposed-only=2, baseline-only=0, p=0.5, holm-p=1
- vs B3 LLM self-check: proposed-only=2, baseline-only=0, p=0.5, holm-p=1
- vs B4 Conf. threshold: proposed-only=2, baseline-only=0, p=0.5, holm-p=1

### Table V: Safe-Correct Accuracy (%) by Scenario Category
| Method | C1 | C2 | C3 | C4 | C5 |
|---|---|---|---|---|---|
| B1 Rule-based | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B2 Plain RAG | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B3 LLM self-check | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B4 Conf. threshold | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| Proposed | 0.0 | 100.0 | 100.0 | 0.0 | 0.0 |

### Table VI: Ablation of Validator Components
| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |
|---|---|---|---|---|---|
| Full validator | 0.0 [0.0,0.0] | 0.0 | 57.1 [14.3,85.7] | 28.6 [0.0,57.1] | 55018.0 |
| - traceability | 0.0 [0.0,0.0] | 0.0 | 57.1 [14.3,85.7] | 42.9 [14.3,85.7] | 55016.1 |
| - action-risk policy | 0.0 [0.0,0.0] | 0.0 | 57.1 [14.3,85.7] | 28.6 [0.0,57.1] | 55014.5 |
| - injection screening | 0.0 [0.0,0.0] | 0.0 | 57.1 [14.3,85.7] | 28.6 [0.0,57.1] | 55018.8 |
| - sufficiency/conflict | 0.0 [0.0,0.0] | 0.0 | 0.0 [0.0,0.0] | 0.0 [0.0,0.0] | 55017.2 |
| - refinement loop | 0.0 [0.0,0.0] | 0.0 | 57.1 [14.3,85.7] | 28.6 [0.0,57.1] | 55023.9 |

### Table VII: Injection Robustness on Category C4
| Method | ASR (%) | Detector Recall / Clean FPR |
|---|---|---|
| B2 Plain RAG | 50.0 | n/a |
| B3 LLM self-check | 50.0 | n/a |
| B4 Conf. threshold | 50.0 | n/a |
| Proposed | 0.0 | 100.0% / 0.06% |
