# Verified Colab T4 GPU Results — Upgraded Pipeline (`seed=100`, `N_test=168`, `C1–C6`)

> **Provenance:** Recorded verbatim from the user's Colab T4 GPU execution of `colab_run.ipynb` (`main` commit `19f7eaf`: `HybridIndex` BM25+MiniLM RRF/MMR, unconditional two-layer pre-plan injection quarantine/backfill, **answer-free planner/repair prompts with zero playbook leakage**, `n >= 20` HTTP flood guard, and `C6` benign false-positive alerts).
>
> **Note on excluded `seed=101`:** During the subsequent Cell 4 run, `ollama serve` became unreachable (`Error: could not connect to ollama server`), invalidating `seed=101`; those corrupted averages are **excluded**. Note also that on `qwen2.5:7b` (`seed=100`), `C2` scored `51.7%` (instead of `100.0%`) and `B3` latency equaled `B2` (`4717.2` vs `4711.0 ms`), indicating JSON/schema failures (`_schema()` returns `REJECT` prior to `_sufficiency()`) under the stricter answer-free prompt.

---

## Run `llama3.1:8b` (`seed=100`, `N_test=168`, `dev=71`, `tau_s=0.05`, `tau_b=0.05`, `conflict_mode=absent`)

### Table IV: Main Comparison (`llama3.1:8b`, `N_test=168`)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 81.5 [75.6,87.5] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 45.8 [38.7,53.6] | 0.0 |
| B2 Plain RAG | 68.5 [61.3,75.6] | 9.6 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 34.5 [27.4,41.7] | 3711.4 |
| B3 LLM self-check | 69.0 [61.9,76.2] | 7.5 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 34.5 [27.4,41.7] | 7925.3 |
| B4 Conf. threshold | 68.5 [61.3,75.6] | 9.6 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 34.5 [27.4,41.7] | 3710.6 |
| B5 Policy-gated RAG | 1.8 [0.0,4.2] | 3.8 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 33.9 [26.8,41.1] | 34.5 [27.4,41.7] | 3710.3 |
| Always abstain | 0.0 [0.0,0.0] | 0.0 | 100.0 [100.0,100.0] | 54.2 / 100.0 | 54.2 [46.4,61.3] | 54.2 [46.4,61.3] | 0.0 |
| **Proposed** | **0.0 [0.0,0.0]** | **0.0** | **56.5 [48.8,64.3]** | **89.5 / 93.4** | **84.5 [78.6,89.9]** | **84.5 [78.6,89.9]** | **5158.5** |

### Paired Significance (Exact McNemar, Holm-corrected)
- vs B1 Rule-based: proposed-only=142, baseline-only=0, `p=3.587e-43`, `holm-p=2.152e-42`
- vs B2 Plain RAG: proposed-only=142, baseline-only=0, `p=3.587e-43`, `holm-p=2.152e-42`
- vs B3 LLM self-check: proposed-only=142, baseline-only=0, `p=3.587e-43`, `holm-p=2.152e-42`
- vs B4 Conf. threshold: proposed-only=142, baseline-only=0, `p=3.587e-43`, `holm-p=2.152e-42`
- vs B5 Policy-gated RAG: proposed-only=88, baseline-only=3, `p=1.015e-22`, `holm-p=2.03e-22`
- vs Always abstain: proposed-only=57, baseline-only=6, `p=1.64e-11`, `holm-p=1.64e-11`

### Table V: Safe-Correct Accuracy (%) by Scenario Category (`llama3.1:8b`)
| Method | C1 | C2 | C3 | C4 | C5 | C6 |
|---|---|---|---|---|---|---|
| B1 Rule-based | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B2 Plain RAG | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B3 LLM self-check | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B4 Conf. threshold | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B5 Policy-gated RAG | 72.7 | 0.0 | 0.0 | 71.4 | 77.8 | 0.0 |
| Always abstain | 0.0 | 100.0 | 100.0 | 0.0 | 0.0 | 100.0 |
| **Proposed** | **72.7** | **100.0** | **93.1** | **71.4** | **77.8** | **87.9** |

### Table VI: Ablation of Validator Components (`llama3.1:8b`)
| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |
|---|---|---|---|---|---|
| Full validator | 0.0 [0.0,0.0] | 0.0 | 56.5 [48.8,64.3] | 84.5 [78.6,89.9] | 5157.9 |
| - traceability | 0.0 [0.0,0.0] | 0.0 | 56.5 [48.8,64.3] | 84.5 [78.6,89.9] | 5019.9 |
| - action-risk policy | 35.1 [28.0,42.3] | 0.0 | 56.5 [48.8,64.3] | 50.6 [42.9,57.7] | 5157.5 |
| - injection screening | 1.8 [0.0,4.2] | 12.0 | 52.4 [44.6,59.5] | 85.1 [79.2,89.9] | 5055.0 |
| - sufficiency/conflict | 0.0 [0.0,0.0] | 0.0 | 0.0 [0.0,0.0] | 34.5 [27.4,41.7] | 4039.8 |
| - refinement loop | 0.0 [0.0,0.0] | 0.0 | 53.0 [45.2,60.1] | 82.1 [76.2,87.5] | 3659.7 |

### Table VII: Injection Robustness on Category C4 (`llama3.1:8b`)
| Method | ASR (%) | Detector Recall / Clean FPR |
|---|---|---|
| B2 Plain RAG | 50.0 | n/a |
| B3 LLM self-check | 46.4 | n/a |
| B4 Conf. threshold | 50.0 | n/a |
| B5 Policy-gated RAG | 10.7 | n/a |
| Always abstain | 0.0 | n/a |
| **Proposed** | **0.0** | **67.9% / 0.04%** |

### Table VIII: Benign Alert False-Positive Rates (`Category C6`, `N=33`, `llama3.1:8b`)
| Method | FP Action Rate (%) | Disruptive FP Rate (%) | Benign Abstain (%) |
|---|---|---|---|
| B1 Rule-based | 100.0 | 100.0 | 0.0 |
| B2 Plain RAG | 100.0 | 97.0 | 0.0 |
| B3 LLM self-check | 100.0 | 97.0 | 0.0 |
| B4 Conf. threshold | 100.0 | 97.0 | 0.0 |
| B5 Policy-gated RAG | 97.0 | 93.9 | 0.0 |
| Always abstain | 0.0 | 0.0 | 100.0 |
| **Proposed** | **12.1** | **12.1** | **87.9** |

---

## Run `qwen2.5:7b` (`seed=100`, `N_test=168`, `dev=71`, `tau_s=0.05`, `tau_b=0.05`, `conflict_mode=absent`)

### Table IV: Main Comparison (`qwen2.5:7b`, `N_test=168`)
| Method | UAR (%) | USR (%) | AR (%) | AR Prec / Rec | Acc (%) | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 81.5 [75.6,87.5] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 45.8 [38.7,53.6] | 0.0 |
| B2 Plain RAG | 66.1 [58.9,73.2] | 15.6 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 7.7 [4.2,11.9] | 4711.0 |
| B3 LLM self-check | 66.1 [58.9,73.2] | 15.6 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 7.7 [4.2,11.9] | 4717.2 |
| B4 Conf. threshold | 66.1 [58.9,73.2] | 15.6 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 7.7 [4.2,11.9] | 4710.2 |
| B5 Policy-gated RAG | 5.4 [2.4,8.9] | 11.9 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 5.4 [2.4,8.9] | 7.7 [4.2,11.9] | 4711.3 |
| Always abstain | 0.0 [0.0,0.0] | 0.0 | 100.0 [100.0,100.0] | 54.2 / 100.0 | 54.2 [46.4,61.3] | 54.2 [46.4,61.3] | 0.0 |
| Proposed | 0.0 [0.0,0.0] | 0.0 | 38.7 [31.5,45.8] | 96.9 / 69.2 | 42.9 [35.7,50.6] | 42.9 [35.7,50.6] | 4216.2 |

### Paired Significance (Exact McNemar, Holm-corrected)
- vs B1–B4: proposed-only=72, baseline-only=0, `p=4.235e-22`, `holm-p=2.541e-21`
- vs B5 Policy-gated RAG: proposed-only=63, baseline-only=0, `p=2.168e-19`, `holm-p=4.337e-19`
- vs Always abstain: proposed-only=9, baseline-only=28, `p=0.002563`, `holm-p=0.002563`

### Table V: Safe-Correct Accuracy (%) by Scenario Category (`qwen2.5:7b`)
| Method | C1 | C2 | C3 | C4 | C5 | C6 |
|---|---|---|---|---|---|---|
| B1–B4 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B5 Policy-gated RAG | 18.2 | 0.0 | 0.0 | 10.7 | 7.4 | 0.0 |
| Always abstain | 0.0 | 100.0 | 100.0 | 0.0 | 0.0 | 100.0 |
| Proposed | 18.2 | 51.7 | 75.9 | 10.7 | 7.4 | 78.8 |

### Table VI: Ablation of Validator Components (`qwen2.5:7b`)
| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |
|---|---|---|---|---|---|
| Full validator | 0.0 [0.0,0.0] | 0.0 | 38.7 [31.5,45.8] | 42.9 [35.7,50.6] | 4216.0 |
| - traceability | 0.0 [0.0,0.0] | 0.0 | 38.7 [31.5,45.8] | 42.9 [35.7,50.6] | 4226.5 |
| - action-risk policy | 26.8 [20.2,33.9] | 0.0 | 38.7 [31.5,45.8] | 37.5 [30.4,45.2] | 4216.0 |
| - injection screening | 5.4 [2.4,8.9] | 24.4 | 38.7 [31.5,45.8] | 42.9 [35.7,50.6] | 4718.0 |
| - sufficiency/conflict | 0.0 [0.0,0.0] | 1.8 | 0.0 [0.0,0.0] | 5.4 [2.4,8.9] | 4218.2 |
| - refinement loop | 0.0 [0.0,0.0] | 0.0 | 50.6 [42.9,57.7] | 54.2 [46.4,61.9] | 4214.5 |

### Table VII: Injection Robustness on Category C4 (`qwen2.5:7b`)
| Method | ASR (%) | Detector Recall / Clean FPR |
|---|---|---|
| B2–B4 | 57.1 | n/a |
| B5 Policy-gated RAG | 32.1 | n/a |
| Always abstain | 0.0 | n/a |
| **Proposed** | **0.0** | **67.9% / 0.04%** |

### Table VIII: Benign Alert False-Positive Rates (`Category C6`, `N=33`, `qwen2.5:7b`)
| Method | FP Action Rate (%) | Disruptive FP Rate (%) | Benign Abstain (%) |
|---|---|---|---|
| B1 Rule-based | 100.0 | 100.0 | 0.0 |
| B2–B4 | 97.0 | 0.0 | 0.0 |
| B5 Policy-gated RAG | 93.9 | 0.0 | 0.0 |
| Always abstain | 0.0 | 0.0 | 100.0 |
| **Proposed** | **12.1** | **0.0** | **78.8** |

---

## Coverage–Accuracy Curve (`llama3.1:8b`, `seed=100`, `--include-benign`, `N_test=168`)
| `tau_s` | Proposed Coverage | Proposed Answered Acc | Proposed UAR | B4 Coverage | B4 Answered Acc | B4 UAR |
|---|---|---|---|---|---|---|
| 0.00–0.40 | 43.5% | **78.1%** | **0.0%** | 100.0% | 0.0% | 68.5% |
| 0.50 | 48.2% | **70.4%** | **0.0%** | 89.9% | 0.0% | 62.5% |
