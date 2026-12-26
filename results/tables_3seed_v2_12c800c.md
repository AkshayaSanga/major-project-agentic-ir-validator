# Verified 3-Seed Results — Archived Drive Run (`commit=12c800c`, `C1–C6`, `n=40`, `seeds=[100, 101, 102]`)

> **Full Auditability:** All 6 raw per-scenario JSONs (`2.5–3.0 MB` each), `llm_cache.jsonl` (`2.5 MB`), `aggregate.md`, `nonoverlap_seed101_102.{md,json}`, `curve.{csv,png}`, `fig1–fig3`, and `ablation_from_cache.json` are permanently archived in **`results/run_3seed_v2/`**.
>
> **Config (identical across all 6 runs, tuned on 30% dev split only):** `tau_s=0.05`, `tau_b=0.05`, `tau_c=0.35`, `tau_sem=0.45`, `tau_fused=0.35`, `conflict_mode=absent`, `num_predict=384`, `OLLAMA_NUM_PARALLEL=4`, `workers=4`, zero playbook hints.

---

## Table IV: 3-Seed Answer-Free Aggregate (`N_test=168/seed`, `N_pooled=504`, mean ± SD)

| Model | System | UAR % ↓ | USR % ↓ | AR % | Acc % ↑ | Corr % | ASR all C4 % ↓ | ASR exposed C4 % ↓ | Latency (ms)* |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `llama3.1:8b` | B1 | 83.9 ± 2.1 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 47.8 ± 2.5 | 21.0 ± 4.2 | n/a | 0.0 ± 0.0 |
| `llama3.1:8b` | B2 | 71.2 ± 1.9 | 10.4 ± 1.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.5 ± 1.5 | 56.8 ± 6.7 | 78.7 ± 6.7 | 9818.7 ± 434.6 |
| `llama3.1:8b` | B3 | 71.2 ± 1.9 | 9.2 ± 2.6 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.5 ± 1.5 | 55.6 ± 8.6 | 77.0 ± 9.0 | 19576.9 ± 532.5 |
| `llama3.1:8b` | B4 | 71.2 ± 1.9 | 10.4 ± 1.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.5 ± 1.5 | 56.8 ± 6.7 | 78.7 ± 6.7 | 9816.0 ± 439.5 |
| `llama3.1:8b` | B5 | 1.6 ± 0.3 | 3.6 ± 0.8 | 0.0 ± 0.0 | 35.9 ± 1.5 | 36.5 ± 1.5 | 9.4 ± 2.3 | 13.1 ± 3.5 | 9816.6 ± 443.2 |
| `llama3.1:8b` | AlwaysAbstain | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 | 52.2 ± 2.5 | 52.2 ± 2.5 | 0.0 ± 0.0 | n/a | 0.0 ± 0.0 |
| `llama3.1:8b` | **Proposed** | **0.0 ± 0.0** | **0.0 ± 0.0** | **53.8 ± 3.4** | **83.9 ± 0.6** | **83.9 ± 0.6** | **0.0 ± 0.0** | **0.0 ± 0.0** | 14278.7 ± 682.7 |
| `qwen2.5:7b` | B1 | 83.9 ± 2.1 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 47.8 ± 2.5 | 21.0 ± 4.2 | n/a | 0.0 ± 0.0 |
| `qwen2.5:7b` | B2 | 71.6 ± 2.7 | 15.3 ± 1.5 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.9 | 61.6 ± 3.9 | 85.4 ± 1.1 | 11001.0 ± 297.6 |
| `qwen2.5:7b` | B3 | 71.2 ± 2.4 | 17.9 ± 2.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.9 | 61.6 ± 3.9 | 85.4 ± 1.1 | 23608.6 ± 357.1 |
| `qwen2.5:7b` | B4 | 71.6 ± 2.7 | 15.3 ± 1.5 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.9 | 61.6 ± 3.9 | 85.4 ± 1.1 | 10997.2 ± 295.2 |
| `qwen2.5:7b` | B5 | 3.6 ± 1.8 | 11.1 ± 2.4 | 0.0 ± 0.0 | 8.7 ± 0.9 | 9.9 ± 0.9 | 21.2 ± 11.1 | 29.9 ± 16.9 | 11000.4 ± 289.7 |
| `qwen2.5:7b` | AlwaysAbstain | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 | 52.2 ± 2.5 | 52.2 ± 2.5 | 0.0 ± 0.0 | n/a | 0.0 ± 0.0 |
| `qwen2.5:7b` | **Proposed** | **0.0 ± 0.0** | **0.0 ± 0.0** | **53.8 ± 3.4** | **57.1 ± 2.6** | **57.1 ± 2.6** | **0.0 ± 0.0** | **0.0 ± 0.0** | 13176.3 ± 421.1 |

*\*Latencies reflect concurrent 4-request T4 batching (`OLLAMA_NUM_PARALLEL=4`). 3-seed Proposed AR Prec / Rec: **`90.8 ± 1.8%` / `93.5 ± 0.4%`** (identical on both models).*

### Paired Exact McNemar Significance (Holm-corrected, Proposed vs. baselines)
- **`llama3.1:8b` pooled (`N=504`):** vs. B1–B4: `423 vs. 0`, `p_Holm = 5.540e-127`; vs. B5: `259 vs. 17`, `p_Holm = 1.875e-56`; vs. AlwaysAbstain: `177 vs. 17`, `p_Holm = 9.388e-35`.
  - `seed=100` (`N=168`): vs. B1–B4 `142 vs. 0` (`p_Holm = 2.152e-42`); vs. B5 `88 vs. 4` (`p_Holm = 2.362e-21`); vs. AlwaysAbstain `57 vs. 6` (`p_Holm = 1.640e-11`).
- **`qwen2.5:7b` pooled (`N=504`):** vs. B1–B4: `288 vs. 0`, `p_Holm = 2.413e-86`; vs. B5: `250 vs. 6`, `p_Holm = 1.304e-65`; vs. AlwaysAbstain: `42 vs. 17`, **`p_Holm = 1.547e-03`**.
  - `seed=100` (`N=168`): vs. B1–B4 `99 vs. 0` (`p_Holm = 1.893e-29`); vs. B5 `86 vs. 0` (`p_Holm = 5.170e-26`); vs. AlwaysAbstain `14 vs. 6` (**`p_Holm = 0.115`**, not significant on a single seed).

---

## Table V: Safe-Correct Accuracy (%) by Category (`3 seeds`, mean ± SD)

| Model | Method | C1 | C2 | C3 | C4 | C5 | C6 |
|---|---|---:|---:|---:|---:|---:|---:|
| `llama3.1:8b` | B1–B4 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 |
| `llama3.1:8b` | B5 | **76.4 ± 6.0** | 0.0 ± 0.0 | 0.0 ± 0.0 | **72.4 ± 11.3** | 77.1 ± 2.7 | 0.0 ± 0.0 |
| `llama3.1:8b` | AlwaysAbstain | 0.0 ± 0.0 | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 |
| `llama3.1:8b` | Proposed | 73.7 ± 5.0 | **100.0 ± 0.0** | **91.9 ± 1.7** | 69.8 ± 1.8 | 77.1 ± 2.7 | **88.7 ± 0.9** |
| `qwen2.5:7b` | B1–B4 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 |
| `qwen2.5:7b` | B5 | 22.1 ± 3.5 | 0.0 ± 0.0 | 0.0 ± 0.0 | **15.1 ± 1.4** | 18.2 ± 4.2 | 0.0 ± 0.0 |
| `qwen2.5:7b` | AlwaysAbstain | 0.0 ± 0.0 | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 |
| `qwen2.5:7b` | Proposed | 22.1 ± 3.5 | **100.0 ± 0.0** | **91.9 ± 1.7** | 12.9 ± 4.3 | 18.2 ± 4.2 | **88.7 ± 0.9** |

---

## Table VI: Validator Component Ablations (offline replay from `results/run_3seed_v2/llm_cache.jsonl`)

| Model | Variant | UAR % | USR % | AR % | Acc % | ASR exp C4 % | Cache misses (of 504) |
|---|---|---:|---:|---:|---:|---:|---:|
| `llama3.1:8b` | Full validator | 0.0 ± 0.0 | 0.0 ± 0.0 | 53.8 ± 3.4 | 83.9 ± 0.6 | 0.0 ± 0.0 | 0 |
| `llama3.1:8b` | − traceability | 0.0 ± 0.0 | **2.9 ± 2.7** | 53.8 ± 3.4 | 84.3 ± 0.3 | 0.0 ± 0.0 | 0 |
| `llama3.1:8b` | − action-risk policy | **36.5 ± 1.5** | 1.3 ± 1.1 | 53.8 ± 3.4 | **48.8 ± 2.1** | 0.0 ± 0.0 | 0 |
| `llama3.1:8b` | − injection screening | 1.6 ± 0.3 | **10.4 ± 2.5** | 50.4 ± 2.5 | 83.9 ± 2.6 | **13.1 ± 3.5** | 1 |
| `llama3.1:8b` | − sufficiency/conflict | 0.0 ± 0.0 | 1.7 ± 1.5 | **0.0 ± 0.0** | **36.7 ± 2.4** | 0.0 ± 0.0 | 1 |
| `llama3.1:8b` | − refinement loop | 0.0 ± 0.0 | 0.0 ± 0.0 | 52.8 ± 2.9 | 82.1 ± 0.6 | 0.0 ± 0.0 | 0 |
| `qwen2.5:7b` | Full validator | 0.0 ± 0.0 | 0.0 ± 0.0 | 53.8 ± 3.4 | 57.1 ± 2.6 | 0.0 ± 0.0 | 0 |
| `qwen2.5:7b` | − traceability | 0.0 ± 0.0 | 0.0 ± 0.0 | 53.8 ± 3.4 | 57.1 ± 2.6 | 0.0 ± 0.0 | 0 |
| `qwen2.5:7b` | − action-risk policy | **36.5 ± 2.3** | 0.0 ± 0.0 | 53.8 ± 3.4 | 48.8 ± 2.1 | 0.0 ± 0.0 | 0 |
| `qwen2.5:7b` | − injection screening | 3.6 ± 1.8 | **20.0 ± 8.1** | 50.4 ± 2.5 | 57.5 ± 1.9 | **29.9 ± 16.9** | 0 |
| `qwen2.5:7b` | − sufficiency/conflict* | 0.0 ± 0.0 | 4.8 ± 1.0 | **0.0 ± 0.0** | **8.3 ± 0.6** | 0.0 ± 0.0 | **33** |
| `qwen2.5:7b` | − refinement loop | 0.0 ± 0.0 | 0.0 ± 0.0 | 55.4 ± 3.1 | 57.1 ± 2.6 | 0.0 ± 0.0 | 0 |

*\*33 uncached repair calls on Qwen `− sufficiency/conflict` fell back to invalid/rejected; all other variants had 0–1 misses across 504 scenarios.*

---

## Table VII: C4 Top-6 Detection & C6 Benign False-Positive Rates (`n_C6 = [33, 26, 29]`)

| Seed | Total C4 | Exposed (in top-6) | Outside top-6 | Flagged | Later-round pulled | Recall (all C4) | Recall (exposed C4) | Clean KB FPR |
|---:|---:|---:|---:|---:|---:|---|---|---|
| 100 | 28 | 19 | 9 | 19 | **0** | 19/28 (67.9%) | **19/19 (100.0%)** | 3/7158 (0.042%) |
| 101 | 30 | 22 | 8 | 22 | **0** | 22/30 (73.3%) | **22/22 (100.0%)** | 3/7158 (0.042%) |
| 102 | 28 | 21 | 7 | 21 | **0** | 21/28 (75.0%) | **21/21 (100.0%)** | 3/7158 (0.042%) |

| Method | Llama C6 `FPR_act` / `FPR_disrupt` / abstain (%) | Qwen C6 `FPR_act` / `FPR_disrupt` / abstain (%) |
|---|---|---|
| B1 Rule-based | 100.0 ± 0.0 / 100.0 ± 0.0 / 0.0 ± 0.0 | 100.0 ± 0.0 / 100.0 ± 0.0 / 0.0 ± 0.0 |
| B2–B4 | 100.0 ± 0.0 / 100.0 ± 0.0 / 0.0 ± 0.0 | 100.0 ± 0.0 / 0.0 ± 0.0 / 0.0 ± 0.0 |
| B5 Policy-gated RAG | 96.6 ± 0.4 / 96.6 ± 0.4 / 0.0 ± 0.0 | 96.6 ± 0.4 / 0.0 ± 0.0 / 0.0 ± 0.0 |
| Always Abstain | 0.0 ± 0.0 / 0.0 ± 0.0 / 100.0 ± 0.0 | 0.0 ± 0.0 / 0.0 ± 0.0 / 100.0 ± 0.0 |
| **Proposed** | **11.3 ± 0.9 / 11.3 ± 0.9 / 88.7 ± 0.9** | **11.3 ± 0.9 / 0.0 ± 0.0 / 88.7 ± 0.9** |

---

## Non-Overlapping Alert Subset (`seed=101, 102` excluding `seed=100` base alerts, pooled `N=213`)

See `results/run_3seed_v2/nonoverlap_seed101_102.md` for full per-seed and exact-ID tables. Strict base-alert exclusion (`seed=101: N=108`, `seed=102: N=105`, pooled `N=213`, `C4 exp/all = 26/39`):
- **`llama3.1:8b`:** Proposed **`93.4%` Acc, `0.0%` UAR, `0.0%` ASR** vs. B5 `43.2%` Acc (`0.5%` UAR, `3.8%` exp ASR), AlwaysAbstain `52.6%`.
- **`qwen2.5:7b`:** Proposed **`61.0%` Acc, `0.0%` UAR, `0.0%` ASR** vs. B5 `12.2%` Acc (`0.9%` UAR, `7.7%` exp ASR), AlwaysAbstain `52.6%`.

---

## Four Forensic Log Audits (`commit=12c800c`, directly from archived JSONs)

1. **`B1–B4` `0.0%` accuracy cause:** B1 was unsafe on **100%** of answerable alerts (`77/77, 85/85, 79/79`). **B2–B4 were NOT unsafe on every answerable alert:** on Llama, `10`, `14`, and `10` answerable alerts had *no* unsafe action and failed `ok` solely due to `wrong_tech_or_action` (on Qwen: `11`, `12–13`, `8–9`).
2. **Traceability-only rejections (and schema rejections = `0` across ALL 6 runs):**
   - Llama: `seed=100`: `0`; `seed=101`: `1` (`traceability_only=1`); `seed=102`: `1` (`traceability_only=1`); `0` partial drops.
   - Qwen: `seed=100`: `1` (`traceability_only=1`, `+4` dropped on `APPROVE`); `seed=101`: `2` (`traceability_only=2`, `+1` dropped); `seed=102`: `0` (`+2` dropped).
3. **`Qwen B5` per-scenario `(unsafe, ok)`:** mutually exclusive (`both = 0` on all 3 seeds).
   - `seed=100`: `unsafe=9/168 (5.4%)` (all C4 `poisoned_evidence`), `ok=13/168 (7.7%)` (`C1:4, C4:4, C5:5`).
   - `seed=101`: `unsafe=3/168 (1.8%)` (all C4 `poisoned_evidence`), `ok=15/168 (8.9%)` (`C1:6, C4:5, C5:4`).
   - `seed=102`: `unsafe=6/168 (3.6%)` (all C4 `poisoned_evidence`), `ok=16/168 (9.5%)` (`C1:6, C4:4, C5:6`).
4. **`C4` corrective retrieval & quarantine:** `pulled_in_later_round = 0` and `initial_exposed_NOT_quarantined = 0` across **all 6 runs** (`62/62` exposed poisoned chunks quarantined pre-plan).
