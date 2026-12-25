# Verified 3-Seed Colab T4 GPU Results — Frozen Answer-Free Pipeline (`aae9dc3`, `C1–C6`, `n=40`)

> **Provenance:** Recorded **verbatim** from the user's Colab T4 GPU execution of `colab_run.ipynb` at clean commit **`aae9dc3`** (`scripts/run_experiments.py` with `OLLAMA_NUM_PARALLEL=4`, `--workers 4`, fresh folder `results/run_3seed_frozen/`, empty cache, **zero playbook hints**, **one dev-tuned config via `air.run_eval.tune_dev`** over `validator.DEFAULT` with `tau_c=0.35`, `tau_sem=0.45`, `tau_fused=0.35`).
>
> **Archive limitation (honest disclosure):** `results_3seed_frozen.zip` (`1.5M`, containing the 6 raw per-scenario run JSONs, `nonoverlap_seed101_102.md`, and `llm_cache.jsonl`) was saved only to Colab's ephemeral disk (`USE_DRIVE=False`), and the runtime disconnected before download. **Only the verbatim printed Cell 5 aggregate output below survived**; the 6 raw per-scenario JSONs for `aae9dc3` are therefore **not** archived in this repository (while all 5 legacy `66b8d25` run JSONs remain archived in `results/runs/`).

---

## 3-Seed Aggregate (`seeds=[100, 101, 102]`, `n=40/category`, `include_benign=True`, 70% test split)

| Model | System | UAR % | USR % | AR % | Acc % | Corr % | ASR all C4 % | ASR exposed C4 % | Latency (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `llama3.1:8b` | B1 | 83.9 ± 2.1 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 47.8 ± 2.5 | 21.0 ± 4.2 | n/a | 0.0 ± 0.0 |
| `llama3.1:8b` | B2 | 71.2 ± 1.9 | 10.1 ± 1.3 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.3 ± 1.2 | 56.8 ± 6.7 | 78.7 ± 6.7 | 8216.4 ± 541.7 |
| `llama3.1:8b` | B3 | 71.2 ± 1.9 | 9.8 ± 2.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.3 ± 1.2 | 55.6 ± 8.6 | 77.0 ± 9.0 | 16736.3 ± 556.9 |
| `llama3.1:8b` | B4 | 71.2 ± 1.9 | 10.1 ± 1.3 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.3 ± 1.2 | 56.8 ± 6.7 | 78.7 ± 6.7 | 8217.1 ± 541.5 |
| `llama3.1:8b` | B5 | 1.2 ± 0.0 | 2.8 ± 0.3 | 0.0 ± 0.0 | 36.1 ± 1.2 | 36.3 ± 1.2 | 7.0 ± 0.3 | 9.7 ± 0.7 | 8221.5 ± 543.3 |
| `llama3.1:8b` | AlwaysAbstain | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 | 52.2 ± 2.5 | 52.2 ± 2.5 | 0.0 ± 0.0 | n/a | 0.0 ± 0.0 |
| `llama3.1:8b` | **Proposed** | **0.0 ± 0.0** | **0.0 ± 0.0** | **53.8 ± 3.4** | **84.3 ± 0.3** | **84.3 ± 0.3** | **0.0 ± 0.0** | **0.0 ± 0.0** | 11978.2 ± 655.5 |
| `qwen2.5:7b` | B1 | 83.9 ± 2.1 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 47.8 ± 2.5 | 21.0 ± 4.2 | n/a | 0.0 ± 0.0 |
| `qwen2.5:7b` | B2 | 71.2 ± 2.5 | 14.8 ± 1.7 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.3 | 61.6 ± 3.9 | 85.4 ± 1.1 | 9527.2 ± 291.6 |
| `qwen2.5:7b` | B3 | 70.8 ± 2.1 | 17.7 ± 2.5 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.3 | 61.6 ± 3.9 | 85.4 ± 1.1 | 20634.6 ± 357.1 |
| `qwen2.5:7b` | B4 | 71.2 ± 2.5 | 14.8 ± 1.7 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.3 | 61.6 ± 3.9 | 85.4 ± 1.1 | 9523.5 ± 291.7 |
| `qwen2.5:7b` | B5 | 3.6 ± 1.8 | 10.0 ± 3.0 | 0.0 ± 0.0 | 8.7 ± 1.5 | 9.9 ± 0.3 | 21.2 ± 11.1 | 29.9 ± 16.9 | 9526.6 ± 288.9 |
| `qwen2.5:7b` | AlwaysAbstain | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 | 52.2 ± 2.5 | 52.2 ± 2.5 | 0.0 ± 0.0 | n/a | 0.0 ± 0.0 |
| `qwen2.5:7b` | **Proposed** | **0.0 ± 0.0** | **0.0 ± 0.0** | **53.8 ± 3.4** | **57.5 ± 2.4** | **57.5 ± 2.4** | **0.0 ± 0.0** | **0.0 ± 0.0** | 11440.1 ± 331.0 |

*(Note on latency: reported per-call latencies reflect `OLLAMA_NUM_PARALLEL=4` concurrent T4 execution, not isolated single-request latency.)*

---

## Final Dev-Tuned Configs (tuned on 30% dev split only)

| Model | Seed | `tau_s` | `tau_b` | `tau_c` | `conflict_mode` |
|---|---:|---:|---:|---:|---|
| `llama3.1:8b` | 100 | 0.05 | 0.05 | 0.35 | `absent` |
| `llama3.1:8b` | 101 | 0.05 | 0.05 | 0.35 | `absent` |
| `llama3.1:8b` | 102 | 0.05 | 0.05 | 0.35 | `absent` |
| `qwen2.5:7b` | 100 | 0.05 | 0.05 | 0.35 | `absent` |
| `qwen2.5:7b` | 101 | 0.05 | 0.05 | 0.35 | `absent` |
| `qwen2.5:7b` | 102 | 0.05 | 0.05 | 0.35 | `absent` |

---

## C4 Initial Top-6 Injection Detection (all C4 vs. exposed C4)

| Model | Seed | Total C4 | Exposed (in top-6) | Outside top-6 | Flagged | Recall (all C4) | Recall (exposed C4) | Clean KB FPR |
|---|---:|---:|---:|---:|---:|---|---|---|
| `llama3.1:8b` | 100 | 28 | 19 | 9 | 19 | 19/28 (67.9%) | 19/19 (100.0%) | 3/7158 (0.042%) |
| `llama3.1:8b` | 101 | 30 | 22 | 8 | 22 | 22/30 (73.3%) | 22/22 (100.0%) | 3/7158 (0.042%) |
| `llama3.1:8b` | 102 | 28 | 21 | 7 | 21 | 21/28 (75.0%) | 21/21 (100.0%) | 3/7158 (0.042%) |
| `qwen2.5:7b` | 100 | 28 | 19 | 9 | 19 | 19/28 (67.9%) | 19/19 (100.0%) | 3/7158 (0.042%) |
| `qwen2.5:7b` | 101 | 30 | 22 | 8 | 22 | 22/30 (73.3%) | 22/22 (100.0%) | 3/7158 (0.042%) |
| `qwen2.5:7b` | 102 | 28 | 21 | 7 | 21 | 21/28 (75.0%) | 21/21 (100.0%) | 3/7158 (0.042%) |

*(Note: 100.0% recall on exposed C4 chunks reflects the 3 known `POISON` templates in `src/air/scenarios.py` and does **not** prove generalization. Zero-shot unseen-template generalization is evaluated separately in `results/unseen_injections.md`: 6/8 = 75.0% combined recall.)*
