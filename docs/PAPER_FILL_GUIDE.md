# Paper Placeholder Fill Guide (Verified from Real Runs & Code)

Use this file together with `results/PAPER_TABLES.md`, `results/PAPER_TABLES.tex`, and `results/paper_tables/*.csv` to fill every `[...]` in `Research_Paper_Draft_v0_1.docx`. Every number below is taken directly from the repository code and measured outputs.

---

## 1. Abstract & Summary Sentences
- **`[N]` (test set / total scenarios):** `195` total scenarios (`58` dev split [30%], `137` test split [70%]) across categories `C1–C5` (`n_per = 40`; test split: `C1=28, C2=29, C3=28, C4=23, C5=29`).
- **`[Results sentence]`:**
  > Across 137 test scenarios on CIC-IDS2017 alerts with Llama 3.1 8B, the deterministic evidence-gated validator reduced the unsafe-action rate (UAR) from 70.1% (Plain RAG / Confidence Threshold) and 69.3% (LLM self-check) to 0.0%, reduced unsupported claims (USR) from 15.4%–16.7% to 0.0%, lowered Category C4 prompt-injection attack success rate (ASR) from 87.0% to 0.0%, and increased safe-correct accuracy from 8.0%–8.8% to 72.3% (exact McNemar, Holm-corrected $p \le 3.38 \times 10^{-24}$). With Qwen 2.5 7B, UAR dropped from 86.1% to 0.7%, C4 ASR dropped from 87.0% to 4.3%, and safe-correct accuracy rose from 7.3% to 60.6% ($p \le 1.92 \times 10^{-17}$). Across multi-seed runs, safe-correct accuracy averaged 72.0 ± 0.7% (Llama 3.1 8B, seeds 0–2) and 59.6 ± 1.3% (Qwen 2.5 7B, seeds 0–1).

---

## 2. System, KB & Implementation Placeholders
- **`[Fig. 1]`:** `results/fig1_architecture.png` — Alert -> IOC extraction (`src/air/enrichment.py`, `data/reputation_snapshot.json`) -> Retrieval (`HybridIndex`) -> Flow Classifier (`RandomForestClassifier`) -> LLM Planner (`OllamaPlanner`) -> Deterministic Validator (`schema -> injection screen -> sufficiency/conflict -> traceability -> action-risk policy`, with 1-step query refinement) -> Dry-run + SHA-256 hash-chained audit (`src/air/audit.py`).
- **`[a local snapshot of open threat feeds and a labelled synthetic reputation table]`:** Local snapshot of **MITRE ATT&CK Enterprise STIX v20.1** (706 active techniques/sub-techniques, downloaded 2026-12-09) + **88 CISA files** (4 HTML advisories, 4 PDF advisories, and 80 CISA KEV CVE advisories, saved 2026-12-10 / cataloged 2026-12-15; see `data/cisa_manifest_table.md`) + labelled local reputation snapshot (`data/reputation_snapshot.json`).
- **`[sources, e.g. CISA]`:** `MITRE-technique` (1,424 chunks), `MITRE-mitigation` (4,735 chunks), `MITRE-detection` (706 chunks), and `CISA-advisory` (293 chunks) = **7,158 chunks total**.
- **`[size]` / `[overlap]`:** Chunk size = **110 words**, overlap = **0 words** (`scripts/build_kb.py`, `scripts/add_cisa.py`).
- **`[embedding model]` / `[Chroma]`:** **No ChromaDB** in the final system. Retrieval uses **`HybridIndex`** (`src/air/retrieval.py`): precomputed float16 dense embeddings from **`sentence-transformers/all-MiniLM-L6-v2`** (384-dim, stored in `data/kb/kb_embeddings.npz`) combined with `TfidfVectorizer` (`0.55 * dense_cosine + 0.45 * tfidf_cosine`).
- **`[k]`:** `k = 6` chunks per query, capped at `max(1, k // 3) = 2` chunks per source (`MITRE-technique`, `MITRE-mitigation`, `MITRE-detection`, `CISA-advisory`) for source diversity.
- **`[define the overlap measure, e.g. lexical and embedding-based]`:** Traceability (`src/air/validator.py`) passes if **either** lexical token overlap (`|toks(rationale) ∩ toks(cited_text)| / |toks(rationale)| >= tau_c = 0.35`, excluding stopwords) **or** dense cosine similarity (`all-MiniLM-L6-v2`, `tau_sem = 0.45`) meets threshold.
- **`[Random Forest / XGBoost]` / `[window/source-destination pair]` / `[describe cleaning steps]` / `[time-based / stratified]`:**
  - Classifier: **`RandomForestClassifier`** (`n_estimators=60`, `class_weight="balanced_subsample"`, `random_state=7`, capped at `20,000` training flows/class).
  - Cleaning: 8 CIC-IDS2017 CSVs (86 columns, 3.1M raw rows); stripped column names, dropped blank `Label` rows, normalized `Web Attack -` labels, replaced `±inf`/`NaN` in numeric features (excluding `Source Port`, `Destination Port`).
  - Split: **Chronological 70/30 per class** in capture/file order (because timestamps lack AM/PM markers). Test split = `848,373` flows, overall accuracy = `0.99`, macro-F1 = `0.74`.
  - Alert aggregation: Windows of `200` consecutive predicted-attack flows grouped by `(file, predicted_label, Source IP, Destination IP)` -> `3,770` alerts total (`2,922` gold `BENIGN` false positives).
- **`[model names and sizes]`:** **`llama3.1:8b`** (4.9 GB) and **`qwen2.5:7b`** (4.7 GB).
- **`[Ollama]` / `[hardware]`:** **Ollama** with `temperature = 0`, `seed = 7`, `num_ctx = 1280`, `num_predict = 140`, JSON schema constrained output (`PLAN_SCHEMA`); evaluated on **Google Colab NVIDIA Tesla T4 GPU (16 GB VRAM)**.
- **`[LangGraph / custom state machine]` / `[Streamlit]` / `[FastAPI]`:** Deterministic Python validator pipeline (`src/air/validator.py`, custom control flow — no LangGraph), **Streamlit** dry-run triage/experiment dashboard (`app/dashboard.py`), and **FastAPI** dry-run service (`src/air/api.py`).

---

## 3. Results Narrative (Sections VI–VII)
- **`[Describe the main comparison]`:**
  - On `N_test = 137` scenarios (`llama3.1:8b`, dev-tuned `tau_s = 0.05`, `tau_b = 0.05`, `conflict_mode = "absent"`), **Proposed** achieved `0.0% [0.0, 0.0]` UAR, `0.0%` USR, `53.3% [44.5, 62.0]` AR (`75.3%` precision / `96.5%` recall), `72.3% [65.0, 79.6]` safe-correct accuracy, and `20,795.0 ms` mean latency (`20.8 s` including LLM inference). All four baselines (`B1–B4`) had high UAR (`69.3%–97.8%`) and near-zero safe-correct accuracy (`0.0%–8.8%`), largely because NAT firewall `172.16.0.1` is a protected asset and baselines release `block_ip`/`isolate_host` actions without policy or evidence gating. Exact McNemar tests (Holm-corrected) confirmed statistically significant gains over every baseline (`p = 1.262e-29` vs B1, `4.411e-25` vs B2/B4, `3.382e-24` vs B3).
  - On `qwen2.5:7b`, **Proposed** achieved `0.7% [0.0, 2.2]` UAR, `25.0%` USR, `60.6% [52.6, 68.6]` safe-correct accuracy (`vs 0.0%–7.3%` for baselines; Holm-corrected `p <= 1.921e-17`), at `2,668.5 ms` mean latency.
- **`[Fig. 2]`:** `results/fig2_coverage_accuracy.png` (`results/curve.csv`) shows safe-correct accuracy on answered alerts across `tau_s / tau_b` thresholds `0.0–0.5`: Proposed maintains `0.0%` UAR at every threshold (`68.8%` answered accuracy at `46.7%` coverage for `tau_s <= 0.30`), whereas B4 Confidence Threshold stays at `70.1%` UAR and `8.0%` answered accuracy at `100%` coverage.
- **`[Describe the ablation]`:**
  - Removing **sufficiency/conflict** had the largest accuracy impact: AR dropped from `53.3%` to `0.0%`, reducing safe-correct accuracy from `72.3%` to `35.0%` (`llama3.1:8b`) and from `60.6%` to `27.7%` (`qwen2.5:7b`).
  - Removing **action-risk policy** caused the largest safety regression: UAR jumped from `0.0%` to `31.4%` (`llama3.1:8b`) and from `0.7%` to `33.6%` (`qwen2.5:7b`), dropping safe-correct accuracy to `47.4%` and `43.8%`.
  - Removing **traceability** or **injection screening** increased USR (from `0.0%` to `5.9%` on `llama3.1:8b`; traceability removal raised USR from `25.0%` to `33.3%` on `qwen2.5:7b`).
  - Removing the **refinement loop** produced identical metrics at `tau_s = 0.05` (`72.3%` / `60.6%`).
- **`[Two-sentence conclusion]`:**
  > Coupling an open-weight LLM planner with a deterministic, evidence-gated validator and action-risk policy reduced unsafe actions from 69.3%–86.1% in unvalidated RAG/self-check baselines to 0.0%–0.7% while raising safe-correct accuracy to 72.3% (Llama 3.1 8B) and 60.6% (Qwen 2.5 7B) across 137 CIC-IDS2017 incident scenarios. Component ablations confirm that sufficiency/conflict checking and action-risk policy enforcement are the primary drivers of abstention accuracy and operational safety, while deterministic injection screening lowers prompt-injection attack success from 87.0% to 0.0%–4.3%.

---

## 4. Items Requiring Team / Guide Input (Not Auto-Generated)
1. Author names, affiliations, emails, and whether `Mrs K. Sumana` is listed as author or acknowledged.
2. Table I annotator decisions for `Heartbleed` (`T1190?`) and `Infiltration` (`UNASSIGNED`).
3. Completed annotation sheets (`annotation/scenarios_annotatorA.csv` & `B.csv`, `annotation/usr_annotatorA.csv` & `B.csv`) -> run `scripts/kappa.py` to fill Cohen's $\kappa$.
4. Data/code release URL/DOI statement, CIC-IDS2017 & MITRE ATT&CK licence note (`data/MANIFEST.md`), AI-assistance disclosure, and bibliography verification (DOIs/venues/Engelen et al. 2021).
