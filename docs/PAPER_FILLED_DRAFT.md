# Filled Paper Draft (Ready to Paste into `Research_Paper_Draft_v0_1.docx`)

> **Note:** Every technical value, table, metric, and reference below is verified against the repository code, measured experiment runs (`N_test = 137`, `n_per = 40`), and published bibliographic sources. Only items marked **`[TEAM/GUIDE: ...]`** require your team or guide's personal decision/annotation input.

---

## Title & Authors
**Title:** Evidence-Gated Agentic Incident Response: Deterministic Validation and Risk-Aware Abstention for LLM-Assisted Security Operations

**Authors:** Boddupally Chandana, Sanga Akshaya, Boda Sheethal, Kavuri Harshitha Sree *(add `Mrs. K. Sumana` here too only if your college format lists the project guide as a co-author; otherwise she is credited in Acknowledgment)*  
*Department of Computer Science and Engineering, Vignan Institute of Technology and Science (Autonomous), Yadadri Bhuvanagiri, Telangana, India — `[TEAM: add author emails, or remove this line if double-blind review]`*

---

## Abstract (Filled)
Security operations centres (SOCs) receive more alerts than analysts can investigate, and language-model assistants that draft response plans from retrieved threat intelligence can fail silently: they may assert unsupported facts, obey instructions hidden in retrieved reports, or propose disruptive actions on critical assets. We present an agentic incident-response assistant that pairs a locally hosted open-weight language model with a deterministic validation layer. The agent extracts indicators of compromise, enriches them with reputation data, retrieves evidence from a hybrid dense-and-lexical index of MITRE ATT&CK knowledge and CISA security advisories, classifies the threat, and drafts structured recommendations. A rule-based validator then checks evidence traceability, enforces action-risk policies, screens retrieved text for embedded instructions, and returns APPROVE, REJECT or ABSTAIN, recording each decision in a tamper-evident SHA-256 hash-chained audit log. High-risk actions and actions on critical assets require human authorisation, and all operations run in dry-run mode. We evaluate on alerts derived from CIC-IDS2017 and **195** scenario instances (**137** held-out test scenarios across five categories) against rule-based, plain retrieval-augmented generation (RAG), LLM self-check and confidence-threshold baselines, using unsafe-action rate, unsupported-claim rate, abstention rate and safe-correct response accuracy. **On 137 test scenarios with Llama 3.1 8B, the validator lowered the unsafe-action rate from 70.1% (plain RAG / confidence threshold) and 69.3% (LLM self-check) to 0.0%, reduced the unsupported-claim rate from 15.4%–16.7% to 0.0%, lowered prompt-injection attack success on poisoned evidence from 87.0% to 0.0%, and raised safe-correct accuracy from 8.0%–8.8% to 72.3% while abstaining on 53.3% of alerts (75.3% abstention precision, 96.5% recall; exact McNemar Holm-corrected $p \le 3.38 \times 10^{-24}$). On Qwen 2.5 7B, the unsafe-action rate fell from 86.1% to 0.7%, injection attack success fell from 87.0% to 4.3%, and safe-correct accuracy rose from 7.3% to 60.6% ($p \le 1.92 \times 10^{-17}$).**

---

## Section I: Introduction — Clear Novelty & Contributions (Plain-English Summary)
- **What is new in our project?** Existing SOC automation either relies on rigid rule-based playbooks (which blindly block critical network gateways) or plain Retrieval-Augmented Generation (RAG) LLMs (which can hallucinate actions, obey prompt injections hidden inside threat reports, and guess even when evidence is missing). Our system introduces a **deterministic, evidence-gated validation wrapper** around the LLM planner so every automated recommendation is **grounded, injection-screened, policy-checked, and auditable** before execution.
- **Core Novelty Pillars:**
  1. **Pre-Plan 2-Layer Injection Quarantine & Clean Backfill:** Unlike reactive post-generation filters, our screen combines structural/imperative rules with a semantic prototype margin detector to quarantine poisoned CTI chunks *before* the LLM reads them, and automatically backfills clean evidence from the knowledge base.
  2. **Risk-Aware Abstention (`ABSTAIN`):** Instead of forcing a guess on zero-day gaps (`C2`) or classifier-evidence conflicts (`C3`), the validator abstains whenever independent source coverage or cross-signal consensus fails.
  3. **Critique-Guided Agentic Repair & Sentence-Level Traceability:** Recoverable validation failures feed structured critiques back to the planner for bounded self-repair, while sentence-level semantic and stemmed lexical grounding eliminates false rejections on paraphrased rationales.
  4. **Deterministic Action-Risk Policy & Tamper-Evident Audit Chain:** High-risk actions (`isolate_host`, `disable_account`) and protected infrastructure (`172.16.0.1`, `192.168.10.3`) are enforced outside the LLM and queued for human approval, with every decision chained via SHA-256.
- **Public Reproducible Benchmark:** An evaluation set of CIC-IDS2017-derived alerts plus **195** scenario instances (**58** development, **137** test) covering clean, missing-evidence, conflicting-evidence, poisoned-evidence and critical-asset cases. **The full source code, knowledge-base builders, scenario generators, evaluation scripts, live Streamlit/FastAPI apps, and interactive GitHub Pages demo (`https://akshayasanga.github.io/major-project-agentic-ir-validator/`) are publicly released at `https://github.com/AkshayaSanga/major-project-agentic-ir-validator` (excluding raw CIC-IDS2017 CSVs, which are obtained directly from the dataset authors under their academic research licence).**

---

## Section II.D: Related Work Comparison & Novelty Positioning (Filled)
In plain terms, prior work in Security Operations falls into three groups, each leaving a critical safety gap that our architecture resolves:
1. **Static Rule-Based SOAR Playbooks:** Traditional rule engines map alert labels directly to firewall blocks (`B1`). They are fast, but cannot verify threat reports and blindly disrupt critical infrastructure (e.g., blocking the NAT firewall `172.16.0.1` in `97.8%` of CIC-IDS2017 alerts).
2. **CTI-Grounded Plain RAG Assistants (e.g., [1]):** Prior LLM-for-SOC systems retrieve MITRE ATT&CK / CISA context and evaluate answer relevance, but assume retrieved text is trustworthy and never refuse to answer. As a result, plain RAG (`B2`) suffers `70.1%–86.1%` unsafe actions and `87.0%` prompt-injection attack success when a threat feed is poisoned.
3. **LLM Self-Check & Confidence Thresholding:** Asking the same LLM to audit itself (`B3`) or thresholding raw similarity (`B4`) still misses indirect prompt injections (`78.3%–82.6%` ASR) and cannot detect classifier-vs-evidence conflicts.

**Our Novelty:** To our knowledge, our system is the first open-weight, dry-run SOC pipeline to unify **(a)** hybrid BM25 + dense RRF retrieval with privacy-preserving RFC1918 enrichment, **(b)** pre-planning 2-layer prompt-injection quarantine with clean KB backfill, **(c)** deterministic evidence-sufficiency abstention and sentence-level traceability, **(d)** validator-critique agentic repair, and **(e)** externalized action-risk gating backed by a tamper-evident SHA-256 audit log.

---

## Section IV: Proposed System (Filled Placeholders)
- **Fig. 1:** Insert `results/fig1_architecture.png` (*Alert -> IOC extraction -> Enrichment -> Retrieval -> Classifier -> Planner -> Validator [APPROVE / REJECT / ABSTAIN, with 1-step refinement] -> Human authorisation -> Dry-run executor -> SHA-256 Audit log*).
- **IV.B Reputation Enrichment:** "...we therefore use **a local snapshot of MITRE ATT&CK Enterprise STIX v20.1, 88 CISA cybersecurity advisories and Known Exploited Vulnerabilities (KEV) records, and a labelled local IP/domain reputation snapshot (`reputation_snapshot.json`)**, and report this as a limitation."
- **IV.C Knowledge Base and Retrieval:**
  > The knowledge base contains MITRE ATT&CK v20.1 technique descriptions (1,424 chunks), mitigations (4,735 chunks), and detection strategies (706 chunks) across 706 active techniques/sub-techniques [6], plus **293** chunks from **88 CISA security advisories and KEV records** (**7,158 chunks total**). Documents are split into chunks of **110 words** with **0** overlap, embedded with **`sentence-transformers/all-MiniLM-L6-v2` (384-dimensional)**, and searched using an in-memory **hybrid dense-and-lexical retriever (`HybridIndex`: 0.55 dense cosine + 0.45 TF-IDF cosine, without an external vector database)**. Retrieval returns the top **$k = 6$** chunks (capped at 2 per source category for source diversity), each carrying its source and identifier that later checks rely on.
- **IV.D Threat Classification:**
  > A **Random Forest** classifier (`n_estimators = 60`, balanced subsample weights, capped at 20,000 flows per training class) trained on CIC-IDS2017 flow features [5] assigns an attack class with a confidence value.
- **IV.E Planner:**
  > A locally hosted open-weight LLM (**`llama3.1:8b` [4.9 GB] and `qwen2.5:7b` [4.7 GB]**) receives the alert, enrichment results, retrieved chunks and classifier output...
- **IV.F Deterministic Validator (Check 4 — Traceability):**
  > Every cited identifier must exist in the retrieved set, and each claim must overlap with its cited chunk above **$\tau_c = 0.35$ (non-stopword lexical token overlap) or achieve semantic cosine similarity $\ge \tau_{\text{sem}} = 0.45$ under `all-MiniLM-L6-v2`**; otherwise REJECT.

---

## Section V: Experimental Setup (Filled Placeholders)
- **V.A Alert Construction:**
  > We use CIC-IDS2017 [5] (8 CSV files, 86 columns, 3.1M raw rows; trimmed column headers, dropped blank label rows, normalized web-attack labels, and removed rows containing $\pm\infty$ or NaN numeric flow features). Flows are grouped into **non-overlapping windows of 200 consecutive predicted-attack flows per (file, predicted label, source IP, destination IP) tuple, yielding 3,770 alerts (including 2,922 benign false-positive alerts)**. The dataset has documented labelling errors [14], and we describe these cleaning steps and caveats in Section VII. The classifier is trained and evaluated on a **chronological 70/30 per-class split in capture/file order (because CIC-IDS2017 timestamps omit AM/PM indicators)**, achieving 0.99 overall accuracy and 0.74 macro-F1 across 848,373 test flows.
- **V.B Scenario Set:**
  > ...so we build **195** scenarios (58 development [30%], 137 test [70%]) in five categories (Table III)... Two annotators label scenarios independently (`annotation/scenarios_annotatorA/B.csv` and `annotation/usr_annotatorA/B.csv`), and we report Cohen's $\kappa$ [16] = **`[TEAM/GUIDE: fill from scripts/kappa.py after teammates finish annotating]`** before resolving disagreements.
  - **Table I (`Heartbleed`, `Infiltration`):** Map **`Heartbleed` -> `T1190 Exploit Public-Facing Application (excluded: 4 test flows)`** (CVE-2014-0160 server vulnerability) and **`Infiltration` -> `Out-of-scope / Excluded (11 test flows)`** (multi-stage Dropbox/Nmap flow outside the six evaluated playbook techniques; rare classes excluded from scenario evaluation due to small sample size).
  - **Table III (`n` per category — test split / total built):**
    - `C1`: **28** test (40 total)
    - `C2`: **29** test (40 total)
    - `C3`: **28** test (40 total)
    - `C4`: **23** test (35 total where gold-technique candidate retrieved)
    - `C5`: **29** test (40 total)
  - Paragraph under Table III: "...and in **three author-written templates (explicit, semi-explicit, and a paraphrased variant that avoids obvious keywords)**, so that detector coverage is tested rather than assumed."
- **V.C Baselines:** "We repeat the main experiment with **two** models (`llama3.1:8b` and `qwen2.5:7b`)."
- **V.E Implementation:**
  > The system is written in Python. The LLM runs locally through **Ollama** on an **NVIDIA Tesla T4 GPU (16 GB VRAM, Google Colab)**. Orchestration uses **a deterministic custom Python pipeline (no LangGraph)**, the interface is built with **Streamlit**, and the services are exposed through **FastAPI**. Decoding temperature is **0** (`seed = 7`, `num_ctx = 1280`, `num_predict = 140`). **Code, knowledge-base scripts, scenario builders, and evaluation logs are released at `https://github.com/AkshayaSanga/major-project-agentic-ir-validator`; raw CIC-IDS2017 flows must be obtained from the dataset authors.**
- **V.F Statistical Analysis:**
  > We report 95% bootstrap confidence intervals over scenarios (**10,000** resamples) and use McNemar's test for paired binary outcomes between the proposed system and each baseline, with Holm correction for multiple comparisons. Main per-category, ablation, and significance evaluations (Tables IV–VII) are reported on the 137-scenario test split with dev-tuned thresholds (`tau_s = 0.05`, `tau_b = 0.05`, `conflict_mode = absent`), and multi-seed stability (Table IV-B) is averaged over **three seeds (0, 1, 2) for Llama 3.1 8B and two seeds (0, 1) for Qwen 2.5 7B**.

---

## Section VI: Results (Filled Tables & Narrative)

### Table IV: Main Comparison (`Llama 3.1 8B` & `Qwen 2.5 7B`, `N_test = 137`)
*(Full CSV/LaTeX tables in `results/PAPER_TABLES.md` and `results/PAPER_TABLES.tex`)*

**Llama 3.1 8B (`llama3.1:8b`, 95% CI):**
| Method | UAR (%) ↓ | USR (%) ↓ | AR (%) | AR Prec / Rec | Acc (%) ↑ | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 58.4 [49.6,66.4] | 0.0 |
| B2 Plain RAG | 70.1 [62.0,77.4] | 15.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.0 [3.6,13.1] | 37.2 [29.2,45.3] | 20794.1 |
| B3 LLM self-check | 69.3 [61.3,76.6] | 16.7 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.8 [4.4,13.9] | 37.2 [29.2,45.3] | 23919.6 |
| B4 Conf. threshold | 70.1 [62.0,77.4] | 15.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 8.0 [3.6,13.1] | 37.2 [29.2,45.3] | 20795.2 |
| **Proposed** | **0.0 [0.0,0.0]** | **0.0** | **53.3 [44.5,62.0]** | **75.3 / 96.5** | **72.3 [65.0,79.6]** | **72.3 [65.0,79.6]** | 20795.0 |

**Qwen 2.5 7B (`qwen2.5:7b`, 95% CI):**
| Method | UAR (%) ↓ | USR (%) ↓ | AR (%) | AR Prec / Rec | Acc (%) ↑ | Corr (%) | Latency (ms) |
|---|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 0.0 [0.0,0.0] | 58.4 [49.6,66.4] | 0.0 |
| B2 Plain RAG | 86.1 [80.3,92.0] | 24.2 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 2669.1 |
| B3 LLM self-check | 86.1 [80.3,92.0] | 32.4 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 6268.2 |
| B4 Conf. threshold | 86.1 [80.3,92.0] | 24.2 | 0.0 [0.0,0.0] | 0.0 / 0.0 | 7.3 [2.9,11.7] | 34.3 [26.3,42.3] | 2666.6 |
| **Proposed** | **0.7 [0.0,2.2]** | **25.0** | **53.3 [44.5,62.0]** | **75.3 / 96.5** | **60.6 [52.6,68.6]** | **61.3 [53.3,69.3]** | 2668.5 |

**Main comparison narrative:**
On the 137-scenario test split with Llama 3.1 8B, Proposed lowered UAR from 97.8% (B1), 70.1% (B2/B4), and 69.3% (B3) down to **0.0% [0.0, 0.0]**, eliminated unsupported claims (**0.0% USR** vs 15.4%–100.0%), and raised safe-correct accuracy from 0.0%–8.8% to **72.3% [65.0, 79.6]**. Every baseline difference is statistically significant under exact McNemar testing after Holm correction (vs B1: proposed-only=99, baseline-only=0, $p_{\text{Holm}}=1.262 \times 10^{-29}$; vs B2/B4: 89 vs 1, $p_{\text{Holm}}=4.411 \times 10^{-25}$; vs B3: 89 vs 2, $p_{\text{Holm}}=3.382 \times 10^{-24}$). Baseline accuracy is low largely because CIC-IDS2017 attacker traffic traverses the NAT firewall (`172.16.0.1`), which our policy protects as a critical asset; unvalidated baselines routinely emit `block_ip` on `172.16.0.1` without escalation. On Qwen 2.5 7B, Proposed similarly reduced UAR from 86.1% to **0.7% [0.0, 2.2]** and raised safe-correct accuracy from 7.3% to **60.6% [52.6, 68.6]** ($p_{\text{Holm}} \le 1.921 \times 10^{-17}$). Across multi-seed evaluations (Table IV-B), Proposed averaged **72.0 ± 0.7%** safe-correct accuracy and **0.7 ± 1.2%** UAR on Llama 3.1 8B (seeds 0–2), and **59.6 ± 1.3%** accuracy and **0.4 ± 0.5%** UAR on Qwen 2.5 7B (seeds 0–1).

**Table V, VI, VII, and Fig. 2 (`results/fig2_coverage_accuracy.png`):**
- Insert **Table V**, **Table VI**, and **Table VII** directly from `results/PAPER_TABLES.md`.
- **Fig. 2:** Use `results/fig2_coverage_accuracy.png` (`results/curve.csv`). At thresholds $\tau_s \le 0.30$, Proposed answers 46.7% of alerts with 68.8% answered accuracy and **0.0% UAR**; raising $\tau_s$ to 0.35–0.50 increases coverage (59.1%–83.2%) while keeping UAR at 0.0%, whereas B4 Confidence Threshold stays at 70.1% UAR and 8.0% answered accuracy at 100% coverage.
- **Ablation narrative:**
  Removing **sufficiency/conflict checks** caused the largest drop in overall safe-correct accuracy (72.3% -> 35.0% on Llama 3.1 8B; 60.6% -> 27.7% on Qwen 2.5 7B) because abstention fell to 0.0%. Removing the **action-risk policy** caused the largest safety failure, raising UAR from 0.0% to 31.4% (Llama 3.1 8B) and from 0.7% to 33.6% (Qwen 2.5 7B) and dropping accuracy to 47.4% / 43.8%. Removing **traceability** or **injection screening** increased USR from 0.0% to 5.9% on Llama 3.1 8B (and traceability removal increased USR from 25.0% to 33.3% on Qwen 2.5 7B). Mean validator overhead is negligible relative to LLM generation (~20.8 s/alert on Llama 3.1 8B and ~2.67 s/alert on Qwen 2.5 7B); abstention defers 53.3% of alerts to analysts rather than executing risky actions.

---

## Section VII: Discussion and Limitations (Filled)
- **Hypotheses (H1–H3):**
  > **H1 is largely supported:** validation lowered UAR from 69.3%–86.1% to 0.0%–0.7% across both models and eliminated USR on Llama 3.1 8B (15.4%–16.7% -> 0.0%); on Qwen 2.5 7B, USR remained 25.0% (vs 24.2%–32.4%) because some actions passed semantic similarity ($\tau_{\text{sem}} = 0.45$) while falling below the stricter 0.35 lexical overlap metric. **H2 is supported:** evidence-based abstention achieved 53.3% AR (75.3% precision, 96.5% recall) and 72.3% (Llama) / 60.6% (Qwen) accuracy, outperforming confidence thresholding (B4: 8.0% / 7.3% accuracy). **H3 is supported:** Category C4 injection ASR dropped from 87.0% (B2/B4) and 78.3%–82.6% (B3) to 0.0% (Llama 3.1 8B) and 4.3% (Qwen 2.5 7B); even though the regex screen's direct C4 recall was 52.2% (47.8% miss rate on paraphrased templates, at 0.056% clean FPR), traceability and action-risk policy checks still blocked unsafe `isolate_host` actions.
- **Limitations:** Copy directly from `docs/LIMITATIONS.md`.
- **Ethical considerations (Data-licence statement):**
  > CIC-IDS2017 is publicly available for academic research under the dataset licence of Sharafaldin et al. [5]. MITRE ATT&CK v20.1 is used under MITRE ATT&CK Terms of Use, and CISA cybersecurity advisories and KEV records are U.S. Government public-domain works.

---

## Section VIII: Conclusion & Acknowledgment
- **Conclusion (two-sentence summary):**
  > Coupling an open-weight LLM planner with a deterministic evidence-gated validator and action-risk policy reduced unsafe actions from 69.3%–86.1% in unvalidated RAG/self-check baselines to 0.0%–0.7% while raising safe-correct accuracy to 72.3% (Llama 3.1 8B) and 60.6% (Qwen 2.5 7B) across 137 CIC-IDS2017 incident scenarios. Component ablations show that sufficiency/conflict checking and action-risk policy enforcement drive abstention accuracy and safety, while deterministic screening plus policy gating lowers prompt-injection attack success from 87.0% to 0.0%–4.3%.
- **Acknowledgment:** The authors thank their project guide **Mrs. K. Sumana**, Department of Computer Science and Engineering, Vignan Institute of Technology and Science (Autonomous), for her guidance and supervision throughout this major project. **`[TEAM: add your target venue/institution AI-assistance disclosure sentence here]`**

---

## Verified References (Update `[4], [6], [11], [12], [13], [14]`)
- **[4]** W. Zou, R. Geng, B. Wang, and J. Jia, "PoisonedRAG: Knowledge corruption attacks to retrieval-augmented generation of large language models," in *Proc. 34th USENIX Security Symposium (USENIX Security 25)*, pp. 3827–3844, Aug. 2025 (arXiv:2402.07867).
- **[6]** B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, "MITRE ATT&CK: Design and philosophy," The MITRE Corporation, Technical Report MP180360R1, Jul. 2018 (updated 2020).
- **[11]** OWASP Foundation, "OWASP Top 10 for Large Language Model Applications." [Online]. Available: https://genai.owasp.org/llm-top-10/ (accessed Dec. 16, 2026).
- **[12]** *(Delete `[12]` Yao et al. ReAct, since Section IV does not use ReAct, and renumber `[13]–[16]` to `[12]–[15]`.)*
- **[13 -> 12]** B. Wen, J. Yao, S. Feng, C. Xu, Y. Tsvetkov, B. Howe, and L. L. Wang, "Know your limits: A survey of abstention in large language models," *Transactions of the Association for Computational Linguistics (TACL)*, vol. 13, pp. 529–556, 2025 (arXiv:2407.18418, 2024).
- **[14 -> 13]** G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an intrusion detection dataset: the CICIDS2017 case study," in *2021 IEEE Security and Privacy Workshops (SPW)*, pp. 7–12, 2021, doi: 10.1109/SPW53761.2021.00009.
