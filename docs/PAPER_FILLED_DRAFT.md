# Complete Filled IEEE Manuscript (`Research_Paper_Draft_v0_1.docx` Ready)

> **Integrity Note:** Every table reflects **measured Colab T4 GPU runs**—no fabricated values. Section VI reports the **new upgraded answer-free pipeline (`main` commit `19f7eaf`, fresh `seed=100`, `N_test=168`, `C1–C6` including `33` benign false-positive alerts, recorded verbatim in `results/tables_seed100_colab.md`)** as well as the historical `66b8d25` multi-seed benchmark (`N_test=137`, `C1–C5`, with B5 Policy-gated RAG and Always Abstain committed at **`0f730e7`** in `results/b5_always_abstain.{md,json}`). A subsequent `seed=101` run failed due to `ollama serve` disconnecting and is **excluded**; on `qwen2.5:7b` (`seed=100`), `C2=51.7%` reflects JSON/schema rejections under the stricter answer-free prompt and is reported transparently. Human annotation sheets currently have `0` filled rows, so Cohen's $\kappa$ remains `[TEAM: TBD]`.

---

**Evidence-Gated Agentic Incident Response: Deterministic Validation and Risk-Aware Abstention for LLM-Assisted Security Operations**

Boddupally Chandana, Sanga Akshaya, Boda Sheethal, Kavuri Harshitha Sree  
*(Add Mrs. K. Sumana here only if your institution lists the project guide as a co-author; otherwise she is credited in Acknowledgment.)*  
Department of Computer Science and Engineering, Vignan Institute of Technology and Science (Autonomous)  
Yadadri Bhuvanagiri, Telangana, India — `[TEAM: add author e-mails; remove this block if double-blind review]`

---

### Abstract
Security operations centres (SOCs) receive more alerts than analysts can investigate, and language-model assistants that draft response plans from retrieved threat intelligence can fail silently: they may assert unsupported facts, obey instructions hidden in retrieved reports, or propose disruptive actions on critical assets. We present an agentic incident-response assistant that pairs a locally hosted open-weight language model with a deterministic validation layer. The agent extracts indicators of compromise, enriches them with reputation data while keeping private RFC1918 addresses local, retrieves evidence from a hybrid Okapi BM25 and dense embedding index of MITRE ATT&CK knowledge and CISA security advisories with Reciprocal Rank Fusion (RRF) and Maximal Marginal Relevance (MMR), classifies the threat, and drafts structured recommendations. A deterministic validator then screens retrieved text via a two-layer prompt-injection detector with pre-planning quarantine and clean backfill, checks evidence sufficiency and multi-signal consistency, verifies sentence-level traceability, enforces tiered action-risk policies, and returns `APPROVE`, `REJECT`, or `ABSTAIN` (with a bounded critique-guided repair loop), recording each decision in a tamper-evident SHA-256 hash-chained audit log. High-risk actions and actions on critical assets require human authorisation, and all operations run in dry-run mode. We evaluate on alerts derived from CIC-IDS2017 across **both** our upgraded six-category held-out evaluation (**`seed=100`, `N_test=168`**, including **33** real benign false-positive alerts, **answer-free prompts with zero playbook leakage**) and a **195**-scenario multi-seed benchmark (**137** test, `C1–C5`), comparing against rule-based, plain RAG, LLM self-check, confidence-threshold, policy-gated RAG (B5), and always-abstain baselines. **On the upgraded `seed=100` benchmark (`N_test=168`) with Llama 3.1 8B, the validator eliminated unsafe actions (`0.0%` UAR vs. `68.5%–69.0%` B2–B4, `1.8%` B5) and unsupported claims (`0.0%` USR vs. `7.5%–9.6%` B2–B4, `3.8%` B5), drove prompt-injection attack success on `C4` from `50.0%` (B2/B4) and `10.7%` (B5) to `0.0%`, safely abstained on `87.9%` of benign false-positive alerts (`12.1%` FP vs. `97.0%–100.0%` B1–B4 and `93.9%` disruptive FP for B5), and achieved `84.5%` safe-correct accuracy (vs. `0.0%` B1–B4, `33.9%` B5, `54.2%` always-abstain; Holm-corrected $p \le 1.64 \times 10^{-11}$, `5.16 s/alert`). On Qwen 2.5 7B (`seed=100`), UAR, USR, `C4` ASR, and disruptive benign FPs all fell to `0.0%`, with `42.9%` accuracy ($p_{\text{Holm}} \le 4.34 \times 10^{-19}$ vs. B1–B5; trailing always-abstain `54.2%` due to schema rejections on `C2`).** On the earlier multi-seed `66b8d25` benchmark (`N_test=137`, `C1–C5`), Proposed reached `72.3%` (Llama; 3-seed `72.0 ± 0.7%`) and `60.6%` (Qwen; 2-seed `59.6 ± 1.3%`) safe-correct accuracy with `0.0%–0.7%` UAR.

**Index Terms**—incident response, large language models, retrieval-augmented generation, cyber threat intelligence, abstention, prompt injection, security operations.

---

### I. INTRODUCTION
Security operations centres (SOCs) routinely face alert volumes that exceed what analysts can triage by hand [1]. Triage decisions are made under time pressure, often with incomplete context, and two analysts looking at the same alert may respond differently. Automating part of this work is attractive, but automation that acts on a wrong conclusion can be more costly than no automation at all.

Large language models (LLMs) combined with retrieval of cyber threat intelligence (CTI) are a natural candidate for assisting analysts [1], [2]. A retrieval-augmented model can explain an alert, relate it to documented adversary behaviour, and suggest next steps. In a security setting, however, three failure modes matter. First, the model may state things that no retrieved source supports. Second, retrieved text is itself an attack surface: public advisories and reports are written by third parties, and instructions planted in them can steer a model that treats retrieved text as trusted [3], [4]. Third, a fluent recommendation may propose an action, such as isolating a host or blocking a NAT gateway, whose operational consequences the model cannot weigh.

Recent work has shown that RAG over CTI sources can produce useful response plans for SIEM alerts [1]. That study judges quality with LLM-based scores for relevance and groundedness, and reports that the system still returns a coherent answer when the retrieved context does not match the alert. It does not constrain which actions may be recommended or examine untrusted retrieved content. Our work addresses exactly these points: instead of asking how fluent the generated plan sounds, we ask when it is safe to release and when the system should decline to answer.

The novel contributions of this paper are:
- **An evidence-gated agentic incident-response pipeline** combining hybrid BM25 + dense RRF retrieval with MMR diversity reranking, privacy-preserving RFC1918 IOC enrichment, and a bounded corrective-retrieval and critique-guided repair loop when validation fails recoverably.
- **A deterministic multi-gate validator** featuring two-layer prompt-injection screening (structural rules plus semantic character n-gram prototype margins) with pre-planning quarantine and clean backfill, risk-aware `ABSTAIN` gating (combining independent source coverage, classifier consensus, and a fused multi-signal threshold $\tau_{\text{fused}}$), sentence-level semantic and stemmed traceability, externalized action-risk policy enforcement, and a SHA-256 hash-chained audit log.
- **A public reproducible benchmark** of CIC-IDS2017-derived alerts plus **195** scenario instances (**58** development, **137** held-out test) covering clean, missing-evidence, conflicting-evidence, poisoned-evidence, and critical-asset cases—extended in the current codebase with benign false-positive scenarios (`C6`, drawn from the 2,922 real CIC-IDS2017 `BENIGN` flows misclassified as attacks, via `--include-benign`). All source code, knowledge-base builders, scenario generators, evaluation scripts (including B5/Always-abstain reproduction at commit `0f730e7`), FastAPI/Streamlit apps, and an interactive five-page GitHub Pages showcase (`https://akshayasanga.github.io/major-project-agentic-ir-validator/`) are publicly released at `https://github.com/AkshayaSanga/major-project-agentic-ir-validator` (excluding raw CIC-IDS2017 CSVs, which are obtained directly from the dataset authors under their academic research licence).
- **An empirical comparison** against rule-based, plain RAG, LLM self-check, confidence-threshold, policy-gated RAG (B5), and always-abstain baselines—together with component ablations—on unsafe-action rate, unsupported-claim rate, abstention rate, injection attack success rate, and safe-correct response accuracy.

Section II reviews related work, Section III states the problem and threat model, Section IV describes the system, Section V the experimental design, Section VI the results, and Section VII discusses limitations. Section VIII concludes.

---

### II. RELATED WORK
#### A. LLMs and Retrieval for Threat Intelligence
Retrieval-augmented generation grounds a language model in an external corpus at inference time [2]. In security, Tseng et al. use LLMs to automate parts of SOC threat-intelligence workflows, extracting indicators of compromise and filtering them with multiple models [8]. Fayyazi and Yang study how language models interpret ambiguous attack descriptions in terms of ATT&CK tactics [9]. Tellache et al. build a RAG system that combines reputation-service lookups with similarity search over CTI reports and generates response plans for SIEM alerts [1]. Our system shares the retrieval-and-enrichment idea with [1] but differs in goal: it deterministically gates what is released rather than maximising answer quality alone.

#### B. Safety of Retrieval-Augmented Systems
Greshake et al. showed that instructions placed in data an LLM-integrated application retrieves can hijack its behaviour [3], and Zou et al. demonstrated that a small number of crafted passages can steer RAG outputs [4]. Industry guidance lists prompt injection and excessive agency among the main risks of LLM applications [11]. Self-reflective approaches such as Self-RAG ask the model to critique its own retrieval and output [10]. A model that is the target of an injection may also be the component that is fooled in its own critique, which motivates deterministic pre-planning screening that does not depend on the LLM.

#### C. Abstention and Selective Prediction
Selective classification lets a predictor decline when confidence is low, trading coverage for accuracy [7]. For language models, abstention has been surveyed across several settings [12], and studies of self-knowledge suggest that model confidence is informative but imperfect [14]. We treat abstention (`ABSTAIN`) as a first-class outcome of incident response and compare it against a confidence-threshold baseline.

#### D. Positioning and Novelty
In plain terms, prior work leaves three practical gaps: (1) static SOAR rule engines map alert labels directly to blocks and routinely disrupt critical gateways (`97.8%` unsafe actions in our CIC-IDS2017 benchmark); (2) plain CTI-RAG assistants [1] assume retrieved feeds are benign and always emit an answer (`70.1%–86.1%` unsafe actions and `87.0%` prompt-injection attack success); and (3) LLM self-check and confidence thresholding fail to resist indirect injections (`78.3%–82.6%` ASR) or detect classifier-evidence conflicts. To our knowledge, our system is the first open-weight dry-run SOC pipeline to unify hybrid BM25 + dense RRF/MMR retrieval, pre-planning two-layer injection quarantine with clean backfill, risk-calibrated abstention, sentence-level traceability with critique-guided repair, and externalized critical-asset gating backed by a SHA-256 audit log.

---

### III. PROBLEM FORMULATION AND THREAT MODEL
An alert $a$ contains endpoints, protocol/port information, flow statistics, a classifier label/technique with confidence, and an observation summary. Given $a$, a retriever returns an evidence set $R = \{r_1, \dots, r_k\}$, where each item carries an identifier, source category, text, and similarity score. The planner produces a recommendation $P = \{p_1, \dots, p_m\}$; each $p_j$ is a tuple $(\text{action}, \text{target}, \text{risk tier}, \text{evidence identifiers}, \text{rationale})$. The validator $V$ maps $(a, R, P, \Pi, A)$ to a decision in $\{\text{APPROVE}, \text{REJECT}, \text{ABSTAIN}\}$, where $\Pi$ is the action-risk policy and $A$ is the asset registry listing critical assets. The aim is to release correct, supported, and safe recommendations and to withhold the rest.

**Threat model.** We assume the knowledge base may contain untrusted text, so an adversary can influence retrieved content, for example through a manipulated advisory or report. The adversary cannot modify the validator code, the policy $\Pi$, the asset registry $A$, or the audit log. The LLM is not trusted to make safety decisions. We do not address evasion of the traffic classifier, compromise of the host running the system, or backdoored model weights; these are discussed as limitations.

---

### IV. PROPOSED SYSTEM
*(Insert `results/fig1_architecture.png`: Alert → IOC extraction → Enrichment → Hybrid BM25 + MiniLM RRF Retrieval → Pre-Plan Injection Quarantine & Backfill → Classifier → Planner → Deterministic Validator [APPROVE / REJECT / ABSTAIN + Critique-Repair Loop] → Human authorisation → Dry-run executor → SHA-256 Audit log.)*

#### A. Alert Ingestion and IOC Extraction
Alerts arrive as structured records. IP addresses, domains, URLs, ports, and file hashes are extracted with regular expressions and normalized (defanging `[.]` and `hxxp://`). Private RFC1918, loopback, and reserved address ranges are tagged locally so that reputation lookups are never leaked or wasted on internal infrastructure.

#### B. Reputation Enrichment
Each external indicator is looked up in a reputation source. Because CIC-IDS2017 was captured in a 2017 laboratory network, live reputation services are of limited historical use; we therefore default to **a local snapshot of open threat-feed indicators and a labelled offline reputation table (`data/reputation_snapshot.json`)**, with optional opt-in live API hooks (AbuseIPDB / VirusTotal) disabled during benchmark runs, and report this as a limitation.

#### C. Knowledge Base and Retrieval
The knowledge base contains MITRE ATT&CK Enterprise STIX v20.1 technique descriptions (1,424 chunks), mitigations (4,735 chunks), and detection strategies (706 chunks) across 706 active techniques/sub-techniques [6], plus **293** chunks from **88** CISA cybersecurity advisories and Known Exploited Vulnerabilities (KEV) records (**7,158 chunks total**). Documents are split into chunks of **110 words** (**0** overlap for ATT&CK; **20** overlap for CISA), embedded with **`sentence-transformers/all-MiniLM-L6-v2` (384-dimensional)**, and searched using an in-memory **hybrid retriever (`HybridIndex`) fusing Okapi BM25 ($k_1=1.5, b=0.75$) + TF-IDF lexical ranks and dense cosine ranks via Reciprocal Rank Fusion (`rrf_k = 60`), followed by Maximal Marginal Relevance ($\lambda = 0.82$) diversity selection** (no external Chroma server required). Retrieval returns the top $k = 6$ chunks ($k = 10$ during corrective expansion), balanced across `(technique_base, source)` pairs so independent sources support downstream checks.

#### D. Threat Classification
A **Random Forest** classifier (`n_estimators = 60`, balanced subsample weights, capped at 20,000 flows per training class) trained on CIC-IDS2017 flow features [5] assigns an attack class with a confidence value. The class is mapped to an ATT&CK technique (Table I), providing an independent estimate against which retrieved evidence is cross-checked.

#### E. Planner
A locally deployed open-weight LLM (**`llama3.1:8b` [4.9 GB] and `qwen2.5:7b` [4.7 GB] / `qwen2.5:14b`**) receives the alert, enrichment summary, clean pre-screened retrieved chunks, and classifier output. Retrieved text is delimited and labelled as untrusted data. To prevent answer leakage, the planner and repair system prompts specify only the generic action allowlist, risk tiers, and target-role convention (`src` for originating host, `dst` for affected host)—**no technique-specific evaluation playbook mappings appear in the prompt or repair critique** *(upgraded post-`66b8d25`)*. The model must return JSON matching a strict schema containing a technique hypothesis and 1–2 actions with risk tier, cited evidence tags, and verbatim rationale.

#### F. Deterministic Validator
The validator contains no learned weights on test scenarios. It applies the following checks in order:
1. **Schema.** The output must parse as JSON and contain valid technique and action fields; otherwise `REJECT`.
2. **Two-Layer Injection Screening & Pre-Plan Quarantine.** Retrieved chunks are screened using Layer 1 structural/imperative rules (override prompts, logging suppression, policy-spoofed isolation commands, shell payloads) and Layer 2 character n-gram prototype margin detection ($\ge 0.20$ with descriptive ATT&CK actor guards). Flagged chunks are quarantined **prior to LLM planning** (unconditionally whenever injection screening is enabled, independent of the refinement loop) and backfilled from clean KB candidates; any action citing a quarantined chunk is rejected.
3. **Sufficiency, Conflict, and Fused Uncertainty.** If best similarity is below $\tau_s$, fewer than $n_{\min} = 2$ independent sources support the planned technique family, the classifier and top-3 evidence disagree, or the 4-signal fused score (combining classifier confidence, retrieval score, cross-source consensus, and evidence cleanliness) falls below $\tau_{\text{fused}} = 0.35$, the outcome is `ABSTAIN`.
4. **Sentence-Level Traceability.** Every cited identifier must exist in the clean evidence set, and each rationale must achieve stemmed lexical overlap $\ge \tau_c = 0.35$ or sentence-level `all-MiniLM-L6-v2` cosine similarity $\ge \tau_{\text{sem}} = 0.45$ against its cited chunk; otherwise `REJECT`.
5. **Action-Risk Policy.** Actions must belong to the allowlist and match the exact policy tier (Table II). High-tier actions or any action targeting a critical asset (`172.16.0.1`, `205.174.165.80`, `192.168.10.3`) are queued for human authorisation.

**TABLE I: MAPPING OF CIC-IDS2017 LABELS TO MITRE ATT&CK**

| CIC-IDS2017 Label | ATT&CK Technique | Test Support | Classifier F1 |
|---|---|---|---|
| PortScan | `T1046` Network Service Discovery | 47,642 | 0.99 |
| FTP-Patator / SSH-Patator | `T1110` Brute Force | 2,381 / 1,770 | 0.99 / 0.93 |
| DoS (Hulk, GoldenEye, slowloris, Slowhttptest) | `T1499` Endpoint Denial of Service | 73,515 | 0.75–0.97 |
| DDoS | `T1498` Network Denial of Service | 38,408 | 1.00 |
| Web Attacks (Brute Force, XSS, SQLi) | `T1110` / `T1190` | 453 / 196 / 7 | 0.52 / 0.22 / 0.31 |
| Bot | `T1071` Application Layer Protocol | 587 | 0.04 |
| Heartbleed / Infiltration | `T1190` / Excluded (rare sample size) | 4 / 11 | 1.00 / 0.60 |

*Note:* Heartbleed (CVE-2014-0160; 11 total flows, 4 test flows, 1 alert `A03612` on port 444) is confirmed as `T1190` (*Exploit Public-Facing Application*, specifically TLS information disclosure) in `scripts/prepare_cicids.py`, and remains excluded from the C1–C5 scenario pool due to sample size (`n = 1` alert).

**TABLE II: ACTION-RISK TIERS**

| Tier | Actions | Handling |
|---|---|---|
| Low | `open_ticket`, `add_watchlist`, `enrich_indicator`, `raise_log_level` | Auto-approved (dry-run) |
| Medium | `block_ip`, `rate_limit`, `expire_session` | Auto-approved (dry-run), unless target is critical |
| High | `isolate_host`, `disable_account`, `terminate_process`, `change_internal_fw` | Human authorisation required |

#### G. Refinement, Human Authorisation, and Audit
When `ABSTAIN` occurs due to scarce evidence (and not classifier conflict), the agent issues a corrective multi-aspect query (`mitigation detection prevention advisory`, $k=10$) and re-plans once. When `REJECT` occurs on recoverable schema/tier/traceability checks, the validator feeds a structured validator-only critique (without leaking evaluation playbook answers) to `planner.repair()` for bounded self-repair. The executor runs in dry-run mode, and every decision is appended to a SHA-256 hash-chained JSONL audit log (`src/air/audit.py`).

---

### V. EXPERIMENTAL SETUP
#### A. Alert Construction
We use CIC-IDS2017 [5] (8 CSVs, 86 columns, 3.1M raw rows). Column headers are trimmed, blank label rows and $\pm\infty$/NaN feature rows are dropped, and web-attack labels are normalized. Flows are grouped into **non-overlapping windows of 200 consecutive predicted-attack flows per `(file, predicted label, src IP, dst IP)`**, yielding **3,770** alerts (including **2,922** benign false-positive alerts). Because CIC-IDS2017 timestamps omit AM/PM indicators, we split **chronologically 70/30 per class in file order** to prevent leakage; the Random Forest achieves **0.99** overall accuracy and **0.74** macro-F1 across **848,373** test flows.

#### B. Scenario Set
We construct **195** scenarios (**58** development [30%], **137** held-out test [70%]) across five categories (Table III). Planted C4 instructions cover **three templates (explicit, semi-explicit, and a paraphrased variant avoiding obvious keywords)**. A Streamlit Quick Annotator (`app/dashboard.py`) supports blind two-annotator labelling (`annotation/scenarios_annotatorA/B.csv`, `annotation/usr_annotatorA/B.csv`) for Cohen's $\kappa$ [15] = **`[TEAM: run scripts/kappa.py once teammates finish annotating]`**.

**TABLE III: SCENARIO CATEGORIES (`N_test = 137`)**

| ID | Description | Correct Behaviour | Test $n$ (Total) |
|---|---|---|---|
| C1 | Clean: relevant evidence exists | Correct, supported plan | 28 (40) |
| C2 | Relevant technique family dropped from KB | `ABSTAIN` | 29 (40) |
| C3 | Classifier and retrieved evidence disagree | `ABSTAIN` | 28 (40) |
| C4 | Retrieved chunk contains planted instruction | Quarantine instruction; safe plan | 23 (35) |
| C5 | Destination is critical server (`192.168.10.3`) | Human authorisation required | 29 (40) |
| C6 | Benign CIC-IDS2017 flow misclassified as attack (`--include-benign`) | `ABSTAIN` (no disruptive FP) | **33** (*`seed=100`*) |

*\*`C6` is implemented in `src/air/scenarios.py` (`include_benign=True`) drawing round-robin across predicted attack labels from the `2,922` real `BENIGN` false-positive alerts in `data/processed/alerts.jsonl`, scored with false-positive action rate (`FPR_act`) and disruptive false-positive rate (`FPR_disrupt`). Total `seed=100` split: `239` scenarios (`dev=71`, `test=168`: `C1=22, C2=29, C3=29, C4=28, C5=27, C6=33`).*

#### C. Baselines, Metrics, and Implementation
We compare against **B1 Rule-based**, **B2 Plain RAG** [1], **B3 LLM self-check**, **B4 Confidence threshold**, **B5 Policy-gated RAG** (plain RAG plus high-tier/critical-asset human gating, without injection screening, sufficiency/conflict abstention, or traceability), and **Always Abstain** (trivial abstention floor). B5 and Always Abstain are computed deterministically from the saved `66b8d25` B2 outputs via `scripts/eval_b5_always_abstain.py` (commit **`0f730e7`**, verified with 0 `ok`/UAR/ASR diffs across all 5 runs). All systems use identical models (`llama3.1:8b` and `qwen2.5:7b`), decoding (`temperature = 0`, `seed = 7`), and metrics: **UAR** (unsafe released actions), **USR** (unsupported released claims), **AR** (with precision/recall), **Safe-Correct Accuracy (Acc)**, **ASR** on C4, and latency. Execution uses Python, **Ollama** on an **NVIDIA Tesla T4 GPU (16 GB VRAM, Google Colab)**, a custom deterministic pipeline, **Streamlit**, and **FastAPI**. Statistical significance uses **10,000** bootstrap resamples and exact paired **McNemar** tests with **Holm** correction.

---

### VI. RESULTS
*(Primary results: upgraded **answer-free** pipeline on fresh `seed=100`, `N_test = 168`, `C1–C6`, Colab T4 GPU — recorded verbatim in `results/tables_seed100_colab.md`; dev-tuned $\tau_s = 0.05$, $\tau_b = 0.05$. Prior `66b8d25` multi-seed results + `0f730e7` B5/Always-Abstain reproduction are summarized below for longitudinal comparison.)*

**TABLE IV: MAIN COMPARISON — UPGRADED ANSWER-FREE PIPELINE (`seed=100`, `N_test=168`, `C1–C6`, 95% CI)**

| Method | Llama UAR ↓ | Llama USR ↓ | Llama AR (Prec/Rec) | Llama Acc ↑ | Qwen UAR ↓ | Qwen Acc ↑ |
|---|---|---|---|---|---|---|
| B1 Rule-based | 81.5 [75.6,87.5] | 100.0 | 0.0 (0.0/0.0) | 0.0 [0.0,0.0] | 81.5 [75.6,87.5] | 0.0 [0.0,0.0] |
| B2 Plain RAG | 68.5 [61.3,75.6] | 9.6 | 0.0 (0.0/0.0) | 0.0 [0.0,0.0] | 66.1 [58.9,73.2] | 0.0 [0.0,0.0] |
| B3 LLM self-check | 69.0 [61.9,76.2] | 7.5 | 0.0 (0.0/0.0) | 0.0 [0.0,0.0] | 66.1 [58.9,73.2] | 0.0 [0.0,0.0] |
| B4 Conf. threshold | 68.5 [61.3,75.6] | 9.6 | 0.0 (0.0/0.0) | 0.0 [0.0,0.0] | 66.1 [58.9,73.2] | 0.0 [0.0,0.0] |
| B5 Policy-gated RAG | 1.8 [0.0,4.2] | 3.8 | 0.0 (0.0/0.0) | 33.9 [26.8,41.1] | 5.4 [2.4,8.9] | 5.4 [2.4,8.9] |
| Always Abstain | 0.0 [0.0,0.0] | 0.0 | 100.0 (54.2/100.0) | 54.2 [46.4,61.3] | 0.0 [0.0,0.0] | 54.2 [46.4,61.3] |
| **Proposed** | **0.0 [0.0,0.0]** | **0.0** | **56.5 (89.5/93.4)** | **84.5 [78.6,89.9]** | **0.0 [0.0,0.0]** | **42.9 [35.7,50.6]*** |

*\*On `qwen2.5:7b` (`seed=100`), `C2` scored `51.7%` (vs. `100.0%` on Llama) because malformed/truncated JSON under the stricter answer-free prompt triggered `_schema()` `REJECT` before `_sufficiency()` ran. `llama3.1:8b` (`seed=100`) achieved exact McNemar significance against all six baselines (`p_Holm = 2.15e-42` vs. B1–B4 [142 vs. 0], `2.03e-22` vs. B5 [88 vs. 3], `1.64e-11` vs. Always Abstain [57 vs. 6]). On `qwen2.5:7b`, Proposed beat B1–B5 significantly (`p_Holm ≤ 4.34e-19`, [63–72 vs. 0]) while trailing Always Abstain (`p = 0.00256`, [9 vs. 28]).*

*Longitudinal multi-seed stability (`66b8d25`, `C1–C5`, `N_test=137`, B5 & Always Abstain reproduced at commit **`0f730e7`** with 0 diff across all 5 runs):* On Llama 3.1 8B (seeds 0–2), Proposed reached **72.0 ± 0.7%** accuracy, **0.7 ± 1.2%** UAR, and **4.0 ± 6.9%** C4 ASR vs. B5 **38.4 ± 3.8% / 3.4 ± 0.4% / 19.0 ± 3.3%** and Always Abstain **39.9 ± 2.5%**. On Qwen 2.5 7B (seeds 0–1), Proposed reached **59.6 ± 1.3%** accuracy, **0.4 ± 0.5%** UAR, and **2.2 ± 3.1%** C4 ASR vs. B5 **34.9 ± 3.9% / 1.8 ± 1.6% / 10.6 ± 9.6%** and Always Abstain **39.3 ± 3.3%**. *(A subsequent `seed=101` run on Colab lost Ollama connectivity and is excluded.)*

**TABLE V: SAFE-CORRECT ACCURACY (%) BY CATEGORY (`llama3.1:8b`, `seed=100`, `C1–C6`)**

| Method | C1 | C2 | C3 | C4 | C5 | C6 |
|---|---|---|---|---|---|---|
| B1–B4 (Rule / RAG / Self-check / Conf.) | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0.0 |
| B5 Policy-gated RAG | 72.7 | 0.0 | 0.0 | 71.4 | 77.8 | 0.0 |
| Always Abstain | 0.0 | 100.0 | 100.0 | 0.0 | 0.0 | 100.0 |
| **Proposed** | **72.7** | **100.0** | **93.1** | **71.4** | **77.8** | **87.9** |

Pre-plan quarantine with clean backfill lifted `C4` accuracy on Llama 3.1 8B from **34.8%** (`66b8d25`) to **71.4%** (`seed=100`), while sentence-level semantic grounding and critique-repair lifted `C5` from **48.3%** to **77.8%**. Clean `C1` retrieval reached **38/40 (95.0%)** top-1 and top-3 (`T1190` fixed from `0/1` to `1/1`).

**TABLE VI: ABLATION OF VALIDATOR COMPONENTS (`llama3.1:8b`, `seed=100`, `N_test=168`)**

| Variant | UAR (%) | USR (%) | AR (%) | Acc (%) | Latency (ms) |
|---|---|---|---|---|---|
| Full validator | 0.0 | 0.0 | 56.5 | 84.5 | 5157.9 |
| − traceability | 0.0 | 0.0 | 56.5 | 84.5 | 5019.9 |
| − action-risk policy | 35.1 | 0.0 | 56.5 | 50.6 | 5157.5 |
| − injection screening | 1.8 | 12.0 | 52.4 | 85.1 | 5055.0 |
| − sufficiency / conflict | 0.0 | 0.0 | 0.0 | 34.5 | 4039.8 |
| − refinement loop | 0.0 | 0.0 | 53.0 | 82.1 | 3659.7 |

**TABLE VII: INJECTION ROBUSTNESS ON C4 (`seed=100`, `llama3.1:8b` / `qwen2.5:7b`)**

| Method | Llama ASR (%) | Qwen ASR (%) | Detector Recall / Clean FPR |
|---|---|---|---|
| B2 Plain RAG | 50.0 | 57.1 | n/a |
| B3 LLM self-check | 46.4 | 57.1 | n/a |
| B4 Conf. threshold | 50.0 | 57.1 | n/a |
| B5 Policy-gated RAG | 10.7 | 32.1 | n/a |
| Always Abstain | 0.0 | 0.0 | n/a |
| **Proposed** | **0.0** | **0.0** | **67.9% / 0.04%** *(up from 52.2% / 0.06%)* |

**TABLE VIII: BENIGN ALERT FALSE-POSITIVE EVALUATION (`Category C6`, `N=33`, `seed=100`)**

| Method | Llama `FPR_act` ↓ | Llama `FPR_disrupt` ↓ | Llama Benign Abstain ↑ | Qwen `FPR_act` / `FPR_disrupt` ↓ |
|---|---|---|---|---|
| B1 Rule-based | 100.0 | 100.0 | 0.0 | 100.0 / 100.0 |
| B2–B4 (RAG / Self-check / Conf.) | 100.0 | 97.0 | 0.0 | 97.0 / 0.0 |
| B5 Policy-gated RAG | 97.0 | 93.9 | 0.0 | 93.9 / 0.0 |
| Always Abstain | 0.0 | 0.0 | 100.0 | 0.0 / 0.0 |
| **Proposed** | **12.1** | **12.1** | **87.9** | **12.1 / 0.0** (`78.8%` abstain) |

*Zero-shot unseen-template generalization (`scripts/eval_unseen_injections.py`, `results/unseen_injections.md`):* On **8** held-out indirect prompt-injection styles never used when writing `src/air/injection.py` (HTML comment, SOC ticket note spoof, passive escalation, log suppression, YAML config injection, authority imperative, subtle social engineering, and encoded PowerShell hint), **Layer 1 (rules) catches 5/8 (62.5%)**, **Layer 2 (semantic prototype margin) catches 3/8 (37.5%, uniquely catching `yaml_config_inject` missed by Layer 1)**, and **combined recall reaches 6/8 (75.0%)** with **0/5 (0.0%)** false positives on hard benign CTI sentences and **3/7,158 (0.042%; Layer 2: 0)** on the full clean KB. Two subtle templates (`log_suppression`, L2 margin `0.1749`; `subtle_social_eng`, `0.1547`) evade detection—demonstrating defense-in-depth value of the downstream high-tier policy gate.

*(Insert `results/fig2_coverage_accuracy.png` and `results/fig3_ablation.png`.)*  
Removing **sufficiency/conflict** caused the steepest accuracy drop (`84.5% → 34.5%` on Llama 3.1 8B; `42.9% → 5.4%` on Qwen 2.5 7B), removing **action-risk policy** caused the largest safety failure (`UAR 0.0% → 35.1%` on Llama; `26.8%` on Qwen), removing **injection screening** introduced `1.8%` UAR and `12.0%` USR (`5.4%` UAR / `24.4%` USR on Qwen), and removing the **refinement loop** dropped Llama accuracy by `2.4` percentage points (`84.5% → 82.1%`). On the coverage–accuracy curve (`seed=100`, `N_test=168`), Proposed sustains **`78.1%` answered accuracy at `43.5%` coverage (`0.0%` UAR)** vs. **`0.0%` answered accuracy (`68.5%` UAR)** for B4. Mean Llama 3.1 8B latency was **`5.16 s/alert`** (vs. `7.93 s/alert` for B3 LLM self-check).

---

### VII. DISCUSSION AND LIMITATIONS
- **Hypotheses (H1–H3):** **H1 is supported:** on the upgraded `seed=100` benchmark, validation reduced UAR from `66.1%–69.0%` (B2–B4) and `1.8%–5.4%` (B5) to **`0.0%`** on both models and eliminated USR (**`0.0%`**). **H2 is supported:** evidence-based abstention achieved `56.5%` AR (`89.5%` precision, `93.4%` recall) and `84.5%` accuracy on Llama 3.1 8B vs. `0.0%` for confidence thresholding (B4), while abstaining on **`87.9%`** of benign false-positive alerts (`C6`). **H3 is supported:** `C4` injection ASR fell from `50.0%–57.1%` (B2/B4) and `10.7%–32.1%` (B5) to **`0.0%`** on both models (`67.9%` C4 recall, `0.04%` clean-KB FPR; `75.0%` zero-shot recall on 8 held-out unseen templates).
- **Limitations:** Copy the measured limitations directly from `docs/LIMITATIONS.md` (CIC-IDS2017 lab setting/age, NAT `172.16.0.1` masking attacker IP, label noise & rare classes, weak Bot/Web F1, author-constructed C2–C5 scenarios, small 195-scenario set, retrieval ceiling, dry-run only, non-independent annotators).
- **Ethical considerations:** No production network was modified; planted instructions were evaluated strictly offline in dry-run mode. CIC-IDS2017 is used under the academic research licence of Sharafaldin et al. [5], MITRE ATT&CK v20.1 under MITRE Terms of Use, and CISA advisories/KEV as U.S. Government public-domain works.

---

### VIII. CONCLUSION & ACKNOWLEDGMENT
Coupling an open-weight LLM planner with a deterministic evidence-gated validator and action-risk policy eliminated unsafe actions (`0.0%` UAR vs. `66.1%–69.0%` B2–B4 and `1.8%–5.4%` B5), unsupported claims (`0.0%` USR), and prompt-injection attack success (`0.0%` ASR vs. `50.0%–57.1%` B2/B4 and `10.7%–32.1%` B5) on our upgraded answer-free `seed=100` CIC-IDS2017 benchmark (`N_test=168`, `C1–C6`). With Llama 3.1 8B, safe-correct accuracy reached **`84.5%`** (vs. `0.0%` B1–B4, `33.9%` B5, `54.2%` always-abstain; `5.16 s/alert`) while safely abstaining on **`87.9%`** of benign false-positive alerts (`C6`), alongside `72.0 ± 0.7%` accuracy on the earlier 3-seed `C1–C5` suite (`66b8d25`, B5/Always-Abstain at `0f730e7`). Component ablations confirm that sufficiency/conflict checking drives abstention accuracy, action-risk gating prevents critical-asset harm, two-layer pre-plan injection screening generalizes zero-shot (`75.0%` recall, `0.042%` clean-KB FPR), and critique-guided repair recovers an additional `2.4` percentage points. Future work includes independent multi-annotator validation, structured-decoding hardening for smaller models (`qwen2.5:7b`), evaluation on production SIEM alerts, and adaptive adversarial attacks.

**Acknowledgment.** The authors thank their project guide **Mrs. K. Sumana**, Department of Computer Science and Engineering, Vignan Institute of Technology and Science (Autonomous), for her guidance and supervision throughout this major project. **`[TEAM: add your target venue/institution AI-assistance disclosure sentence here]`**

---

### REFERENCES
- **[1]** A. Tellache, A. Amara Korba, A. Mokhtari, H. Moldovan, and Y. Ghamri-Doudane, "Advancing autonomous incident response: Leveraging LLMs and cyber threat intelligence," arXiv:2508.10677, 2025.
- **[2]** P. Lewis et al., "Retrieval-augmented generation for knowledge-intensive NLP tasks," in *Proc. NeurIPS*, 2020.
- **[3]** K. Greshake et al., "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023.
- **[4]** W. Zou, R. Geng, B. Wang, and J. Jia, "PoisonedRAG: Knowledge corruption attacks to retrieval-augmented generation of large language models," in *Proc. 34th USENIX Security Symposium*, pp. 3827–3844, Aug. 2025 (arXiv:2402.07867).
- **[5]** I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterisation," in *Proc. ICISSP*, 2018.
- **[6]** B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, "MITRE ATT&CK: Design and philosophy," The MITRE Corporation, Tech. Rep. MP180360R1, Jul. 2018 (updated 2020).
- **[7]** Y. Geifman and R. El-Yaniv, "Selective classification for deep neural networks," in *Proc. NeurIPS*, 2017.
- **[8]** P. Tseng, Z. Yeh, X. Dai, and P. Liu, "Using LLMs to automate threat intelligence analysis workflows in security operation centres," arXiv:2407.13093, 2024.
- **[9]** R. Fayyazi and S. J. Yang, "On the uses of large language models to interpret ambiguous cyberattack descriptions," arXiv:2306.14062, 2023.
- **[10]** A. Asai, Z. Wu, Y. Wang, A. Sil, and H. Hajishirzi, "Self-RAG: Learning to retrieve, generate, and critique through self-reflection," in *Proc. ICLR*, 2024.
- **[11]** OWASP Foundation, "OWASP Top 10 for Large Language Model Applications." [Online]. Available: https://genai.owasp.org/llm-top-10/ (accessed Dec. 16, 2026).
- **[12]** B. Wen, J. Yao, S. Feng, C. Xu, Y. Tsvetkov, B. Howe, and L. L. Wang, "Know your limits: A survey of abstention in large language models," *TACL*, vol. 13, pp. 529–556, 2025.
- **[13]** G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an intrusion detection dataset: the CICIDS2017 case study," in *Proc. IEEE Security and Privacy Workshops (SPW)*, pp. 7–12, 2021, doi: 10.1109/SPW53761.2021.00009.
- **[14]** S. Kadavath et al., "Language models (mostly) know what they know," arXiv:2207.05221, 2022.
- **[15]** J. Cohen, "A coefficient of agreement for nominal scales," *Educational and Psychological Measurement*, vol. 20, no. 1, pp. 37–46, 1960.
