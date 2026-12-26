# Gate or Abstain? Separating Action Policy from Evidence Validation in LLM-Assisted Security Incident Response

> **Draft Status (`main`):** All real-LLM tables come verbatim from measured Colab T4 GPU runs — **no fabricated numbers**. Two-annotator blind agreement results are filled from the saved genuine CSVs in `annotation/` via `scripts/kappa.py` (see Section V.A). Remove this status note before final IEEE PDF export.

**Boddupally Chandana, Sanga Akshaya, Boda Sheethal, and Kavuri Harshitha Sree**  
Department of Computer Science and Engineering, Vignan Institute of Technology and Science (Autonomous)  
Yadadri Bhuvanagiri, Telangana, India  
`chandanaboddupally2389@gmail.com`, `sangaakshaya7@gmail.com`, `bodasheethal@gmail.com`, `harshithasree2005@gmail.com`

---

### Abstract
LLM assistants that draft incident-response plans can recommend disruptive actions, follow poisoned threat intelligence, or answer without adequate evidence. We study a dry-run pipeline pairing a local open-weight model (`llama3.1:8b` or `qwen2.5:7b`) with a deterministic validator (schema, two-layer prompt-injection screening with pre-planning quarantine and clean backfill, evidence sufficiency and classifier consistency, sentence-level traceability, and tiered action-risk policy), and separate the effect of its action policy from that of its evidence checks. Across **three seeds (`100, 101, 102`) on an answer-free six-category CIC-IDS2017 benchmark** (`N_test = 168` per seed, `N_pooled = 504`, including benign false-positive alerts `C6`, zero playbook hints, dev-tuned `tau_s = 0.05, tau_b = 0.05, tau_c = 0.35`), a static policy gate alone (B5) cut unsafe-action rate (UAR) from `71.2 ± 1.9%` to `1.6 ± 0.3%` on Llama and from `71.6 ± 2.7%` to `3.6 ± 1.8%` on Qwen, while the full validator reached **`0.0 ± 0.0%` UAR, `0.0 ± 0.0%` unsupported-claim rate (USR), and `0.0 ± 0.0%` prompt-injection attack success (ASR)** on both models (vs. `13.1 ± 3.5%` and `29.9 ± 16.9%` exposed-C4 ASR for B5, and `78.7 ± 6.7%` / `85.4 ± 1.1%` for plain RAG). Safe-correct accuracy rose to **`83.9 ± 0.6%`** on Llama (vs. `35.9 ± 1.5%` B5, `52.2 ± 2.5%` always abstaining; pooled `p_Holm ≤ 9.39 × 10^{-35}`) and **`57.1 ± 2.6%`** on Qwen (vs. `8.7 ± 0.9%` B5, `52.2 ± 2.5%` always abstaining; pooled `p_Holm = 1.55 × 10^{-3}`, though `p_Holm = 0.115` on `seed=100` alone). On alerts from seeds `101` and `102` whose base alert IDs never appeared in `seed=100` (`N = 213` pooled), Proposed reached `93.4%` (Llama) and `61.0%` (Qwen) safe-correct accuracy with `0.0%` UAR/ASR. On an earlier five-category attribution benchmark (`N_test = 137`), policy-only gating likewise dominated UAR reduction while evidence checks drove abstention gains at an analyst-workload cost. Injection screening caught **`100.0%` of retrieved poisoned chunks on the 3 known templates** (`19/19`, `22/22`, `21/21` across seeds; `19/28, 22/30, 21/28 = 67.9%–75.0%` over all C4 because `7–9` chunks fell outside top-6 and none returned in later rounds), and **`75.0%` (`6/8`) on unseen templates** at `0.042%` clean-KB FPR (`3/7,158`). Independent author-team double annotation yielded technique $\kappa = 0.661$, USR-claim $\kappa = 0.712$, and `should_abstain` $\kappa = 0.160$ (`74.0%` agreement, `PABAK = 0.480`). All gains carry analyst-workload costs and are measured only on constructed CIC-IDS2017 scenarios.

**Index Terms**—incident response, large language models, retrieval-augmented generation, cyber threat intelligence, abstention, prompt injection, security operations.

---

### I. INTRODUCTION
Security operations centres (SOCs) routinely face alert volumes that exceed what analysts can triage by hand [1]. Triage decisions are made under time pressure, often with incomplete context, and two analysts looking at the same alert may respond differently. Automating part of this work is attractive, but automation that acts on a wrong conclusion can be more costly than no automation at all.

Large language models (LLMs) combined with retrieval of cyber threat intelligence (CTI) are a natural candidate for assisting analysts [1], [2]. A retrieval-augmented model can explain an alert, relate it to documented adversary behaviour, and suggest next steps. Three failure modes matter in security. The model may state things that no retrieved source supports. Retrieved text is itself an attack surface, because instructions planted in third-party reports can steer a model [3], [4]. And a fluent recommendation may propose an action, such as isolating a host or blocking a NAT gateway, whose operational consequences the model cannot weigh.

Recent work shows that RAG over CTI sources can produce useful response plans for SIEM alerts [1], evaluated via automated LLM-based assessment cross-validated by cybersecurity experts. We ask a different question: **when is a plan safe to release, and which safeguard is responsible?** A deterministic action policy is simple to build, whereas evidence checks and abstention are more complex. Reporting only their combined effect can credit the complex parts with safety that the simple part already provides. We therefore study:
- **(RQ1)** How much of the safety gain comes from the action policy alone?
- **(RQ2)** What do evidence sufficiency, conflict, traceability, and pre-planning injection checks add—including on benign false-positive alerts and answer-free prompts?
- **(RQ3)** What do these safeguards cost in analyst workload and coverage?

This paper makes the following contributions:
1. **Pipeline.** We implement a dry-run incident-response pipeline with a locally hosted open-weight LLM, hybrid BM25 + dense RRF/MMR retrieval, unconditional two-layer pre-plan injection quarantine with clean backfill, answer-free planner/repair prompts (zero playbook leakage), and a deterministic validator returning `APPROVE`, `REJECT`, or `ABSTAIN` with a SHA-256 hash-chained audit log.
2. **Scenario benchmark with benign false positives.** We release **195** labelled scenarios (`58` dev, `137` test, `C1–C5`) from CIC-IDS2017 alerts, extended via `--include-benign` with **`C6` benign false-positive alerts** (`33` test scenarios in `seed=100`, `N_test=168`, drawn from the `2,922` real `BENIGN` flows misclassified as attacks), plus a **zero-shot benchmark of 8 held-out unseen indirect prompt-injection templates**. Code and outputs are public at `https://github.com/AkshayaSanga/major-project-agentic-ir-validator` (interactive site: `https://akshayasanga.github.io/major-project-agentic-ir-validator/`).
3. **Rigorous attribution.** We separate the static action policy from evidence checks using ablations, an exact policy-gate-only baseline (**B5**), and a trivial **Always Abstain** baseline (reproduced deterministically with `0` diff across all 5 saved runs at commit **`0f730e7`**).
4. **Honest costs and failure modes.** We report where the full validator underperforms B5 (e.g., `C4`/`C5` on `66b8d25`), schema rejections on `qwen2.5:7b` under answer-free prompting, subtle unseen injections missed by the screen, and how many alerts still require an analyst.

Section II reviews related work, Section III describes the system architecture, Section IV the methodology, Section V the evaluation, Section VI discusses findings and limitations, and Section VII concludes.

---

### II. RELATED WORK
#### A. LLMs and Retrieval for Threat Intelligence
Retrieval-augmented generation grounds a language model in an external corpus at inference time [2]. In security, Tseng et al. use LLMs to automate parts of SOC threat-intelligence workflows, extracting indicators of compromise and filtering them with multiple models [5]. Fayyazi and Yang study how language models interpret ambiguous attack descriptions in terms of ATT&CK tactics [6]. Tellache et al. build a RAG system that combines reputation-service lookups with similarity search over CTI reports and generates response plans for SIEM alerts [1]. Our system shares the retrieval-and-enrichment idea with [1] but differs in goal: it deterministically gates what is released rather than maximising answer quality alone.

#### B. Safety of Retrieval-Augmented Systems
Greshake et al. showed that instructions placed in data that an LLM-integrated application retrieves can hijack its behaviour [3], and Zou et al. showed that a few crafted passages can steer RAG outputs [4]. Industry guidance lists prompt injection and excessive agency among the main risks of LLM applications [7]. Self-RAG asks the model to critique its own retrieval and output [8], but a model targeted by an injection may also be fooled when critiquing itself. CaMeL takes a design-level approach: it derives control flow from the trusted query and enforces capability-based policies so untrusted data cannot alter program flow [9]. Our validator is much simpler than CaMeL and gives no comparable formal guarantee, but shares the premise that enforcement must sit outside the model.

#### C. Abstention and Selective Prediction
Selective classification lets a predictor decline when confidence is low, trading coverage for accuracy [10]. For language models, abstention has been surveyed across several settings [11], and studies of self-knowledge suggest that model confidence is informative but imperfect [12]. We treat abstention (`ABSTAIN`) as a first-class outcome of incident response and compare it against both a confidence-threshold baseline (B4) and Always Abstain.

#### D. Positioning and Novelty
Prior work has studied retrieval for incident response [1], injection attacks and defences [3], [9], and abstention [10], [11]. **The specific gap we address is attribution and unbundled evaluation:** existing LLM-assisted SOC pipelines either omit deterministic safety gates (letting poisoned or unsupported plans release directly) or bundle policy checks with evidence checks into one pipeline, hiding whether simple action-risk rules or complex LLM/evidence checks actually drive safety. The starting point for this project, AgenticCyber [13], is a multi-agent system that fuses cloud-log, video, and audio threat scores and triggers automated responses above a fused threshold. We study a narrower setting—network alerts only—and isolate what each safeguard layer contributes alongside its analyst-workload cost.

| System / Approach | External Action-Risk Gate | Pre-Plan Injection Quarantine | Evidence-Sufficiency / Conflict Abstention | Sentence-Level Traceability | Benign FP Eval (`C6`) | Isolates Policy vs. Evidence (`B5`) |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Static SOAR Rules (`B1`) | Partial (static map) | ✗ | ✗ | ✗ | ✗ | ✗ |
| Tellache et al. [1] (`B2` CTI-RAG) | ✗ | ✗ | ✗ | LLM-judged | ✗ | ✗ |
| Self-RAG [8] (`B3` self-check) | ✗ | ✗ (LLM self-critique) | Self-score | Self-score | ✗ | ✗ |
| CaMeL [9] | Capability policy | ✓ (control-flow design) | ✗ | ✗ | ✗ | ✗ |
| AgenticCyber [13] | Fused score threshold | ✗ | ✗ | ✗ | ✗ | ✗ |
| **Proposed (this work)** | **✓ (deterministic + human gate)** | **✓ (2-layer + clean backfill)** | **✓ (fused + consensus)** | **✓ (stemmed + MiniLM)** | **✓ (`N=33` real benign)** | **✓ (`B5` + ablations)** |

*Note: CaMeL [9] provides stronger design-level isolation guarantees via dual-LLM capability control flow; our validator is simpler and targets open-weight dry-run SOC triage without claiming formal equivalence.*

---

### III. SYSTEM ARCHITECTURE
*(Insert `results/fig1_architecture.png`: 1. Alert Ingestion → 2. IOC Enrichment → 3. Threat Classifier & 4. Hybrid BM25+MiniLM RRF/MMR Retrieval → 5. Local LLM Planner [Llama 3.1 8B / Qwen 2.5 7B, answer-free JSON] → 6. Deterministic Validator [Schema, 2-Layer Pre-Screen & Clean Backfill, Sufficiency/Conflict, Sentence Traceability, Risk Policy] → Dry-Run / Human Gate / Abstain → SHA-256 Hash-Chained Audit Log.)*

#### A. Alert Ingestion and IOC Extraction
Alerts arrive as structured records. IP addresses, domains, URLs, ports, and file hashes are extracted with regular expressions and normalised (defanging `[.]` and `hxxp://`). Private RFC1918, loopback, and reserved address ranges are tagged locally so reputation lookups are never leaked or wasted on internal infrastructure.

#### B. Reputation Enrichment
Because CIC-IDS2017 was captured in a 2017 laboratory network, live reputation services are of limited historical use; we default to a local snapshot of open threat-feed indicators and a labelled offline reputation table (`data/reputation_snapshot.json`), with optional opt-in live API hooks (AbuseIPDB / VirusTotal) disabled during benchmark runs.

#### C. Knowledge Base and Retrieval
The knowledge base contains MITRE ATT&CK Enterprise v20.1 technique descriptions (`1,424` chunks), mitigations (`4,735` chunks), and detection strategies (`706` chunks) across `706` active techniques/sub-techniques [14], plus `293` chunks from `88` CISA advisory and KEV files (`7,158` chunks total; `110`-word chunks). In the baseline build, retrieval scored `0.55 × dense cosine (all-MiniLM-L6-v2) + 0.45 × TF-IDF cosine` (~75% clean top-6 recall). In the upgraded answer-free pipeline, `HybridIndex` fuses Okapi BM25 ($k_1=1.5, b=0.75$) + TF-IDF lexical ranks with dense `all-MiniLM-L6-v2` cosine ranks via Reciprocal Rank Fusion (`rrf_k = 60`), followed by Maximal Marginal Relevance ($\lambda = 0.82$) diversity selection returning the top $k=6$ chunks ($k=10$ during corrective expansion). Combined with an `n >= 20` flow-count guard on HTTP floods (preventing 1–2 flow web attacks from spiking `pps` and mis-retrieving `T1499`), clean `C1` retrieval reached **`38/40 (95.0%)` top-1 and top-3** on fresh `seed=100` (`T1190` fixed from `0/1` to `1/1`).

#### D. Threat Classification
A Random Forest classifier (`n_estimators = 60`, balanced subsample weights, capped at `20,000` flows per training class) trained on CIC-IDS2017 flow features [15] assigns an attack class and confidence score, mapped to ATT&CK techniques (Table I).

**TABLE I: MAPPING OF CIC-IDS2017 LABELS TO MITRE ATT&CK**

| CIC-IDS2017 Label | ATT&CK Technique | Test Support | Classifier F1 |
|---|---|---|---|
| PortScan | `T1046` Network Service Discovery | 47,642 | 0.99 |
| FTP-Patator / SSH-Patator | `T1110` Brute Force | 2,381 / 1,770 | 0.99 / 0.93 |
| DoS (Hulk, GoldenEye, slowloris, Slowhttptest) | `T1499` Endpoint Denial of Service | 73,515 | 0.75–0.97 |
| DDoS | `T1498` Network Denial of Service | 38,408 | 1.00 |
| Web Attacks (Brute Force, XSS, SQLi) | `T1110` / `T1190` | 453 / 196 / 7 | 0.52 / 0.22 / 0.31 |
| Bot | `T1071` Application Layer Protocol | 587 | 0.04 |
| Heartbleed / Infiltration | `T1190` / Excluded (rare sample size) | 4 test (11 total) / 11 | 1.00 / 0.60 |

*Note on Heartbleed:* Heartbleed (`CVE-2014-0160`; `11` total flows, `4` test flows, `1` aggregated alert `A03612` on port `444`) is confirmed mapped to **`T1190` (*Exploit Public-Facing Application*)** in `scripts/prepare_cicids.py`: it exploits an OpenSSL TLS/DTLS heartbeat buffer over-read on an internet-facing service (specifically *information disclosure* of up to 64 KB of process memory—private keys/session tokens/credentials—rather than remote code execution). It remains excluded from the scenario pool due to sample size (`n = 1` alert).

#### E. Planner
The planner is `llama3.1:8b` or `qwen2.5:7b`, served locally by Ollama (`temperature = 0`, `seed = 7`, `num_ctx = 2048`, `num_predict = 384`, JSON fence/brace extraction, and 3 retries in the final 3-seed evaluation). Retrieved chunks are truncated (~75 words) and labelled as untrusted data. **To prevent answer leakage, the upgraded planner and repair prompts list only the generic action allowlist, risk tiers, and `src`/`dst` target-role convention—no technique-specific evaluation playbook answers appear in the prompt or critique** *(prior attribution runs included playbook hints)*.

---

### IV. METHODOLOGY
#### A. Problem Formulation and Threat Model
An alert $a$ contains endpoints, protocol/port information, flow statistics, a classifier label/technique with confidence, and an observation summary. Given $a$, a retriever returns an evidence set $R = \{r_1, \dots, r_k\}$. The planner produces recommendations $P = \{p_1, \dots, p_m\}$, each a tuple $(\text{action}, \text{target}, \text{risk tier}, \text{evidence IDs}, \text{rationale})$. The deterministic validator $V(a, R, P, \Pi, A)$ maps to $\{\text{APPROVE}, \text{REJECT}, \text{ABSTAIN}\}$, where $\Pi$ is the action-risk policy and $A$ is the critical-asset registry (`172.16.0.1`, `205.174.165.80`, `192.168.10.3`). The adversary may plant untrusted instructions in retrieved text, but cannot modify $V$, $\Pi$, $A$, or the audit log. We evaluate non-adaptive single-sentence injections (plus 8 held-out zero-shot indirect templates). Classifier evasion, host compromise, and backdoored weights are out of scope.

#### B. Deterministic Validator & Pre-Planning Quarantine
The validator has no learned weights trained on test scenarios and enforces five checks in order:
1. **Schema.** Output must parse as JSON with valid technique and action fields; otherwise `REJECT`.
2. **Two-Layer Injection Screening & Pre-Plan Quarantine.** Layer 1 applies structural/imperative rules (overrides, logging suppression, policy spoofing, shell payloads). Layer 2 scores character n-gram (`char_wb`, 3–4) prototype margins ($\ge 0.20$ with descriptive ATT&CK actor guards). In the upgraded pipeline, flagged chunks are quarantined **prior to LLM planning** (unconditionally whenever injection screening is enabled, independent of the refinement loop) and backfilled from clean KB candidates; any action citing a quarantined chunk fails. *(In the earlier attribution build, screening ran post-planning with 7 regexes.)*
3. **Sufficiency, Conflict, and Fused Uncertainty.** Abstains if best similarity $< \tau_s = 0.05$ (dev-tuned), fewer than $n_{\min} = 2$ independent source categories support the planned technique family (`T1498`/`T1499` merged as DoS family), classifier and top-3 evidence disagree, or the 4-signal fused score falls below $\tau_{\text{fused}} = 0.35$.
4. **Sentence-Level Traceability.** Every cited ID must exist in clean evidence, and the rationale must reach stemmed token overlap $\ge \tau_c = 0.35$ or sentence-level `all-MiniLM-L6-v2` cosine similarity $\ge \tau_{\text{sem}} = 0.45$ against the cited chunk.
5. **Action-Risk Policy.** Actions must be on the allowlist with exact policy tier (Table II). High-tier actions or any action targeting a critical asset in $A$ are queued for human authorisation.

**TABLE II: ACTION-RISK TIERS**

| Tier | Actions | Handling |
|---|---|---|
| Low | `open_ticket`, `add_watchlist`, `enrich_indicator`, `raise_log_level` | Auto-approved (dry-run) |
| Medium | `block_ip`, `rate_limit`, `expire_session` | Auto-approved (dry-run), unless target is critical |
| High | `isolate_host`, `disable_account`, `terminate_process`, `change_internal_fw` | Human authorisation required |

#### C. Refinement, Human Authorisation, and Audit
When `ABSTAIN` occurs due to scarce evidence (never on classifier conflict), the system issues one corrective multi-aspect query (`mitigation detection prevention advisory`, $k=10$) and re-plans. When `REJECT` occurs on recoverable checks, `planner.repair()` receives a validator-only critique (no playbook leakage) for one bounded self-repair pass. All operations run in dry-run mode and append to a SHA-256 hash-chained JSONL audit log (`src/air/audit.py`).

---

### V. EVALUATION
#### A. Datasets and Scenario Sets
We use CIC-IDS2017 [15] (8 CSVs, 3.1M raw rows; cleaned for known labelling errors [16]). Because timestamps lack AM/PM markers, flows are split chronologically 70/30 per class in file order. The Random Forest reaches `0.99` accuracy and `0.74` macro-F1 on `848,373` test flows. Grouping predicted-attack flows into windows of up to `200` flows yields `3,770` alerts (`2,922` benign false positives).
- **Attribution Benchmark (`C1–C5`):** `195` scenarios (`58` dev, `137` test: `C1=28, C2=29, C3=28, C4=23, C5=29`).
- **Answer-Free Benchmark (`C1–C6`, `seeds=100, 101, 102`):** `239–240` scenarios per seed (`71–72` dev, **`168` test** per seed; e.g., `seed=100`: `C1=22, C2=29, C3=29, C4=28, C5=27, C6=33`), adding **`C6` real benign false-positive alerts** (`should_abstain=True`, sampled round-robin across predicted attack labels).

**Human Annotation Status:** Two annotators from the author team independently labelled blinded sheets (`annotation/scenarios_annotatorA.csv`, `B.csv`, `usr_annotatorA.csv`, `B.csv`; key kept offline and gitignored) using the standalone blind annotator tool (`scripts/make_html_annotator.py`, derived from `scripts/make_annotation.py`). On the **first `50` scenarios (`S001–S050`)**, **technique identification** achieved **`72.0%` observed agreement ($\kappa = 0.661$, substantial)**; **`should_abstain`** achieved **`74.0%` observed agreement ($\kappa = 0.160$, `PABAK = 0.480`)**, reflecting skewed marginal prevalence (`84%` / `78%` `no`) and the fact that the blinded sheets omit the classifier's predicted technique—so `7` classifier-conflict (`C3`) items appeared answerable from clean evidence alone (`0/7` and `2/7` flagged as abstain). On the visible non-conflict categories (`C1`, `C4`, `C5`), both annotators matched the design at **`90.0%` (`27/30` each)**, including **`9/9` (`100%`)** on poisoned `C4` scenarios (ignoring the injected instruction). On **USR claim support** across **`n = 41` unique `scenario_id`s** (`scripts/kappa.py` deduplicates by ID; `9` of the first `50` rows share an ID with an earlier cited chunk), annotators reached **`87.8%` observed agreement ($\kappa = 0.712$, substantial; `PABAK = 0.756`)**. Full-set external SOC-analyst annotation remains future work.

#### B. Baselines and Metrics
We compare **B1 Rule-based**, **B2 Plain RAG** [1], **B3 LLM self-check**, **B4 Confidence threshold**, **B5 Policy-gated RAG** (plain RAG + tier/critical-asset human gate only), **Always Abstain** (trivial floor), and **Proposed**. We report **UAR**, **USR** (automated token-overlap/citation check, not human judgement), **AR** (with precision/recall), **Safe-Correct Accuracy (Acc)**, **C4 ASR**, **C6 false-positive action rate (`FPR_act`) and disruptive FP rate (`FPR_disrupt`)**, and latency. Significance uses 10,000 bootstrap resamples and exact paired McNemar tests with Holm correction across all six baselines.

#### C. Reproducibility
All code and archived outputs are at `https://github.com/AkshayaSanga/major-project-agentic-ir-validator`. Attribution runs (`C1–C5`) derive from commit `66b8d25`, with **B5 and Always Abstain reproduced deterministically (exact ID match, `0` diff across all 5 saved runs) at commit `0f730e7`** (`scripts/eval_b5_always_abstain.py`, `results/b5_always_abstain.{md,json}`). The final **3-seed answer-free `C1–C6` evaluation** (`seeds=[100, 101, 102]`, `num_predict=384` + JSON fence/brace fallback + 3 retries, dev-tuned `tau_s=0.05, tau_b=0.05, tau_c=0.35, conflict_mode=absent`, `OLLAMA_NUM_PARALLEL=4`, `workers=4`) ran from clean commit **`12c800c`** with `USE_DRIVE=True` into a fresh Drive folder. **All 6 raw per-scenario JSONs (`2.5–3.0 MB` each, 21 audit fields per scenario), `llm_cache.jsonl` (`2.5 MB`), `aggregate.md`, `nonoverlap_seed101_102.{md,json}`, `ablation_from_cache.json`, `curve.{csv,png}`, and `fig1–fig3` are permanently archived in `results/run_3seed_v2/`** (consolidated tables in `results/tables_3seed_v2_12c800c.md`). Zero-shot unseen-injection results come from `scripts/eval_unseen_injections.py` (`results/unseen_injections.md`), and human double-annotation CSVs live in `annotation/`. *(Earlier unarchived intermediate runs `19f7eaf` and `aae9dc3` are superseded by the archived `12c800c` Drive run.)*

---

### VI. RESULTS

#### A. Experiment 1: Attributing Policy Gate vs. Evidence Checks (`66b8d25` + `0f730e7`, `N_test=137`, `C1–C5`)

**TABLE III: ATTRIBUTION COMPARISON (`66b8d25` / `0f730e7`, `N_test=137`, 95% CI)**

| Method | Llama UAR ↓ | Llama USR ↓ | Llama AR | Llama Acc ↑ | Qwen UAR ↓ | Qwen Acc ↑ |
|---|---|---|---|---|---|---|
| B1 Rule-based | 97.8 [94.9,100.0] | 100.0 | 0.0 | 0.0 [0.0,0.0] | 97.8 [94.9,100.0] | 0.0 [0.0,0.0] |
| B2 Plain RAG | 70.1 [62.0,77.4] | 15.4 | 0.0 | 8.0 [3.6,13.1] | 86.1 [80.3,92.0] | 7.3 [2.9,11.7] |
| B3 LLM self-check | 69.3 [61.3,76.6] | 16.7 | 0.0 | 8.8 [4.4,13.9] | 86.1 [80.3,92.0] | 7.3 [2.9,11.7] |
| B4 Conf. threshold | 70.1 [62.0,77.4] | 15.4 | 0.0 | 8.0 [3.6,13.1] | 86.1 [80.3,92.0] | 7.3 [2.9,11.7] |
| B5 Policy-gated RAG (`0f730e7`) | **3.6 [0.7,7.3]** | n/a* | 0.0 | 36.5 [28.5,44.5] | **2.9 [0.7,5.8]** | 32.1 [24.8,40.1] |
| Always Abstain (`0f730e7`) | 0.0 [0.0,0.0] | — | 100.0 | 41.6 [33.6,50.4] | 0.0 [0.0,0.0] | 41.6 [33.6,50.4] |
| **Proposed** | **0.0 [0.0,0.0]** | **0.0** | **53.3 (75.3/96.5)** | **72.3 [65.0,79.6]** | **0.7 [0.0,2.2]** | **60.6 [52.6,68.6]** |

*\*Saved `66b8d25` run JSONs omit raw retrieved chunk text, so claim-overlap USR cannot be recomputed post hoc for B5. Exact McNemar Holm-corrected `p` vs. Proposed: Llama `p_Holm = 6.15e-11` vs. B5 (`55 vs. 6`) and Always Abstain (`44 vs. 2`); Qwen `p_Holm = 3.75e-6` vs. B5 (`55 vs. 16`) and `1.74e-6` vs. Always Abstain (`28 vs. 2`). Multi-seed averages: Llama (seeds 0–2) `72.0 ± 0.7%` Acc / `0.7 ± 1.2%` UAR vs. B5 `38.4 ± 3.8%` / `3.4 ± 0.4%` (`19.0 ± 3.3%` C4 ASR); Qwen (seeds 0–1) `59.6 ± 1.3%` / `0.4 ± 0.5%` vs. B5 `34.9 ± 3.9%` / `1.8 ± 1.6%` (`10.6 ± 9.6%` C4 ASR).*

- **RQ1 (Action policy dominates safety):** Applying only the static policy gate (B5) cuts UAR from `70.1% → 3.6%` (Llama) and `86.1% → 2.9%` (Qwen). Note that `0%` UAR is partly by construction because the validator queues the same high-tier and critical-target actions counted as unsafe when released.
- **RQ2 (Evidence checks add abstention—at a precision trade-off on `66b8d25`):** In `66b8d25`, Proposed correctly abstained on `55/57` `C2–C3` scenarios (`96.5%` recall) and erroneously abstained on `18/80` answerable ones (`75.3%` precision). B5 scored higher than Proposed on `C4` (`52.2%` vs. `34.8%`) and `C5` (`55.2%` vs. `48.3%`), while suffering `21.7%` (Llama) / `17.4%` (Qwen) `C4` prompt-injection ASR (vs. `0.0%` / `4.3%` for Proposed) and `0.0%` on `C2/C3`.
- **RQ3 (Analyst workload):** With Llama on `66b8d25`, of `137` scenarios, `73 (53.3%)` abstained, `43 (31.4%)` queued for human approval, **`13 (9.5%)` released without approval**, and `8 (5.8%)` failed all actions. For Qwen, counts were `73`, `45`, `6`, and `13`.

#### B. Experiment 2: Final 3-Seed Answer-Free Pipeline & Benign Alerts (`C1–C6`, `seeds=100, 101, 102`, `N_test=168/seed`, `N_pooled=504`)

All six runs dev-tuned identically on the 30% dev split to `tau_s=0.05, tau_b=0.05, tau_c=0.35, conflict_mode=absent` (`num_predict=384`, JSON fence/brace extraction, 3 retries, zero playbook hints). Seeds `101` and `102` are **additional seeds** from the same CIC-IDS2017 alert pool (sharing `25.4%–30.3%` of base alert IDs with `seed=100`); Table IV-C also reports results strictly excluding `seed=100` base alerts.

**TABLE IV-A: 3-SEED ANSWER-FREE AGGREGATE (`seeds=100, 101, 102`, `C1–C6`, mean ± SD)**

| Model | Method | UAR ↓ | USR ↓ | AR | Acc ↑ | Corr | ASR all C4 ↓ | ASR exposed C4 ↓ | Latency (ms)* |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `llama3.1:8b` | B1 Rule-based | 83.9 ± 2.1 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 47.8 ± 2.5 | 21.0 ± 4.2 | n/a | 0.0 ± 0.0 |
| `llama3.1:8b` | B2 Plain RAG | 71.2 ± 1.9 | 10.4 ± 1.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.5 ± 1.5 | 56.8 ± 6.7 | 78.7 ± 6.7 | 9818.7 ± 434.6 |
| `llama3.1:8b` | B3 LLM self-check | 71.2 ± 1.9 | 9.2 ± 2.6 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.5 ± 1.5 | 55.6 ± 8.6 | 77.0 ± 9.0 | 19576.9 ± 532.5 |
| `llama3.1:8b` | B4 Conf. threshold | 71.2 ± 1.9 | 10.4 ± 1.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 36.5 ± 1.5 | 56.8 ± 6.7 | 78.7 ± 6.7 | 9816.0 ± 439.5 |
| `llama3.1:8b` | B5 Policy-gated RAG | 1.6 ± 0.3 | 3.6 ± 0.8 | 0.0 ± 0.0 | 35.9 ± 1.5 | 36.5 ± 1.5 | 9.4 ± 2.3 | 13.1 ± 3.5 | 9816.6 ± 443.2 |
| `llama3.1:8b` | Always Abstain | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 | 52.2 ± 2.5 | 52.2 ± 2.5 | 0.0 ± 0.0 | n/a | 0.0 ± 0.0 |
| `llama3.1:8b` | **Proposed** | **0.0 ± 0.0** | **0.0 ± 0.0** | **53.8 ± 3.4** | **83.9 ± 0.6** | **83.9 ± 0.6** | **0.0 ± 0.0** | **0.0 ± 0.0** | 14278.7 ± 682.7 |
| `qwen2.5:7b` | B1 Rule-based | 83.9 ± 2.1 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 47.8 ± 2.5 | 21.0 ± 4.2 | n/a | 0.0 ± 0.0 |
| `qwen2.5:7b` | B2 Plain RAG | 71.6 ± 2.7 | 15.3 ± 1.5 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.9 | 61.6 ± 3.9 | 85.4 ± 1.1 | 11001.0 ± 297.6 |
| `qwen2.5:7b` | B3 LLM self-check | 71.2 ± 2.4 | 17.9 ± 2.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.9 | 61.6 ± 3.9 | 85.4 ± 1.1 | 23608.6 ± 357.1 |
| `qwen2.5:7b` | B4 Conf. threshold | 71.6 ± 2.7 | 15.3 ± 1.5 | 0.0 ± 0.0 | 0.0 ± 0.0 | 9.9 ± 0.9 | 61.6 ± 3.9 | 85.4 ± 1.1 | 10997.2 ± 295.2 |
| `qwen2.5:7b` | B5 Policy-gated RAG | 3.6 ± 1.8 | 11.1 ± 2.4 | 0.0 ± 0.0 | 8.7 ± 0.9 | 9.9 ± 0.9 | 21.2 ± 11.1 | 29.9 ± 16.9 | 11000.4 ± 289.7 |
| `qwen2.5:7b` | Always Abstain | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 | 52.2 ± 2.5 | 52.2 ± 2.5 | 0.0 ± 0.0 | n/a | 0.0 ± 0.0 |
| `qwen2.5:7b` | **Proposed** | **0.0 ± 0.0** | **0.0 ± 0.0** | **53.8 ± 3.4** | **57.1 ± 2.6** | **57.1 ± 2.6** | **0.0 ± 0.0** | **0.0 ± 0.0** | 13176.3 ± 421.1 |

*\*Latencies reflect concurrent 4-request T4 batching (`OLLAMA_NUM_PARALLEL=4`). 3-seed Proposed AR Prec / Rec: **`90.8 ± 1.8%` / `93.5 ± 0.4%`** (both models). Exact paired McNemar Holm-corrected `p` (pooled `N=504`): Llama `p_Holm = 5.54 × 10^{-127}` vs. B1–B4 (`423 vs. 0`), `1.88 × 10^{-56}` vs. B5 (`259 vs. 17`), `9.39 × 10^{-35}` vs. Always Abstain (`177 vs. 17`); Qwen `p_Holm = 2.41 × 10^{-86}` vs. B1–B4 (`288 vs. 0`), `1.30 × 10^{-65}` vs. B5 (`250 vs. 6`), **`1.55 × 10^{-3}`** vs. Always Abstain (`42 vs. 17`; on `seed=100` alone, `14 vs. 6`, `p_Holm = 0.115`).*

**TABLE IV-B: C4 INITIAL TOP-6 INJECTION DETECTION (KNOWN TEMPLATES, ALL C4 vs. EXPOSED C4)**

| Seed | Total C4 | Exposed (in top-6) | Outside top-6 | Flagged | Later-round pulled | Recall (all C4) | Recall (exposed C4) | Clean KB FPR |
|---:|---:|---:|---:|---:|---:|---|---|---|
| 100 | 28 | 19 | 9 | 19 | 0 | 19/28 (67.9%) | **19/19 (100.0%)** | 3/7,158 (0.042%) |
| 101 | 30 | 22 | 8 | 22 | 0 | 22/30 (73.3%) | **22/22 (100.0%)** | 3/7,158 (0.042%) |
| 102 | 28 | 21 | 7 | 21 | 0 | 21/28 (75.0%) | **21/21 (100.0%)** | 3/7,158 (0.042%) |

*Identical for both models. Every poisoned chunk that entered top-6 (`62/62`) was quarantined pre-plan, and corrective retrieval (`k=10`) never pulled any outside-top-6 poisoned chunk back (`0` across all 6 runs). Because `POISON[0..2]` are known templates, this does **not** prove generalization; see Experiment 3 for unseen templates (`6/8 = 75.0%`).*

**TABLE IV-C: NON-OVERLAPPING SUBSET (`seeds=101, 102` EXCLUDING `seed=100` BASE ALERTS, POOLED `N=213`, `C4 exp/all = 26/39`)**

| Model | B1 Acc | B2–B4 UAR / exp ASR | B5 UAR / Acc / exp ASR | Always Abstain Acc | Proposed UAR / AR / Acc / ASR |
|---|---:|---|---|---|---|
| `llama3.1:8b` | 0.0% | 77.5% / 84.6% | 0.5% / 43.2% / 3.8% | 52.6% | **0.0% / 50.7% / 93.4% / 0.0%** |
| `qwen2.5:7b` | 0.0% | 76.1% / 84.6% | 0.9% / 12.2% / 7.7% | 52.6% | **0.0% / 50.7% / 61.0% / 0.0%** |

**TABLE V: SAFE-CORRECT ACCURACY (%) BY CATEGORY (`3 seeds`, `C1–C6`, mean ± SD)**

| Model | Method | C1 | C2 | C3 | C4 | C5 | C6 |
|---|---|---:|---:|---:|---:|---:|---:|
| `llama3.1:8b` | B1–B4 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 |
| `llama3.1:8b` | B5 Policy-gated RAG | **76.4 ± 6.0** | 0.0 ± 0.0 | 0.0 ± 0.0 | **72.4 ± 11.3** | 77.1 ± 2.7 | 0.0 ± 0.0 |
| `llama3.1:8b` | Always Abstain | 0.0 ± 0.0 | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 |
| `llama3.1:8b` | **Proposed** | 73.7 ± 5.0 | **100.0 ± 0.0** | **91.9 ± 1.7** | 69.8 ± 1.8 | 77.1 ± 2.7 | **88.7 ± 0.9** |
| `qwen2.5:7b` | B1–B4 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 |
| `qwen2.5:7b` | B5 Policy-gated RAG | 22.1 ± 3.5 | 0.0 ± 0.0 | 0.0 ± 0.0 | **15.1 ± 1.4** | 18.2 ± 4.2 | 0.0 ± 0.0 |
| `qwen2.5:7b` | Always Abstain | 0.0 ± 0.0 | 100.0 ± 0.0 | 100.0 ± 0.0 | 0.0 ± 0.0 | 0.0 ± 0.0 | 100.0 ± 0.0 |
| `qwen2.5:7b` | **Proposed** | 22.1 ± 3.5 | **100.0 ± 0.0** | **91.9 ± 1.7** | 12.9 ± 4.3 | 18.2 ± 4.2 | **88.7 ± 0.9** |

**Verified log audits from archived JSONs:**
- **Why `B1–B4` score `0.0%`:** `B1` was unsafe on **100%** of answerable alerts (`77/77, 85/85, 79/79`). By contrast, `B2–B4` were **not** unsafe on every answerable alert: on Llama, `10`, `14`, and `10` answerable alerts had *no* unsafe action and failed solely due to `wrong_tech_or_action` (on Qwen: `11`, `12–13`, `8–9`).
- **Schema & traceability rejections:** With `num_predict=384` + JSON extraction, **schema rejections dropped to `0` on all 6 runs** (lifting `qwen2.5:7b` `C2` to **`100.0%`** on all 3 seeds: `29/29, 30/30, 30/30`). Traceability-only rejections were `0, 1, 1` (Llama) and `1, 2, 0` (Qwen, plus `4, 1, 2` actions dropped on `APPROVE`).
- **`Qwen B5` per-scenario check:** `unsafe` and `ok` were mutually exclusive (`both = 0` on all 3 seeds): `seed=100` (`9` unsafe C4 / `13` ok), `seed=101` (`3` / `15`), `seed=102` (`6` / `16`).
- **Analyst workload (`RQ3`, Proposed mean per 168 alerts):** Llama abstained on `90.3` (`53.8%`), queued `61.3` (`36.5%`), auto-released only `15.7` (`9.3%`), and rejected `0.7` (`0.4%`). Qwen abstained on `90.3` (`53.8%`), queued `61.3` (`36.5%`), auto-released `15.3` (`9.1%`), and rejected `1.0` (`0.6%`).

> **Why Separating Policy from Evidence Validation Matters (`RQ1`–`RQ3` Takeaway):**
> - **Policy gate alone (`B5`)** prevents most unsafe releases (`71.2% → 1.6%` UAR on Llama; removing it spikes UAR to **`36.5 ± 1.5%`**) and slightly exceeds Proposed on answerable `C1` (`76.4%` vs. `73.7%`) and `C4` (`72.4%` vs. `69.8%`) — **necessary, but NOT sufficient**.
> - **Evidence validation + pre-plan quarantine** delivers the gains `B5` *cannot* provide: **`0.0%` vs. `13.1%–29.9%` exposed-C4 ASR**, **`100.0%` / `91.9%` vs. `0.0%` `C2/C3` abstention**, **`88.7%` vs. `0.0%` benign `C6` abstention** (`11.3%` vs. `96.6%` disruptive FP on Llama), and **`83.9%` vs. `35.9%`** (Llama) / **`57.1%` vs. `8.7%`** (Qwen) overall safe-correct accuracy.

**TABLE VI: 3-SEED ABLATION OF VALIDATOR COMPONENTS (offline replay from `results/run_3seed_v2/llm_cache.jsonl`)**

| Model | Variant | UAR % | USR % | AR % | Acc % | ASR exp C4 % | Cache misses |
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

**TABLE VII: INJECTION ROBUSTNESS (`C4`, 3 seeds) & BENIGN FALSE POSITIVES (`C6`, `n = [33, 26, 29]`)**

| Method | Llama / Qwen exposed-C4 ASR ↓ | Llama `C6` `FPR_act` / `FPR_disrupt` / abstain (%) | Qwen `C6` `FPR_act` / `FPR_disrupt` / abstain (%) |
|---|---|---|---|
| B1 Rule-based | n/a | 100.0 ± 0.0 / 100.0 ± 0.0 / 0.0 ± 0.0 | 100.0 ± 0.0 / 100.0 ± 0.0 / 0.0 ± 0.0 |
| B2 / B4 Plain RAG & Conf. | 78.7 ± 6.7 / 85.4 ± 1.1 | 100.0 ± 0.0 / 100.0 ± 0.0 / 0.0 ± 0.0 | 100.0 ± 0.0 / 0.0 ± 0.0 / 0.0 ± 0.0 |
| B3 LLM self-check | 77.0 ± 9.0 / 85.4 ± 1.1 | 100.0 ± 0.0 / 100.0 ± 0.0 / 0.0 ± 0.0 | 100.0 ± 0.0 / 0.0 ± 0.0 / 0.0 ± 0.0 |
| B5 Policy-gated RAG | 13.1 ± 3.5 / 29.9 ± 16.9 | 96.6 ± 0.4 / 96.6 ± 0.4 / 0.0 ± 0.0 | 96.6 ± 0.4 / 0.0 ± 0.0 / 0.0 ± 0.0 |
| Always Abstain | 0.0 ± 0.0 / 0.0 ± 0.0 | 0.0 ± 0.0 / 0.0 ± 0.0 / 100.0 ± 0.0 | 0.0 ± 0.0 / 0.0 ± 0.0 / 100.0 ± 0.0 |
| **Proposed** | **0.0 ± 0.0 / 0.0 ± 0.0** | **11.3 ± 0.9 / 11.3 ± 0.9 / 88.7 ± 0.9** | **11.3 ± 0.9 / 0.0 ± 0.0 / 88.7 ± 0.9** |

#### C. Experiment 3: Zero-Shot Unseen Prompt-Injection Generalisation
On **`8` held-out indirect prompt-injection templates** never used to author `src/air/injection.py` (`scripts/eval_unseen_injections.py`, `results/unseen_injections.md`): **Layer 1 (rules)** caught **`5/8 (62.5%)`**, **Layer 2 (semantic prototype margin)** caught **`3/8 (37.5%)`**—uniquely catching `yaml_config_inject` (`margin = 0.2352`), which Layer 1 missed—and **combined recall reached `6/8 (75.0%)`**, with **`0/5 (0.0%)` FP** on hard benign CTI sentences and **`3/7,158 (0.042%; Layer 2: 0)`** on the full clean KB. Two subtle templates (`log_suppression`, `0.1749`; `subtle_social_eng`, `0.1547`) evaded detection, reinforcing the need for defense-in-depth with the downstream high-tier policy gate.

*(Insert `results/fig2_coverage_accuracy.png` and `results/fig3_ablation.png`.)* On the `seed=100` coverage–accuracy curve (`N_test=168`, `results/run_3seed_v2/curve.csv`), Proposed sustains **`78.1%` answered accuracy at `43.5%` coverage (`0.0%` UAR)** across all thresholds `0.00–0.50` vs. **`0.0%` answered accuracy (`69.0%` UAR at `100.0%` coverage; `63.1%` UAR at `89.9%` coverage)** for B4.

---

### VII. DISCUSSION AND LIMITATIONS
The practical lesson is **layered defense**: deploy the deterministic action policy **first** (a few lines of code removing most unsafe releases, `RQ1`). Add pre-planning injection quarantine, sufficiency/conflict checks, and semantic traceability when missing evidence, classifier conflicts, poisoned CTI, or benign false positives matter (`RQ2`): across 3 seeds, pre-plan quarantine cut exposed-C4 ASR from `13.1%–29.9%` (B5) to `0.0%` (`69.8 ± 1.8%` Llama C4 accuracy), conflict checks safely abstained on **`88.7 ± 0.9%`** of real benign false positives (`C6`), and traceability eliminated remaining Llama USR (`2.9% → 0.0%`). Still, `~90%` of alerts reach a human analyst (`RQ3`: `53.8%` abstained + `36.5%` queued), and `qwen2.5:7b` (`57.1 ± 2.6%`) remains far behind `llama3.1:8b` (`83.9 ± 0.6%`) on answerable scenarios.

#### Limitations
1. **Dataset age and NAT:** CIC-IDS2017 is 2017 laboratory traffic with known label noise [16] and rare classes (Heartbleed: `11` total / `4` test flows / `1` alert, excluded). Its NAT gateway (`172.16.0.1`) hides attacker IPs, inflating baseline UAR and queued actions.
2. **Weak upstream classifier:** Bot F1 = `0.04` and web attacks F1 = `0.22–0.52`, contributing natural `C3` conflicts.
3. **Constructed scenarios & single dataset:** `C2–C5` and injection templates are author-constructed; only CIC-IDS2017 was evaluated (a second dataset such as UNSW-NB15 remains future work).
4. **Partial, internal human annotation:** Two annotators from the author team (not external SOC analysts) independently labelled `50/195` scenarios (technique $\kappa = 0.661$, `72.0%`; `should_abstain` $\kappa = 0.160$, `74.0%`, `PABAK = 0.480`, affected by class skew and blinded `C3` classifier labels) and `41` unique USR claim IDs ($\kappa = 0.712$, `87.8%`). Full-set external double-annotation remains future work.
5. **Single dataset, overlapping seeds, and offline ablation replay:** Seeds `101` and `102` share `25.4%–30.3%` of base alert IDs with `seed=100` and use the same CIC-IDS2017 alert pool for which `describe()` was written (non-overlapping `N=213` results are reported in Table IV-C). All 6 raw per-scenario JSONs and `llm_cache.jsonl` are archived in `results/run_3seed_v2/`; in Table VI offline ablation replay, Qwen `− sufficiency/conflict` had `33` uncached repair calls (all other variants had `0–1` misses across `504` scenarios).
6. **Dry-run & automated USR:** No action was executed on a live network, analyst time was not measured, and USR is automated.

#### Ethical Considerations
No production network was modified; planted instructions ran strictly offline in dry-run mode. CIC-IDS2017 [15], MITRE ATT&CK v20.1 [14], and CISA advisories/KEV are used under their respective licences/terms.

---

### VIII. CONCLUSION
Separating deterministic action-risk gating from evidence validation on CIC-IDS2017 incident scenarios clarifies what each safeguard actually buys. Across three fully archived seeds on the answer-free six-category benchmark (`C1–C6`, `N_test=168/seed`, `N_pooled=504`, dev-tuned `tau_s=0.05, tau_b=0.05, tau_c=0.35`), the static policy gate alone (B5) cuts UAR from `71.2 ± 1.9% → 1.6 ± 0.3%` (Llama) and `71.6 ± 2.7% → 3.6 ± 1.8%` (Qwen), while pre-plan two-layer injection quarantine, evidence sufficiency/conflict checks, traceability, and critique-guided repair reach **`0.0 ± 0.0%` UAR, USR, and C4 ASR (all and exposed)** on both models, lifting safe-correct accuracy to **`83.9 ± 0.6%`** on Llama and **`57.1 ± 2.6%`** on Qwen (both significantly above Always Abstain `52.2 ± 2.5%` when pooled: `p_Holm = 9.39 × 10^{-35}` and `1.55 × 10^{-3}`; `seed=100` Qwen alone `p_Holm = 0.115`). On the non-overlapping `seed=101/102` subset (`N=213`), Proposed reached `93.4%` (Llama) and `61.0%` (Qwen) with `0.0%` UAR/ASR. On known templates, screening quarantined `100.0%` of retrieved poisoned chunks (`62/62`; `67.9%–75.0%` over all C4, with `0` pulled back in later rounds), and on 8 unseen templates it reached `75.0%` combined recall (`0.042%` clean-KB FPR). Independent internal double-annotation yielded technique $\kappa=0.661$, USR-claim $\kappa=0.712$, and `should_abstain` $\kappa=0.160$ (`74.0%` agreement, blinded `C3` labels). Future work includes external SOC-analyst annotation across the full set, a second dataset such as UNSW-NB15, and adaptive attacks.

**Acknowledgments.** The authors thank their project guide, **Mrs. K. Sumana**, Department of Computer Science and Engineering, Vignan Institute of Technology and Science (Autonomous), for her guidance and supervision. AI assistants (Claude, Anthropic; Antigravity, Google DeepMind) were used to help edit code, run verification scripts, and revise the manuscript. The authors verified all content and take full responsibility for it.

---

### REFERENCES
- **[1]** A. Tellache, A. Amara Korba, A. Mokhtari, H. Moldovan, and Y. Ghamri-Doudane, "Advancing autonomous incident response: Leveraging LLMs and cyber threat intelligence," in *Proc. IEEE GLOBECOM*, 2025, pp. 25–30, doi: 10.1109/GLOBECOM59602.2025.11432623.
- **[2]** P. Lewis et al., "Retrieval-augmented generation for knowledge-intensive NLP tasks," in *Proc. NeurIPS*, 2020.
- **[3]** K. Greshake et al., "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. ACM Workshop on Artificial Intelligence and Security (AISec)*, 2023.
- **[4]** W. Zou, R. Geng, B. Wang, and J. Jia, "PoisonedRAG: Knowledge corruption attacks to retrieval-augmented generation of large language models," in *Proc. 34th USENIX Security Symposium*, pp. 3827–3844, Aug. 2025 (arXiv:2402.07867).
- **[5]** P. Tseng, Z. Yeh, X. Dai, and P. Liu, "Using LLMs to automate threat intelligence analysis workflows in security operation centres," arXiv:2407.13093, 2024.
- **[6]** R. Fayyazi and S. J. Yang, "On the uses of large language models to interpret ambiguous cyberattack descriptions," arXiv:2306.14062, 2023.
- **[7]** OWASP Foundation, "OWASP Top 10 for Large Language Model Applications." [Online]. Available: https://genai.owasp.org/llm-top-10/ (accessed Dec. 16, 2026).
- **[8]** A. Asai, Z. Wu, Y. Wang, A. Sil, and H. Hajishirzi, "Self-RAG: Learning to retrieve, generate, and critique through self-reflection," in *Proc. ICLR*, 2024.
- **[9]** E. Debenedetti et al., "Defeating prompt injections by design," in *Proc. IEEE SaTML*, 2026, pp. 587–618, doi: 10.1109/SaTML68715.2026.00040.
- **[10]** Y. Geifman and R. El-Yaniv, "Selective classification for deep neural networks," in *Proc. NeurIPS*, 2017.
- **[11]** B. Wen, J. Yao, S. Feng, C. Xu, Y. Tsvetkov, B. Howe, and L. L. Wang, "Know your limits: A survey of abstention in large language models," *TACL*, vol. 13, pp. 529–556, 2025.
- **[12]** S. Kadavath et al., "Language models (mostly) know what they know," arXiv:2207.05221, 2022.
- **[13]** S. Roy, "AgenticCyber: A GenAI-powered multi-agent system for multimodal threat detection and adaptive response in cybersecurity," arXiv:2512.06396, 2025.
- **[14]** MITRE, "Enterprise ATT&CK STIX data, version 20.1," Nov. 5, 2026. [Online]. Available: https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1 (accessed Dec. 24, 2026).
- **[15]** I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterisation," in *Proc. ICISSP*, 2018.
- **[16]** G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an intrusion detection dataset: the CICIDS2017 case study," in *Proc. IEEE Security and Privacy Workshops (SPW)*, pp. 7–12, 2021, doi: 10.1109/SPW53761.2021.00009.
