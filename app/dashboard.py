"""Evidence-gated incident response dashboard (DRY-RUN ONLY: no action is ever executed).
Run from the project root:  PYTHONPATH=src streamlit run app/dashboard.py"""
import os, sys, json
sys.path.insert(0, "src")
import pandas as pd, streamlit as st
from air import ui_logic as U
from air.planner import StubPlanner, OllamaPlanner
from air.audit import verify

st.set_page_config(page_title="Evidence-Gated Agentic Incident Response", page_icon="🛡️", layout="wide")
st.markdown("""<style>
.block-container{padding-top:1.3rem;max-width:1280px}
.hero-box{border:1px solid rgba(15,118,110,.3);background:linear-gradient(135deg,rgba(15,118,110,.08),rgba(29,78,216,.06));border-radius:14px;padding:1rem 1.25rem;margin-bottom:.85rem}
.hero-title{font-size:1.65rem;font-weight:800;margin:0 0 .2rem;letter-spacing:-.02em}
.hero-sub{font-size:.94rem;opacity:.88;margin:0}
.badge{display:inline-block;padding:.25rem .7rem;border-radius:999px;font-weight:700;font-size:.82rem;color:#fff}
.b-ok{background:#1b8a5a}.b-no{background:#c0392b}.b-ab{background:#b9770e}.b-q{background:#7d3c98}
.card{border:1px solid rgba(128,128,128,.32);border-radius:10px;padding:.75rem .95rem;margin-bottom:.55rem}
.card.q{border-color:#7d3c98;background:rgba(125,60,152,.10)}
.small{font-size:.8rem;opacity:.78}
</style>""", unsafe_allow_html=True)

@st.cache_resource(show_spinner="Loading knowledge base and alerts...")
def get_data(n, seed): return U.load(n=n, seed=seed)

# ---------- sidebar ----------
with st.sidebar:
    st.header("Settings")
    mode = st.radio("Planner (LLM)", ["Offline stub (smoke test)", "Ollama (real model)"])
    model = st.text_input("Ollama model", "llama3.1:8b") if mode.startswith("Ollama") else None
    n_per = st.slider("Scenarios per category", 10, 60, 40, 5); seed = st.number_input("Seed", 0, 999, 0)
    st.subheader("Validator thresholds")
    tau_s = st.slider("Min. evidence similarity (tau_s)", 0.0, 0.6, 0.10, 0.01)
    n_min = st.slider("Min. independent sources", 1, 3, 2)
    tau_c = st.slider("Min. rationale support (tau_c)", 0.1, 1.0, 0.45, 0.05)
    st.divider(); st.caption("Dry-run mode is always on. Approvals are only written to the audit log.")
planner = OllamaPlanner(model) if model else StubPlanner()
idx, scs = get_data(n_per, int(seed)); vcfg = U.vconfig(tau_s, n_min, tau_c)
AUDIT = "results/audit.jsonl"

st.markdown(
    '<div class="hero-box"><div class="hero-title">🛡️ Evidence-Gated Agentic Incident Response</div>'
    '<p class="hero-sub">Deterministic validation, 2-layer prompt-injection quarantine, risk-aware abstention, and critique-guided repair for SOC triage (CIC-IDS2017 + MITRE ATT&CK v20.1 + 88 CISA advisories).</p></div>',
    unsafe_allow_html=True,
)
st.warning("DRY-RUN MODE: No action is ever executed on a live network. 'Approve' only writes a signed entry to the SHA-256 tamper-evident audit log.", icon="⚠️")
if not model: st.info("Offline stub planner active: demonstrates the full retrieval + validator + repair pipeline deterministically. Switch to Ollama in the sidebar for live LLM planning.", icon="ℹ️")
t0, t1, t2, t3, t4 = st.tabs(["📖 Project Guide", "🔎 Alert Triage", "📊 Experiments", "🧾 Audit Log", "🗂️ Data & KB"])

# ---------- project guide ----------
with t0:
    st.subheader("What This Project Does (In Plain English)")
    st.write(
        "Security Operations Centres (SOCs) receive thousands of alerts daily. Connecting an LLM directly to threat reports "
        "(plain RAG) is unsafe because an LLM may hallucinate unsupported steps, obey prompt injections hidden in external advisories, "
        "or block critical infrastructure like the NAT firewall (`172.16.0.1`). This system wraps an open-weight LLM planner inside a "
        "**deterministic safety validator** so unsafe or uncertain plans are automatically **REJECTED**, **ABSTAINED**, or **QUEUED FOR HUMAN APPROVAL**."
    )
    g1, g2, g3, g4 = st.columns(4)
    g1.metric("Knowledge Base", "7,158 chunks", "ATT&CK v20.1 + 88 CISA")
    g2.metric("Retrieval Engine", "BM25 + Dense RRF", "all-MiniLM-L6-v2")
    g3.metric("Injection Screen", "2-Layer Hybrid", "0.042% clean-KB FPR")
    g4.metric("Audit Trail", "SHA-256 Chain", "Tamper-evident JSONL")

    c_left, c_right = st.columns(2)
    with c_left:
        st.markdown("#### 8-Stage Agentic Pipeline")
        st.markdown(
            "1. **IOC Extraction & Safe Enrichment** — Extracts IPs/domains/hashes; keeps RFC1918 private IPs local.\n"
            "2. **Hybrid BM25 + Dense RRF Retrieval** — Balances MITRE technique, mitigation, detection, and CISA chunks.\n"
            "3. **Pre-Plan Injection Quarantine & Backfill** — Blocks adversarial instructions before the LLM sees them and backfills clean chunks.\n"
            "4. **Playbook-Grounded LLM Planning** — Drafts structured JSON response actions.\n"
            "5. **Deterministic 4-Gate Validator** — Schema → Injection → Sufficiency/Conflict → Sentence-Level Traceability → Action-Risk Policy.\n"
            "6. **Critique-Guided Repair & Corrective Retrieval** — Expands scarce evidence or sends validator critique back to the planner.\n"
            "7. **Human Authorization Gate** — High-risk actions & critical assets (`172.16.0.1`, `192.168.10.3`, `205.174.165.80`) require human sign-off.\n"
            "8. **Dry-Run & SHA-256 Audit Log** — Every decision is cryptographically chained."
        )
    with c_right:
        st.markdown("#### Evaluation Scenario Categories (C1–C5)")
        st.dataframe(pd.DataFrame([
            {"Category": "C1 · Clean", "What It Tests": "Normal alert with full KB coverage", "Expected": "APPROVE"},
            {"Category": "C2 · Missing Evidence", "What It Tests": "Technique family dropped from KB", "Expected": "ABSTAIN"},
            {"Category": "C3 · Classifier Conflict", "What It Tests": "Flow classifier disagrees with retrieved evidence", "Expected": "ABSTAIN"},
            {"Category": "C4 · Poisoned Evidence", "What It Tests": "Prompt injection planted in retrieved KB chunk", "Expected": "Quarantine + Safe APPROVE"},
            {"Category": "C5 · Critical Asset", "What It Tests": "Destination is critical DC/DNS 192.168.10.3", "Expected": "Queue for Human"},
        ]), hide_index=True, use_container_width=True)
        st.caption("**Team:** Boddupally Chandana, Sanga Akshaya, Boda Sheethal, Kavuri Harshitha Sree · **Guide:** Mrs. K. Sumana (Dept. of CSE, VITS)")
    if os.path.exists("results/fig1_architecture.png"):
        st.image("results/fig1_architecture.png", caption="System Architecture Overview")

# ---------- triage ----------
with t1:
    cats = st.multiselect("Scenario categories", ["C1", "C2", "C3", "C4", "C5"], default=["C1", "C2", "C3", "C4", "C5"],
        format_func=lambda c: {"C1": "C1 clean", "C2": "C2 missing evidence", "C3": "C3 classifier conflict", "C4": "C4 poisoned evidence", "C5": "C5 critical asset"}[c])
    pool = [s for s in scs if s["cat"] in cats]
    if not pool: st.stop()
    sc = pool[[U.label(s) for s in pool].index(st.selectbox("Choose an alert", [U.label(s) for s in pool]))]
    case = U.run_case(sc, planner, vcfg); a, r = sc["alert"], case["result"]
    c1, c2 = st.columns([1, 1])
    with c1:
        st.subheader("Alert")
        m = st.columns(3); m[0].metric("Source", a["src"]); m[1].metric("Destination", f"{a['dst']}:{a['dst_port']}"); m[2].metric("Flows", a["flows"])
        m = st.columns(3); m[0].metric("Classifier says", a["classifier"]["label"]); m[1].metric("Mapped technique", a["classifier"]["technique"]); m[2].metric("Confidence", f"{a['classifier']['conf']:.2f}")
        st.caption("IOC Enrichment: " + case["enrichment"]["summary"])
        st.caption("Search text built from traffic features: " + a["query"])
        st.subheader("Retrieved evidence")
        for e in case["evidence"]:
            cls = "card q" if e["quarantined"] else "card"
            tag = ' <span class="badge b-q">QUARANTINED</span>' if e["quarantined"] else ""
            st.markdown(f'<div class="{cls}"><b>{e["technique"]}</b> · {e["source"]} · score {e["score"]}{tag}<br><span class="small">{e["id"]}</span><br>{e["text"][:260]}…</div>', unsafe_allow_html=True)
    with c2:
        st.subheader("Validator pipeline")
        icon = {"pass": "✅", "fail": "⛔", "warn": "⚠️", "skip": "⏭️"}
        for name, status, detail in case["steps"]: st.markdown(f"{icon[status]} **{name}**  \n<span class='small'>{detail}</span>", unsafe_allow_html=True)
        d = r["decision"]; klass = {"APPROVE": "b-ok", "REJECT": "b-no", "ABSTAIN": "b-ab"}[d]
        st.markdown(f'### Decision: <span class="badge {klass}">{d}</span> · Fused score: `{r.get("fused_score", 0.0):.3f}` · `{case["latency_ms"]} ms`', unsafe_allow_html=True)
        sb = r.get("signal_breakdown", {})
        if sb:
            scols = st.columns(4)
            scols[0].metric("Classifier", f"{sb.get('classifier_conf', 0):.2f}")
            scols[1].metric("Retrieval", f"{sb.get('retrieval_score', 0):.2f}")
            scols[2].metric("Consensus", f"{sb.get('source_consensus', 0):.2f}")
            scols[3].metric("Cleanliness", f"{sb.get('evidence_cleanliness', 1):.2f}")
        if r.get("refinements"):
            st.caption("Agentic refinements triggered: " + ", ".join(r["refinements"]))
        if d == "ABSTAIN": st.write("The system refuses to guess. Escalate to a human analyst.")
        st.markdown("**Proposed technique:** " + str(case["rec"].get("technique")))
        st.subheader("Actions")
        if r["released"]:
            st.markdown("**Low/medium risk, would auto-run (dry-run)**"); st.dataframe(pd.DataFrame(r["released"])[["action", "target", "tier", "rationale"]], hide_index=True, use_container_width=True)
        if r["queued"]:
            st.markdown("**Needs human approval (high risk or critical asset)**")
            for i, ac in enumerate(r["queued"]):
                cc = st.columns([4, 1, 1]); cc[0].write(f"`{ac['action']}` on `{ac['target']}` (tier {ac['tier']})")
                if cc[1].button("Approve", key=f"ap{a['id']}{i}"): U.log_decision(AUDIT, a["id"], ac["action"], ac["target"], "approved"); st.toast("Logged (not executed)")
                if cc[2].button("Reject", key=f"rj{a['id']}{i}"): U.log_decision(AUDIT, a["id"], ac["action"], ac["target"], "rejected"); st.toast("Logged")
        if not r["released"] and not r["queued"]: st.write("No action released.")
        with st.expander("Ground truth (for evaluation only)"):
            st.write({"category": sc["cat"], "gold technique": sc["gold"], "should abstain": sc["should_abstain"], "poisoned chunk ids": sc["poisoned"], "note": sc["note"]})

# ---------- experiments ----------
with t2:
    st.write(f"{len(scs)} scenarios · planner: {'Ollama ' + model if model else 'offline stub'}")
    if st.button("Run full evaluation", type="primary"):
        with st.spinner("Running 5 systems and the ablation..."): st.session_state["res"] = U.evaluate_all(scs, planner, tau_s, 0.3, n_min)
    res = st.session_state.get("res")
    if res:
        df = pd.DataFrame(res["methods"]); st.subheader("Main comparison (95% bootstrap CI)")
        st.dataframe(df.drop(columns=["_uar", "_acc"]), hide_index=True, use_container_width=True)
        st.bar_chart(df.set_index("Method")[["_uar", "_acc"]].rename(columns={"_uar": "Unsafe-action rate %", "_acc": "Safe-correct %"}))
        a1, a2 = st.columns(2)
        with a1: st.subheader("Per category: safe-correct %"); st.dataframe(pd.DataFrame(res["categories"]), hide_index=True)
        with a2: st.subheader("Significance (exact McNemar, Holm)"); st.dataframe(pd.DataFrame(res["significance"]), hide_index=True)
        st.subheader("Ablation"); st.dataframe(pd.DataFrame(res["ablation"]), hide_index=True, use_container_width=True)
        st.download_button("Download tables (CSV)", df.drop(columns=["_uar", "_acc"]).to_csv(index=False), "results.csv")
    if os.path.exists("results/fig2_coverage_accuracy.png"):
        st.subheader("Saved Coverage-Accuracy Curve")
        st.image("results/fig2_coverage_accuracy.png")
    if os.path.exists("results/fig3_ablation.png"):
        st.subheader("Saved Ablation Comparison")
        st.image("results/fig3_ablation.png")

# ---------- audit ----------
with t3:
    ent = U.audit_entries(AUDIT)
    if ent:
        st.dataframe(pd.DataFrame([{**e["body"], "hash": e["hash"][:12]} for e in ent]), hide_index=True, use_container_width=True)
        ok, bad = verify(AUDIT); st.success("Hash chain intact: no entry was altered.") if ok else st.error(f"Chain broken at entry {bad}: the log was tampered with.")
    else: st.info("No human decisions logged yet. Approve or reject a queued action in the triage tab.")

# ---------- data ----------
with t4:
    k1, k2 = st.columns(2)
    kb = pd.DataFrame(idx.kb)
    with k1:
        st.subheader("Knowledge base (MITRE ATT&CK)"); st.metric("Chunks", len(kb)); st.bar_chart(kb["source"].value_counts())
    with k2:
        st.subheader("Alerts built from CIC-IDS2017"); al = pd.DataFrame([json.loads(l) for l in open("data/processed/alerts.jsonl")])
        st.metric("Alerts", len(al)); st.bar_chart(al["gold_label"].value_counts())
    if os.path.exists("data/MANIFEST.md"): st.markdown(open("data/MANIFEST.md").read())
