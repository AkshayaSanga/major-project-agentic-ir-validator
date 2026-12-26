"""Generate publication-grade Figure 1: Evidence-Gated Agentic Incident Response Architecture.
Usage: python scripts/generate_fig1.py -> writes results/fig1_architecture.png"""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

os.makedirs("results", exist_ok=True)
fig, ax = plt.subplots(figsize=(11.5, 6.2))
ax.set_xlim(0, 100)
ax.set_ylim(0, 62)
ax.axis("off")

def box(x, y, w, h, title, body="", fc="#f8f9fa", ec="#2c3e50", lw=1.5, title_color="#1a252f"):
    p = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.6,rounding_size=1.2", facecolor=fc, edgecolor=ec, linewidth=lw)
    ax.add_patch(p)
    if body:
        ax.text(x + w / 2, y + h * 0.70, title, ha="center", va="center", fontsize=10.2, fontweight="bold", color=title_color)
        ax.text(x + w / 2, y + h * 0.30, body, ha="center", va="center", fontsize=8.4, color="#2c3e50", linespacing=1.22)
    else:
        ax.text(x + w / 2, y + h / 2, title, ha="center", va="center", fontsize=10.2, fontweight="bold", color=title_color)

def arrow(x1, y1, x2, y2, label="", color="#2c3e50", ls="-", rad=0.0, dy=1.2, dx=0.0):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(arrowstyle="-|>,head_width=0.5,head_length=0.65", color=color, lw=1.4, linestyle=ls, connectionstyle=f"arc3,rad={rad}"),
    )
    if label:
        mx, my = (x1 + x2) / 2 + dx, (y1 + y2) / 2 + dy
        ax.text(mx, my, label, ha="center", va="center", fontsize=7.6, color=color, fontweight="bold",
                bbox=dict(boxstyle="round,pad=0.14", facecolor="white", edgecolor="none", alpha=0.90))

# Title banner
ax.text(50, 59.5, "Evidence-Gated Agentic Incident Response Architecture (Dry-Run)", ha="center", va="center", fontsize=12.8, fontweight="bold", color="#1a252f")

# Layer 1: Ingestion & Enrichment
box(2, 44, 17, 10.5, "1. Alert Ingestion", "CIC-IDS2017 Flows\nIOC Extract + RFC1918 Tag", fc="#ebf5fb", ec="#2980b9")
box(23, 44, 18, 10.5, "2. IOC Enrichment", "External Snapshot Lookup\n(Skip Private / Flag Critical)", fc="#ebf5fb", ec="#2980b9")
arrow(19.6, 49.2, 22.4, 49.2)

# Layer 2: Hybrid Retrieval (middle) & Threat Classifier (bottom)
box(22.5, 27, 19.5, 11.5, "4. Hybrid Retrieval", "ATT&CK (6,865) + CISA (293)\nBM25+MiniLM RRF/MMR (k=6)", fc="#eefaf3", ec="#1e8449")
box(2, 11, 18, 11.5, "3. Threat Classifier", "Random Forest (CIC-IDS2017)\nTechnique + Conf. Score", fc="#eefaf3", ec="#1e8449")

arrow(10.5, 43.4, 10.5, 23.1)
arrow(19.6, 46.0, 22.6, 35.5)

# Layer 3: LLM Planner & Deterministic Validator
box(46, 35, 21, 12.5, "5. Local LLM Planner", "Ollama (Llama 3.1 8B / Qwen 2.5 7B)\nAnswer-Free Untrusted JSON", fc="#fef9e7", ec="#d68910")
arrow(41.6, 48.0, 45.4, 43.5)
arrow(41.6, 33.0, 45.4, 39.0)
arrow(20.6, 18.5, 45.4, 36.8, rad=0.22)

box(46, 9, 23, 18.5, "6. Deterministic Validator",
    "1) Schema  2) 2-Layer Pre-Screen\n& Clean Backfill  3) Sufficiency/\nConflict  4) Sent. Traceability\n5) Risk Policy (No Learned Wts)",
    fc="#fdedec", ec="#c0392b", lw=1.8, title_color="#922b21")
arrow(56.5, 34.4, 56.5, 28.1, "JSON Plan")
arrow(20.6, 15.0, 45.4, 15.0, "Clf. Signal", color="#1e8449")

# Bounded Refinement Loop
arrow(45.4, 21.5, 32.0, 26.4, "ABSTAIN (Insufficient)\nRefinement (<=1)", color="#b9770e", ls="--", rad=-0.22, dy=-2.7, dx=-0.8)

# Layer 4: Outcomes, Human Gate, Dry-Run, Audit
box(75, 44, 21, 10.5, "APPROVE: Low/Med Risk", "Auto-Queued to Dry-Run\nExecutor (No Live Action)", fc="#e8f8f5", ec="#117864")
box(74.5, 28, 22, 10.5, "APPROVE: Human Gate", "High-Risk or Critical Asset\n172.16.0.1 | 205.174.165.80\n192.168.10.3", fc="#f4ecf7", ec="#7d3c98")
box(75, 13.5, 21, 9, "ABSTAIN / REJECT", "Escalate to SOC Analyst\nwith Evidence Bundle", fc="#fdedec", ec="#c0392b")
box(75, 2, 21, 7.5, "Hash-Chained Audit Log", "SHA-256 JSONL + FastAPI\n& Streamlit SOC Console", fc="#eaeded", ec="#566573")

arrow(69.6, 23.0, 74.4, 48.5, "Pass (Low/Med)", color="#117864")
arrow(69.6, 19.5, 74.0, 33.0, "Pass (High/Crit)", color="#7d3c98", dy=1.0, dx=-1.0)
arrow(69.6, 15.5, 74.4, 18.0, "Fail / Abstain", color="#c0392b")
arrow(85.5, 12.9, 85.5, 10.1, color="#566573")
ax.plot([96.6, 98.4, 98.4, 96.6], [49.2, 49.2, 5.8, 5.8], linestyle=":", color="#566573", lw=1.3)
ax.plot([96.6, 98.4], [33.2, 33.2], linestyle=":", color="#566573", lw=1.3)
arrow(98.4, 5.8, 96.6, 5.8, color="#566573", ls=":")

plt.tight_layout()
plt.savefig("results/fig1_architecture.png", dpi=300, bbox_inches="tight")
print("Saved results/fig1_architecture.png")
