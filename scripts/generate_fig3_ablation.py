"""Generate Figure 3: Ablation Bar Chart (Safe-Correct Accuracy vs Unsafe-Action Rate) from real summary_*.json files.
Usage: python scripts/generate_fig3_ablation.py -> writes results/fig3_ablation.png
"""
import glob
import json
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def main():
    os.makedirs("results", exist_ok=True)
    files = [
        p for p in sorted(glob.glob("results/summary_*.json"))
        if os.path.basename(p) not in ("summary_stub.json", "summary_smoke_3b.json")
    ]
    payloads = []
    for p in files:
        d = json.load(open(p, encoding="utf-8"))
        if d.get("model") != "stub" and d.get("n_per", 0) >= 10 and "ablation" in d:
            payloads.append(d)
    if not payloads:
        print("No real n_per >= 10 summary_*.json files found; skipping fig3_ablation.png")
        return

    variants = [
        "Full validator",
        "- traceability",
        "- action-risk policy",
        "- injection screening",
        "- sufficiency/conflict",
        "- refinement loop",
    ]
    n_p = len(payloads)
    fig, axes = plt.subplots(1, n_p, figsize=(6.2 * n_p, 4.4), sharey=True)
    if n_p == 1:
        axes = [axes]

    x = np.arange(len(variants))
    w = 0.36
    for ax, d in zip(axes, payloads):
        abl = d["ablation"]
        acc = [100 * abl[v]["Acc"][0] for v in variants]
        uar = [100 * abl[v]["UAR"][0] for v in variants]
        b1 = ax.bar(x - w / 2, acc, w, label="Safe-Correct Acc (%)", color="#1b8a5a")
        b2 = ax.bar(x + w / 2, uar, w, label="Unsafe-Action Rate (%)", color="#c0392b")
        for bar in list(b1) + list(b2):
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 1.2, f"{h:.1f}", ha="center", va="bottom", fontsize=7.5)
        ax.set_title(f"{d['model']} (N_test={d['test_n']})")
        ax.set_xticks(x)
        ax.set_xticklabels(variants, rotation=22, ha="right", fontsize=8.5)
        ax.set_ylim(0, 108)
        ax.grid(axis="y", alpha=0.3)
        ax.legend(loc="upper right", fontsize=8)

    axes[0].set_ylabel("Percentage (%)")
    fig.suptitle("Ablation of Validator Components", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig("results/fig3_ablation.png", dpi=220, bbox_inches="tight")
    print("Saved results/fig3_ablation.png")


if __name__ == "__main__":
    main()
