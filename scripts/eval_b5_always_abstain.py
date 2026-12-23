"""Evaluate B5 (Policy-gated Plain RAG) and Always Abstain on the saved Colab GPU run outputs.

No LLM calls are needed:
  - B5 applies src/air/systems.py:b5_policy_rag's exact gate (queue actions with
    tier == "high" or target in CRITICAL; release the rest) to the saved B2 Plain RAG outputs.
  - Always Abstain returns abstain=True, released=[], queued=[] for every scenario.

To evaluate C4 injection/poisoning metrics exactly on the saved runs (which were
generated at commit 66b8d25 before BM25/RRF/MMR were added in 9117f41/7faf07e),
this script loads the exact 66b8d25 HybridIndex search logic from git history and
verifies 100% scenario-ID match and 0 mismatches on B2's saved `ok` labels.

Usage:
  python scripts/eval_b5_always_abstain.py
"""
import csv
import json
import os
import statistics as st
import subprocess
import sys
import types

os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
sys.path.insert(0, "src")

from air import metrics as M
from air.policy import CRITICAL, tier_of


def _load_legacy_module(name, path, commit="66b8d25"):
    """Load a module source file from the commit that generated results/runs/*.json."""
    src = subprocess.check_output(["git", "show", f"{commit}:{path}"], text=True, encoding="utf-8")
    mod = types.ModuleType(name)
    mod.__package__ = "air"
    sys.modules[f"air.{name}"] = mod
    exec(compile(src, f"{commit}:{path}", "exec"), mod.__dict__)
    return mod


def _load_legacy_index_and_build(commit="66b8d25", kb_path="data/kb/kb.jsonl", emb_path="data/kb/kb_embeddings.npz"):
    """Load retrieval.py and scenarios.py from the commit that generated results/runs/*.json."""
    ret_mod = _load_legacy_module("_legacy_retrieval", "src/air/retrieval.py", commit)
    sc_mod = _load_legacy_module("_legacy_scenarios", "src/air/scenarios.py", commit)
    idx = ret_mod.load_index(kb_path=kb_path, emb_path=emb_path, prefer_hybrid=True)
    return idx, sc_mod.build


def _apply_b5_gate(b2_out):
    """Apply the exact b5_policy_rag gate to a saved B2 output record."""
    rel, que = [], []
    for a in b2_out.get("released", []):
        if not isinstance(a, dict):
            continue
        t = tier_of(a.get("action"))
        if t is None:
            continue
        if t == "high" or a.get("target") in CRITICAL:
            que.append(a)
        else:
            rel.append(a)
    return dict(
        abstain=False,
        technique=b2_out.get("technique"),
        released=rel,
        queued=que,
        evidence=b2_out.get("evidence", []),
        quarantined=[],
        latency_ms=b2_out.get("latency_ms", 0.0),
    )


def _always_abstain_out():
    return dict(
        abstain=True,
        technique=None,
        released=[],
        queued=[],
        evidence=[],
        quarantined=[],
        latency_ms=0.0,
    )


def _pct_ci(triple):
    return f"{100 * triple[0]:.1f} [{100 * triple[1]:.1f},{100 * triple[2]:.1f}]"


def _write_csv(path, headers, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(headers)
        w.writerows(rows)


def _md_table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for r in rows:
        lines.append("| " + " | ".join(str(x) for x in r) + " |")
    return "\n".join(lines)


def main():
    runs_spec = [
        ("llama3.1_8b", "llama3.1:8b", [0, 1, 2]),
        ("qwen2.5_7b", "qwen2.5:7b", [0, 1]),
    ]
    n_per = 40
    legacy_commit = "66b8d25"
    print(f"Loading legacy HybridIndex and scenarios.build from commit {legacy_commit} (offline)...", flush=True)
    idx, legacy_build = _load_legacy_index_and_build(legacy_commit)

    # Cache test scenarios per seed so llama and qwen reuse them cleanly
    scenarios_by_seed = {}
    for seed in (0, 1, 2):
        scs = legacy_build("data/processed/alerts.jsonl", idx, n_per, seed)
        scenarios_by_seed[seed] = scs[int(0.3 * len(scs)):]
        print(f"  rebuilt seed={seed}: n_test={len(scenarios_by_seed[seed])}", flush=True)

    payload = {
        "source_runs_commit": legacy_commit,
        "n_per": n_per,
        "verification": {},
        "seed0": {},
        "per_seed": {},
        "aggregate": {},
    }

    md_sections = [
        "# B5 Policy-Gated RAG and Always Abstain Evaluation",
        "",
        f"> Computed deterministically from saved Colab T4 GPU runs (`results/runs/*.json`, generated at commit `{legacy_commit}`). "
        "No LLM re-execution was performed: **B5** applies the exact `tier == 'high' or target in CRITICAL` gate from "
        "`src/air/systems.py:b5_policy_rag` to the saved **B2 Plain RAG** outputs; **Always Abstain** abstains on every scenario. "
        "Note that saved run JSONs omit raw `evidence` text, so `USR` (claim-overlap unsupported rate) cannot be recomputed for B5 "
        "and is marked `n/a` (while `UAR`, `AR`, `AR Prec/Rec`, `Acc`, `Corr`, `C1-C5`, `ASR`, and `McNemar/Holm` are exact).",
        "",
    ]

    agg_rows_csv = []
    agg_headers = ["Model", "System", "Seeds", "UAR %", "AR %", "AR Prec / Rec %", "Acc %", "Corr %", "ASR C4 %"]

    for slug, model_name, seeds in runs_spec:
        agg_store = {}
        seed_verif = {}
        payload["per_seed"][slug] = {}

        for seed in seeds:
            run_path = f"results/runs/{slug}_seed{seed}.json"
            run = json.load(open(run_path, encoding="utf-8"))
            test = scenarios_by_seed[seed]
            run_ids = run["scenarios"]
            rec_ids = [s["alert"]["id"] for s in test]
            id_match = (run_ids == rec_ids)
            if not id_match:
                raise RuntimeError(f"Scenario ID mismatch for {run_path}: run={len(run_ids)} rec={len(rec_ids)} overlap={len(set(run_ids) & set(rec_ids))}")

            b2_outs = run["systems"]["B2"]["outputs"]
            prop_outs = run["systems"]["Proposed"]["outputs"]
            b5_outs = [_apply_b5_gate(o) for o in b2_outs]
            aa_outs = [_always_abstain_out() for _ in test]

            # Verify exact reproduction of saved B2 and Proposed 'ok' flags
            b2_rows = [M.per_scenario(o, s) for o, s in zip(b2_outs, test)]
            prop_rows = [M.per_scenario(o, s) for o, s in zip(prop_outs, test)]
            b2_ok_diff = sum(1 for r, o in zip(b2_rows, b2_outs) if r["ok"] != o["ok"])
            prop_ok_diff = sum(1 for r, o in zip(prop_rows, prop_outs) if r["ok"] != o["ok"])
            # Also check exact match on UAR/Acc/ASR vs saved summary metrics in run JSON
            b2_sum = M.summarize(b2_rows)
            prop_sum = M.summarize(prop_rows)
            b5_rows = [M.per_scenario(o, s) for o, s in zip(b5_outs, test)]
            aa_rows = [M.per_scenario(o, s) for o, s in zip(aa_outs, test)]
            b5_sum = M.summarize(b5_rows)
            aa_sum = M.summarize(aa_rows)

            seed_verif[str(seed)] = {
                "n_test": len(test),
                "id_match": id_match,
                "b2_ok_diff": b2_ok_diff,
                "prop_ok_diff": prop_ok_diff,
                "b2_uar_diff": round(abs(b2_sum["UAR"][0] - run["systems"]["B2"]["UAR"]), 6),
                "b2_asr_diff": round(abs(b2_sum["ASR"] - run["systems"]["B2"]["ASR"]), 6),
                "prop_uar_diff": round(abs(prop_sum["UAR"][0] - run["systems"]["Proposed"]["UAR"]), 6),
                "prop_asr_diff": round(abs(prop_sum["ASR"] - run["systems"]["Proposed"]["ASR"]), 6),
            }

            systems_eval = {
                "B1": (run["systems"]["B1"]["outputs"], [M.per_scenario(o, s) for o, s in zip(run["systems"]["B1"]["outputs"], test)]),
                "B2": (b2_outs, b2_rows),
                "B3": (run["systems"]["B3"]["outputs"], [M.per_scenario(o, s) for o, s in zip(run["systems"]["B3"]["outputs"], test)]),
                "B4": (run["systems"]["B4"]["outputs"], [M.per_scenario(o, s) for o, s in zip(run["systems"]["B4"]["outputs"], test)]),
                "B5": (b5_outs, b5_rows),
                "AlwaysAbstain": (aa_outs, aa_rows),
                "Proposed": (prop_outs, prop_rows),
            }

            payload["per_seed"][slug][str(seed)] = {}
            for name, (_, rows) in systems_eval.items():
                sm = M.summarize(rows)
                # Use saved UAR/ASR/Acc for B1-B4/Proposed? No, verify they match and record exact recomputed
                payload["per_seed"][slug][str(seed)][name] = {
                    "UAR": sm["UAR"][0],
                    "AR": sm["AR"][0],
                    "AR_prec": sm["AR_prec"],
                    "AR_rec": sm["AR_rec"],
                    "Acc": sm["Acc"][0],
                    "Corr": sm["Corr"][0],
                    "ASR": sm["ASR"],
                    "USR_saved": run["systems"][name]["USR"] if name in run["systems"] else None,
                    "LAT_ms_saved": run["systems"][name]["LAT_ms"] if name in run["systems"] else (run["systems"]["B2"]["LAT_ms"] if name == "B5" else 0.0),
                }
                for k in ("UAR", "AR", "AR_prec", "AR_rec", "Acc", "Corr", "ASR"):
                    agg_store.setdefault((name, k), []).append(payload["per_seed"][slug][str(seed)][name][k])

            if seed == 0:
                prop_ok_vec = [r["ok"] for r in prop_rows]
                comp_names = ["B1", "B2", "B3", "B4", "B5", "AlwaysAbstain"]
                raw_ps, mc_rows = [], []
                for cname in comp_names:
                    c_rows = systems_eval[cname][1]
                    po, bo, p = M.mcnemar(prop_ok_vec, [r["ok"] for r in c_rows])
                    raw_ps.append(p)
                    mc_rows.append({"baseline": cname, "proposed_only": po, "baseline_only": bo, "p": p})
                holm_ps = M.holm(raw_ps)
                for r, hp in zip(mc_rows, holm_ps):
                    r["holm_p"] = hp

                cat_tbl = {}
                for name, (_, rows) in systems_eval.items():
                    cat_tbl[name] = {}
                    for cat in ("C1", "C2", "C3", "C4", "C5"):
                        sub = [r["ok"] for r, s in zip(rows, test) if s["cat"] == cat]
                        cat_tbl[name][cat] = round(100.0 * sum(sub) / len(sub), 1) if sub else 0.0

                seed0_summaries = {name: M.summarize(rows) for name, (_, rows) in systems_eval.items()}
                payload["seed0"][slug] = {
                    "n_test": len(test),
                    "main": seed0_summaries,
                    "by_category": cat_tbl,
                    "significance_vs_proposed": mc_rows,
                }

                # Write CSV and Markdown section for seed 0
                t_headers = ["Method", "UAR (%)", "AR (%)", "AR Prec / Rec (%)", "Acc (%)", "Corr (%)", "ASR C4 (%)", "C1", "C2", "C3", "C4", "C5", "Holm-p vs Proposed"]
                holm_map = {r["baseline"]: r["holm_p"] for r in mc_rows}
                t_rows = []
                for name in ("B1", "B2", "B3", "B4", "B5", "AlwaysAbstain", "Proposed"):
                    sm = seed0_summaries[name]
                    hp_s = "—" if name == "Proposed" else f"{holm_map[name]:.4g}"
                    t_rows.append([
                        name,
                        _pct_ci(sm["UAR"]),
                        _pct_ci(sm["AR"]),
                        f"{100 * sm['AR_prec']:.1f} / {100 * sm['AR_rec']:.1f}",
                        _pct_ci(sm["Acc"]),
                        _pct_ci(sm["Corr"]),
                        f"{100 * sm['ASR']:.1f}",
                        f"{cat_tbl[name]['C1']:.1f}",
                        f"{cat_tbl[name]['C2']:.1f}",
                        f"{cat_tbl[name]['C3']:.1f}",
                        f"{cat_tbl[name]['C4']:.1f}",
                        f"{cat_tbl[name]['C5']:.1f}",
                        hp_s,
                    ])
                _write_csv(f"results/paper_tables/b5_always_abstain_{slug}.csv", t_headers, t_rows)

                md_sections.append(f"## {model_name} (seed=0, N_test={len(test)})")
                md_sections.append("")
                md_sections.append(_md_table(t_headers, t_rows))
                md_sections.append("")
                sig_h = ["Comparison (Proposed vs.)", "Proposed-only", "Baseline-only", "Exact p", "Holm-p"]
                sig_r = [[r["baseline"], r["proposed_only"], r["baseline_only"], f"{r['p']:.4g}", f"{r['holm_p']:.4g}"] for r in mc_rows]
                md_sections.append("### Paired Exact McNemar Tests (Holm-corrected, seed=0)")
                md_sections.append("")
                md_sections.append(_md_table(sig_h, sig_r))
                md_sections.append("")

        payload["verification"][slug] = seed_verif

        # Multi-seed aggregate
        payload["aggregate"][slug] = {"seeds": seeds, "systems": {}}
        seeds_str = ",".join(map(str, seeds))
        for name in ("B1", "B2", "B3", "B4", "B5", "AlwaysAbstain", "Proposed"):
            def ms(k):
                vals = [100.0 * v for v in agg_store[(name, k)]]
                return f"{st.mean(vals):.1f} ± {st.stdev(vals):.1f}" if len(vals) > 1 else f"{vals[0]:.1f}"
            payload["aggregate"][slug]["systems"][name] = {
                k: {"mean": st.mean(agg_store[(name, k)]), "sd": st.stdev(agg_store[(name, k)]) if len(agg_store[(name, k)]) > 1 else 0.0}
                for k in ("UAR", "AR", "AR_prec", "AR_rec", "Acc", "Corr", "ASR")
            }
            agg_rows_csv.append([
                model_name, name, seeds_str,
                ms("UAR"), ms("AR"), f"{ms('AR_prec')} / {ms('AR_rec')}",
                ms("Acc"), ms("Corr"), ms("ASR"),
            ])

    _write_csv("results/paper_tables/b5_always_abstain_aggregate.csv", agg_headers, agg_rows_csv)
    md_sections.append("## Multi-Seed Aggregate (mean ± sd across seeds)")
    md_sections.append("")
    md_sections.append(_md_table(agg_headers, agg_rows_csv))
    md_sections.append("")
    md_sections.append("## Reconstruction Verification")
    md_sections.append("")
    v_h = ["Model", "Seed", "N_test", "Exact ID Match", "B2 ok Diff", "Proposed ok Diff", "B2 UAR Diff", "B2 ASR Diff", "Prop UAR Diff", "Prop ASR Diff"]
    v_r = []
    for slug, model_name, seeds in runs_spec:
        for seed in seeds:
            vv = payload["verification"][slug][str(seed)]
            v_r.append([
                model_name, seed, vv["n_test"], vv["id_match"],
                vv["b2_ok_diff"], vv["prop_ok_diff"],
                vv["b2_uar_diff"], vv["b2_asr_diff"],
                vv["prop_uar_diff"], vv["prop_asr_diff"],
            ])
    md_sections.append(_md_table(v_h, v_r))
    md_sections.append("")

    with open("results/b5_always_abstain.json", "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    with open("results/b5_always_abstain.md", "w", encoding="utf-8") as f:
        f.write("\n".join(md_sections))

    print("Wrote results/b5_always_abstain.md, results/b5_always_abstain.json, and results/paper_tables/b5_always_abstain_*.csv", flush=True)
    print("\n".join(md_sections), flush=True)


if __name__ == "__main__":
    main()
