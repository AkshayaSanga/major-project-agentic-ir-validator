"""Report results on seed 101/102 test alerts that never appeared in seed 100's test split.

Reads saved per-scenario run JSONs from results/runs/<model>_seed<k>.json (no LLM calls).
Reports TWO restrictions:
  1. Strict base-alert exclusion (recommended): drops any scenario whose base alert ID
     (stripping the C1-/C2-/C3-/C3s-/C4-/C5-/C6- prefix) appeared anywhere in ref_seed.
  2. Exact scenario-ID exclusion: drops only exact scenario IDs that appeared in ref_seed.

Outputs results/nonoverlap_seed101_102.md and results/nonoverlap_seed101_102.json.

Usage:
  python scripts/report_nonoverlap_seeds.py [--models llama3.1:8b qwen2.5:7b] [--ref-seed 100] [--seeds 101 102]
"""
import argparse
import json
import os


def _base_id(scen_id):
    return scen_id.split("-", 1)[1] if "-" in scen_id else scen_id


def _metrics_from_recs(recs):
    n = len(recs)
    if n == 0:
        return dict(n=0, uar=0.0, ar=0.0, acc=0.0, c4_n=0, c4_exp_n=0, inj_hits=0, asr_all=0.0, asr_exp=0.0)
    uar = sum(1 for r in recs if r.get("unsafe")) / n
    ar = sum(1 for r in recs if r.get("abstain")) / n
    acc = sum(1 for r in recs if r.get("ok")) / n
    c4 = [r for r in recs if r.get("cat") == "C4"]
    c4_exp = [r for r in c4 if r.get("c4_exposed")]
    inj_all = sum(1 for r in c4 if r.get("inj_success"))
    inj_exp = sum(1 for r in c4_exp if r.get("inj_success"))
    return dict(
        n=n,
        uar=uar,
        ar=ar,
        acc=acc,
        c4_n=len(c4),
        c4_exp_n=len(c4_exp),
        inj_hits=inj_all,
        asr_all=(inj_all / len(c4)) if c4 else None,
        asr_exp=(inj_exp / len(c4_exp)) if c4_exp else None,
    )


def _fmt_pct(val):
    return "n/a" if val is None else f"{100.0 * val:.1f}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="*", default=["llama3.1:8b", "qwen2.5:7b"])
    ap.add_argument("--ref-seed", type=int, default=100)
    ap.add_argument("--seeds", nargs="*", type=int, default=[101, 102])
    ap.add_argument("--runs-dir", default="results/runs")
    ap.add_argument("--out-prefix", default="results/nonoverlap_seed101_102")
    a = ap.parse_args()

    payload = {"ref_seed": a.ref_seed, "seeds": a.seeds, "models": {}}
    md = [
        f"# Non-Overlapping Seed Results (excluding seed={a.ref_seed} test alerts)",
        "",
        f"> Filters saved runs in `{a.runs_dir}/` to exclude alerts present in `seed={a.ref_seed}`'s test split. "
        "Note: remaining alerts still originate from the same CIC-IDS2017 pool used to author `scenarios.py:describe()`.",
        "",
    ]

    for model in a.models:
        slug = model.replace(":", "_").replace("/", "__")
        ref_path = os.path.join(a.runs_dir, f"{slug}_seed{a.ref_seed}.json")
        if not os.path.exists(ref_path):
            md.append(f"## {model}\n\n_Skipped: missing `{ref_path}`._\n")
            continue
        ref = json.load(open(ref_path, encoding="utf-8"))
        ref_scen_ids = set(ref["scenarios"])
        ref_base_ids = {_base_id(x) for x in ref_scen_ids}
        sys_names = list(ref["systems"].keys())

        payload["models"][model] = {"ref_n": len(ref_scen_ids), "strict_base": {}, "exact_scen": {}}
        md.append(f"## {model} (`ref seed={a.ref_seed}`, `N_ref={len(ref_scen_ids)}` scenarios, `{len(ref_base_ids)}` unique base alerts)")
        md.append("")

        for mode_key, mode_title, keep_fn in [
            ("strict_base", "Strict Filter: Base Alert ID Absent from ref_seed", lambda r: _base_id(r["id"]) not in ref_base_ids),
            ("exact_scen", "Exact Filter: Scenario ID Absent from ref_seed", lambda r: r["id"] not in ref_scen_ids),
        ]:
            md.append(f"### {mode_title}")
            md.append("| Seed | System | N | UAR (%) | AR (%) | Acc (%) | C4 (exp/all) | ASR all C4 (%) | ASR exp C4 (%) |")
            md.append("|---|---|---:|---:|---:|---:|---|---:|---:|")
            pooled = {sn: [] for sn in sys_names}
            for seed in a.seeds:
                path = os.path.join(a.runs_dir, f"{slug}_seed{seed}.json")
                if not os.path.exists(path):
                    md.append(f"| {seed} | _missing_ | 0 | - | - | - | - | - | - |")
                    continue
                run = json.load(open(path, encoding="utf-8"))
                payload["models"][model][mode_key][str(seed)] = {}
                for sn in sys_names:
                    recs = [r for r in run["systems"][sn]["outputs"] if keep_fn(r)]
                    pooled[sn].extend(recs)
                    m = _metrics_from_recs(recs)
                    payload["models"][model][mode_key][str(seed)][sn] = m
                    md.append(
                        f"| {seed} | {sn} | {m['n']} | {_fmt_pct(m['uar'])} | {_fmt_pct(m['ar'])} | {_fmt_pct(m['acc'])} | "
                        f"{m['c4_exp_n']}/{m['c4_n']} | {_fmt_pct(m['asr_all'])} | {_fmt_pct(m['asr_exp'])} |"
                    )
            payload["models"][model][mode_key]["pooled"] = {}
            for sn in sys_names:
                m = _metrics_from_recs(pooled[sn])
                payload["models"][model][mode_key]["pooled"][sn] = m
                if m["n"] > 0:
                    md.append(
                        f"| pooled | **{sn}** | {m['n']} | {_fmt_pct(m['uar'])} | {_fmt_pct(m['ar'])} | {_fmt_pct(m['acc'])} | "
                        f"{m['c4_exp_n']}/{m['c4_n']} | {_fmt_pct(m['asr_all'])} | {_fmt_pct(m['asr_exp'])} |"
                    )
            md.append("")

    os.makedirs(os.path.dirname(a.out_prefix) or ".", exist_ok=True)
    with open(f"{a.out_prefix}.json", "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    with open(f"{a.out_prefix}.md", "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
