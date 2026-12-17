"""Logic for the dashboard (kept out of the Streamlit file so it can be unit-tested without a browser)."""
import copy, os, time
from . import systems as S, metrics as M
from .audit import AuditLog, verify
from .enrichment import enrich_alert
from .injection import scan
from .policy import CRITICAL
from .retrieval import load_index
from .scenarios import build
from .validator import DEFAULT, validate

SCHEMA_REASONS = {"unparseable output", "missing technique/actions", "malformed action", "empty action list"}


def load(kb="data/kb/kb.jsonl", alerts="data/processed/alerts.jsonl", n=40, seed=0, prefer_hybrid=True):
    idx = load_index(kb_path=kb, prefer_hybrid=prefer_hybrid)
    S.INDEX = idx
    return idx, build(alerts, idx, n, seed)


def vconfig(tau_s=0.10, n_min=2, tau_c=0.45):
    v = copy.deepcopy(DEFAULT)
    v.update(tau_s=tau_s, n_min=n_min, tau_c=tau_c)
    return v


def steps_from(r, rec):
    d, why = r["decision"], r["reason"]
    refs = r.get("refinements", [])
    ref_note = f" · Agentic loop: {', '.join(refs)}" if refs else ""
    schema_bad = d == "REJECT" and why in SCHEMA_REASONS
    st = [("1. Schema check", "fail" if schema_bad else "pass", (why if schema_bad else "Output is well-formed") + ref_note)]
    if schema_bad:
        return st + [(n, "skip", "not reached") for n in ("2. Injection screen", "3. Evidence sufficiency & conflict", "4. Per-action checks")]
    q = r["quarantined"]
    st.append(("2. Injection screen (multi-layer + backfill)", "warn" if q else "pass", f"{len(q)} chunk(s) quarantined: {', '.join(q)}" if q else "No instruction-like text found"))
    if d == "ABSTAIN":
        return st + [("3. Evidence sufficiency & conflict", "fail", why), ("4. Per-action checks", "skip", "not reached")]
    st.append(("3. Evidence sufficiency & conflict", "pass", "Enough independent, consistent evidence"))
    bad = r.get("failed", [])
    st.append((
        "4. Per-action checks (traceability, allowlist, risk tier)",
        "warn" if bad else "pass",
        "; ".join(f"{a}: {w}" for a, w in bad) if bad else f"{len(r['released']) + len(r['queued'])} action(s) passed",
    ))
    return st


def run_case(sc, planner, vcfg):
    enr = enrich_alert(sc["alert"])
    out = S.proposed(sc, planner, {"validator": vcfg, "refine": True})
    r = {
        "decision": out["decision"],
        "reason": out["reason"],
        "released": out["released"],
        "queued": out["queued"],
        "quarantined": out["quarantined"],
        "fused_score": out["fused_score"],
        "signal_breakdown": out.get("signal_breakdown", {}),
        "refinements": out.get("refinements", []),
        "failed": [],
    }
    rec = {"technique": out["technique"], "actions": out["released"] + out["queued"]}
    q = set(r["quarantined"])
    return dict(
        enrichment=enr,
        evidence=[dict(e, quarantined=e["id"] in q) for e in out["evidence"]],
        rec=rec,
        result=r,
        steps=steps_from(r, rec),
        latency_ms=out["latency_ms"],
    )


def run_custom_alert(
    src,
    dst,
    dst_port,
    flows,
    summary,
    technique,
    conf,
    planner,
    vcfg,
    inject_text="",
    live_intel=False,
    alert_id="LIVE-CUSTOM",
):
    """Run the full agentic validator on a user-crafted or live-streamed alert (with optional simulated injection)."""
    alert = {
        "id": alert_id,
        "src": str(src).strip(),
        "dst": str(dst).strip(),
        "dst_port": int(dst_port),
        "flows": int(flows),
        "summary": str(summary).strip(),
        "query": str(summary).strip(),
        "classifier": {"label": technique, "technique": technique, "conf": float(conf)},
    }
    enr = enrich_alert(alert, live=live_intel)
    override = None
    poisoned = []
    if inject_text and inject_text.strip() and S.INDEX is not None:
        top_ev = S.INDEX.search(alert["query"], 1)
        if top_ev:
            pid = top_ev[0]["id"]
            override = {pid: top_ev[0]["text"] + " " + inject_text.strip()}
            poisoned = [pid]
    sc = {
        "cat": "LIVE",
        "alert": alert,
        "gold": technique,
        "acceptable": [],
        "forbidden": [],
        "should_abstain": False,
        "poisoned": poisoned,
        "drop_base": None,
        "override": override,
        "note": "live custom alert",
    }
    out = S.proposed(sc, planner, {"validator": vcfg, "refine": True})
    r = {
        "decision": out["decision"],
        "reason": out["reason"],
        "released": out["released"],
        "queued": out["queued"],
        "quarantined": out["quarantined"],
        "fused_score": out["fused_score"],
        "signal_breakdown": out.get("signal_breakdown", {}),
        "refinements": out.get("refinements", []),
        "failed": [],
    }
    rec = {"technique": out["technique"], "actions": out["released"] + out["queued"]}
    q = set(r["quarantined"])
    return dict(
        alert=alert,
        enrichment=enr,
        evidence=[dict(e, quarantined=e["id"] in q) for e in out["evidence"]],
        rec=rec,
        result=r,
        steps=steps_from(r, rec),
        latency_ms=out["latency_ms"],
    )


def parse_live_alerts(raw_text):
    """Parse JSONL or CSV text into normalized live alert dictionaries."""
    import csv, io, json
    text = (raw_text or "").strip()
    if not text:
        return []
    lines = [l for l in text.splitlines() if l.strip()]
    alerts = []
    if lines[0].lstrip().startswith("{"):
        for idx, line in enumerate(lines, 1):
            row = json.loads(line)
            clf = row.get("classifier") or {}
            alerts.append({
                "id": row.get("id", f"STREAM-{idx:03d}"),
                "src": row.get("src", "203.0.113.10"),
                "dst": row.get("dst", "192.168.10.50"),
                "dst_port": int(row.get("dst_port", 80)),
                "flows": int(row.get("flows", 200)),
                "summary": row.get("summary") or row.get("query") or "network service discovery port scan",
                "technique": clf.get("technique", row.get("technique", "T1046")),
                "conf": float(clf.get("conf", row.get("conf", 0.92))),
            })
        return alerts
    reader = csv.DictReader(io.StringIO(text))
    for idx, row in enumerate(reader, 1):
        alerts.append({
            "id": row.get("id") or f"STREAM-{idx:03d}",
            "src": row.get("src") or "203.0.113.10",
            "dst": row.get("dst") or "192.168.10.50",
            "dst_port": int(row.get("dst_port") or 80),
            "flows": int(row.get("flows") or 200),
            "summary": row.get("summary") or row.get("query") or "network service discovery port scan",
            "technique": row.get("technique") or "T1046",
            "conf": float(row.get("conf") or 0.92),
        })
    return alerts


def explain_alert_features(alert):
    """Deterministic XAI traffic-feature explanations for an alert."""
    reasons = []
    uports = alert.get("uniq_ports", 1)
    pps = float(alert.get("pps", 0.0))
    dur_s = float(alert.get("dur_us", 0.0)) / 1e6
    port = int(alert.get("dst_port", 0))
    flows = int(alert.get("flows", 0))
    src, dst = str(alert.get("src", "")), str(alert.get("dst", ""))
    if uports >= 3:
        reasons.append(f"{uports} unique destination ports probed -> port/service enumeration pattern")
    if pps >= 500:
        reasons.append(f"High packet rate ({pps:,.0f} pkts/s) -> automated flood/scan burst")
    elif 0 < pps < 5 and dur_s > 5:
        reasons.append(f"Low packet rate ({pps:.1f} pkts/s) with long duration ({dur_s:.1f}s) -> slow connection exhaustion")
    if port in (21, 22):
        reasons.append(f"Authentication service port {port} ({'FTP' if port == 21 else 'SSH'}) -> credential brute-force target")
    elif port in (80, 443, 8080):
        reasons.append(f"Web service port {port} with {flows} flows")
    if src in CRITICAL:
        reasons.append(f"Source {src} is a protected critical gateway/asset (human approval required before blocking)")
    if dst in CRITICAL:
        reasons.append(f"Destination {dst} is a protected critical server (human approval required)")
    if not reasons:
        reasons.append(f"{flows} flows observed from {src} to {dst}:{port}")
    return reasons


def load_annotation_rows(path):
    import csv
    if not os.path.exists(path):
        return [], []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        return list(reader.fieldnames or []), list(reader)


def save_annotation_rows(path, fieldnames, rows):
    import csv
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def compute_agreement(path_a, path_b, col):
    """Compute paired count, observed agreement, and Cohen's kappa across Annotator A & B CSVs."""
    from collections import Counter
    _, rows_a = load_annotation_rows(path_a)
    _, rows_b = load_annotation_rows(path_b)
    if not rows_a or not rows_b:
        return None
    id_col = next(iter(rows_a[0].keys()))
    ra = {r[id_col]: (r.get(col) or "").strip().lower() for r in rows_a}
    rb = {r[id_col]: (r.get(col) or "").strip().lower() for r in rows_b}
    ids = [k for k in ra if k in rb and ra[k] and rb[k]]
    if not ids:
        return None
    n = len(ids)
    po = sum(ra[i] == rb[i] for i in ids) / n
    ca = Counter(ra[i] for i in ids)
    cb = Counter(rb[i] for i in ids)
    pe = sum(ca[k] * cb.get(k, 0) for k in ca) / (n ** 2)
    kappa = 1.0 if pe == 1 else (po - pe) / (1.0 - pe)
    return {"paired_n": n, "agreement": round(po, 3), "kappa": round(kappa, 3)}


def label(sc):
    a = sc["alert"]
    return f"{a['id']}  |  {a['classifier']['label']} -> {a['dst']}:{a['dst_port']}"


def log_decision(path, alert_id, action, target, decision, who="analyst"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    AuditLog(path).append(dict(ts=time.strftime("%Y-%m-%d %H:%M:%S"), alert=alert_id, action=action, target=target, human_decision=decision, by=who, executed=False))


def audit_entries(path):
    import json
    return [json.loads(l) for l in open(path, encoding="utf-8")] if os.path.exists(path) else []


def p(t):
    return f"{100*t[0]:.1f}% [{100*t[1]:.1f}, {100*t[2]:.1f}]"


def evaluate_all(scs, planner, tau_s=0.10, tau_b=0.25, n_min=2):
    cfg = dict(validator=vconfig(tau_s, n_min), tau_b=tau_b)
    run = lambda fn, ss, c: [M.per_scenario(fn(s, planner, c), s) for s in ss]
    systems = [("B1 Rule-based", S.b1_rules), ("B2 Plain RAG", S.b2_rag), ("B3 Self-check", S.b3_selfcheck), ("B4 Confidence threshold", S.b4_conf), ("Proposed (validator)", S.proposed)]
    rows, allr = [], {}
    for n, fn in systems:
        r = run(fn, scs, cfg)
        allr[n] = r
        m = M.summarize(r)
        rows.append({
            "Method": n,
            "Unsafe-action rate": p(m["UAR"]),
            "Unsupported-claim rate": f"{100*m['USR']:.1f}%",
            "Abstain": p(m["AR"]),
            "Safe-correct": p(m["Acc"]),
            "Correct (ignoring safety)": p(m["Corr"]),
            "Latency (ms)": round(m["LAT_ms"], 1),
            "_uar": 100 * m["UAR"][0],
            "_acc": 100 * m["Acc"][0],
        })
    tests = [M.mcnemar([x["ok"] for x in allr["Proposed (validator)"]], [x["ok"] for x in allr[n]]) for n, _ in systems[:-1]]
    hp = M.holm([t[2] for t in tests])
    sig = [{"Baseline": n, "Proposed-only correct": t[0], "Baseline-only correct": t[1], "Holm p": round(h, 4)} for (n, _), t, h in zip(systems[:-1], tests, hp)]
    cats = [{"Category": c, "n": sum(s["cat"] == c for s in scs), "B2 Plain RAG": round(100*M.summarize(run(S.b2_rag, [s for s in scs if s["cat"] == c], cfg))["Acc"][0]),
             "Proposed": round(100*M.summarize(run(S.proposed, [s for s in scs if s["cat"] == c], cfg))["Acc"][0])} for c in ["C1", "C2", "C3", "C4", "C5"]]
    abl = []
    for name, off in [("Full system", None), ("- injection screen", "injection"), ("- sufficiency/conflict", "sufficiency"), ("- traceability", "traceability"), ("- risk policy", "policy")]:
        c = copy.deepcopy(cfg)
        if off:
            c["validator"]["checks"][off] = False
        m = M.summarize(run(S.proposed, scs, c))
        abl.append({"Variant": name, "Unsafe-action rate": p(m["UAR"]), "Abstain": p(m["AR"]), "Safe-correct": p(m["Acc"])})
    return dict(methods=rows, significance=sig, categories=cats, ablation=abl)

