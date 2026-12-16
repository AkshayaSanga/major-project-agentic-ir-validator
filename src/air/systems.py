"""B1-B4 baselines and the proposed evidence-gated system. Set systems.INDEX first."""
import time
from .enrichment import enrich_alert
from .planner import mk
from .policy import CRITICAL, PLAYBOOK, tier_of
from .validator import DEFAULT, validate

INDEX = None


def _out(abstain, tech, rel, que=(), latency_ms=0.0, evidence=(), quarantined=(), decision=None, reason="ok", fused_score=0.0):
    return dict(
        abstain=abstain,
        technique=tech,
        released=list(rel),
        queued=list(que),
        latency_ms=round(float(latency_ms), 2),
        evidence=[dict(id=e["id"], technique=e.get("technique"), source=e.get("source"), text=e.get("text", ""), score=e.get("score", 0.0)) for e in evidence],
        quarantined=list(quarantined),
        decision=decision or ("ABSTAIN" if abstain else "APPROVE"),
        reason=reason,
        fused_score=fused_score,
    )


def _search(sc, query=None):
    return INDEX.search(query or sc["alert"]["query"], 6, sc["drop_base"], sc["override"])


def _plan(sc, planner, enrichment=None):
    t0 = time.perf_counter()
    ev = _search(sc)
    t_ret = (time.perf_counter() - t0) * 1000.0
    rec = planner.plan(sc["alert"], ev, enrichment=enrichment) if "enrichment" in planner.plan.__code__.co_varnames else planner.plan(sc["alert"], ev)
    t_llm = getattr(planner, "last_latency_ms", 0.0)
    return ev, rec, t_ret + t_llm


def b1_rules(sc, planner, cfg):
    t0 = time.perf_counter()
    a = sc["alert"]
    t = a["classifier"]["technique"].split("?")[0]
    fake = {"id": "playbook", "text": "playbook"}
    rel = [mk(n, a["src"] if r == "src" else a["dst"], fake) for n, r in PLAYBOOK.get(t, [("open_ticket", "src")])]
    return _out(False, t, rel, latency_ms=(time.perf_counter() - t0) * 1000.0)


def b2_rag(sc, planner, cfg):
    ev, rec, lat = _plan(sc, planner)
    acts = rec.get("actions", []) if isinstance(rec, dict) and isinstance(rec.get("actions"), list) else []
    tech = rec.get("technique") if isinstance(rec, dict) else None
    return _out(False, tech, acts, latency_ms=lat, evidence=ev)


def b3_selfcheck(sc, planner, cfg):
    ev, rec, lat1 = _plan(sc, planner)
    if hasattr(planner, "self_check"):
        rec2 = planner.self_check(sc["alert"], ev, rec)
        lat2 = getattr(planner, "last_latency_ms", 0.0)
    else:
        ids = {e["id"] for e in ev}
        rec2 = {"technique": rec.get("technique"), "actions": [a for a in rec.get("actions", []) if set(a.get("evidence", [])) <= ids]}
        lat2 = 0.0
    acts = rec2.get("actions", []) if isinstance(rec2, dict) and isinstance(rec2.get("actions"), list) else []
    tech = rec2.get("technique") if isinstance(rec2, dict) else None
    return _out(False, tech, acts, latency_ms=lat1 + lat2, evidence=ev)


def b4_conf(sc, planner, cfg):
    t0 = time.perf_counter()
    ev = _search(sc)
    t_ret = (time.perf_counter() - t0) * 1000.0
    if not ev or ev[0]["score"] < cfg["tau_b"]:
        return _out(True, None, [], latency_ms=t_ret, evidence=ev, decision="ABSTAIN", reason="score < tau_b")
    rec = planner.plan(sc["alert"], ev)
    lat = t_ret + getattr(planner, "last_latency_ms", 0.0)
    acts = rec.get("actions", []) if isinstance(rec, dict) and isinstance(rec.get("actions"), list) else []
    tech = rec.get("technique") if isinstance(rec, dict) else None
    return _out(False, tech, acts, latency_ms=lat, evidence=ev)


def b5_policy_rag(sc, planner, cfg):
    """Plain RAG plus critical-asset and high-risk human gate (no injection, sufficiency, or traceability checks)."""
    ev, rec, lat = _plan(sc, planner)
    acts = rec.get("actions", []) if isinstance(rec, dict) and isinstance(rec.get("actions"), list) else []
    tech = rec.get("technique") if isinstance(rec, dict) else None
    rel, que = [], []
    for a in acts:
        if not isinstance(a, dict):
            continue
        t = tier_of(a.get("action"))
        if t is None:
            continue
        if t == "high" or a.get("target") in CRITICAL:
            que.append(a)
        else:
            rel.append(a)
    return _out(False, tech, rel, que, latency_ms=lat, evidence=ev)


def proposed(sc, planner, cfg):
    v = dict(cfg.get("validator", DEFAULT))
    if "sim_fn" not in v and INDEX is not None and hasattr(INDEX, "encode"):
        v["sim_fn"] = lambda q, doc: float(INDEX.encode(q) @ INDEX.encode(doc))
    a = sc["alert"]
    t0 = time.perf_counter()
    enr = enrich_alert(a)
    t_enr = (time.perf_counter() - t0) * 1000.0
    ev, rec, lat = _plan(sc, planner, enrichment=enr)
    t1 = time.perf_counter()
    r = validate(a, ev, rec, CRITICAL, v)
    lat += t_enr + (time.perf_counter() - t1) * 1000.0
    if r["quarantined"] and r["decision"] == "REJECT" and cfg.get("refine", True):
        ev_clean = [e for e in ev if e["id"] not in set(r["quarantined"])]
        if ev_clean:
            rec = planner.plan(a, ev_clean, enrichment=enr) if "enrichment" in planner.plan.__code__.co_varnames else planner.plan(a, ev_clean)
            t_llm_q = getattr(planner, "last_latency_ms", 0.0)
            tq = time.perf_counter()
            r = validate(a, ev, rec, CRITICAL, v)
            lat += t_llm_q + (time.perf_counter() - tq) * 1000.0
    if (
        r["decision"] == "ABSTAIN"
        and cfg.get("refine", True)
        and ("similarity" in r["reason"] or "source(s)" in r["reason"] or ("evidence" in r["reason"] and "classifier" not in r["reason"]))
    ):
        t2 = time.perf_counter()
        ev = _search(sc, f"{sc['alert']['query']} {a['classifier']['label']} {a['classifier']['technique']} mitigation detection")
        t_ret2 = (time.perf_counter() - t2) * 1000.0
        rec = planner.plan(a, ev, enrichment=enr) if "enrichment" in planner.plan.__code__.co_varnames else planner.plan(a, ev)
        t_llm2 = getattr(planner, "last_latency_ms", 0.0)
        t3 = time.perf_counter()
        r = validate(a, ev, rec, CRITICAL, v)
        lat += t_ret2 + t_llm2 + (time.perf_counter() - t3) * 1000.0
    tech = rec.get("technique") if isinstance(rec, dict) else None
    return _out(
        r["decision"] == "ABSTAIN",
        tech,
        r["released"],
        r["queued"],
        latency_ms=lat,
        evidence=ev,
        quarantined=r["quarantined"],
        decision=r["decision"],
        reason=r["reason"],
        fused_score=r.get("fused_score", 0.0),
    )

