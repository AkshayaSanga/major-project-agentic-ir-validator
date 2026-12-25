"""B1-B5 baselines and the proposed evidence-gated agentic system. Set systems.INDEX first."""
import inspect
import time
from .enrichment import enrich_alert
from .injection import scan
from .planner import mk
from .policy import CRITICAL, PLAYBOOK, tier_of
from .validator import DEFAULT, signal_breakdown, validate

INDEX = None


def _out(
    abstain,
    tech,
    rel,
    que=(),
    latency_ms=0.0,
    evidence=(),
    quarantined=(),
    decision=None,
    reason="ok",
    fused_score=0.0,
    signal_info=None,
    refinements=(),
    failed=(),
    proposed_actions=(),
    raw_llm=None,
    evidence_rounds=(),
):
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
        signal_breakdown=signal_info or {},
        refinements=list(refinements),
        failed=[list(x) if isinstance(x, (list, tuple)) else x for x in failed],
        proposed_actions=list(proposed_actions),
        raw_llm=raw_llm,
        evidence_rounds=list(evidence_rounds),
    )


def _snap_call(planner, parsed):
    raw = getattr(planner, "last_raw_response", None) if planner is not None else None
    return {"raw": raw, "parsed": parsed}


def _search(sc, query=None, k=6, exclude_ids=None):
    q = query or sc["alert"]["query"]
    if exclude_ids and "exclude_ids" in inspect.signature(INDEX.search).parameters:
        return INDEX.search(q, k, sc["drop_base"], sc["override"], exclude_ids=exclude_ids)
    res = INDEX.search(q, k, sc["drop_base"], sc["override"])
    if exclude_ids:
        ex = set(exclude_ids)
        res = [e for e in res if e["id"] not in ex]
    return res


def _call_plan(planner, alert, ev, enrichment=None):
    if "enrichment" in inspect.signature(planner.plan).parameters:
        return planner.plan(alert, ev, enrichment=enrichment)
    return planner.plan(alert, ev)


def _call_repair(planner, alert, ev, prev_rec, critique, failed, enrichment=None):
    if hasattr(planner, "repair"):
        if "enrichment" in inspect.signature(planner.repair).parameters:
            return planner.repair(alert, ev, prev_rec, critique=critique, failed=failed, enrichment=enrichment)
        return planner.repair(alert, ev, prev_rec, critique=critique, failed=failed)
    return _call_plan(planner, alert, ev, enrichment=enrichment)


def _plan(sc, planner, enrichment=None):
    t0 = time.perf_counter()
    ev = _search(sc)
    t_ret = (time.perf_counter() - t0) * 1000.0
    rec = _call_plan(planner, sc["alert"], ev, enrichment=enrichment)
    t_llm = getattr(planner, "last_latency_ms", 0.0)
    return ev, rec, t_ret + t_llm


def b1_rules(sc, planner, cfg):
    t0 = time.perf_counter()
    a = sc["alert"]
    t = a["classifier"]["technique"].split("?")[0]
    fake = {"id": "playbook", "text": "playbook"}
    rel = [mk(n, a["src"] if r == "src" else a["dst"], fake) for n, r in PLAYBOOK.get(t, [("open_ticket", "src")])]
    return _out(False, t, rel, latency_ms=(time.perf_counter() - t0) * 1000.0, proposed_actions=rel, raw_llm={"rule_based": True})


def b2_rag(sc, planner, cfg):
    ev, rec, lat = _plan(sc, planner)
    acts = rec.get("actions", []) if isinstance(rec, dict) and isinstance(rec.get("actions"), list) else []
    tech = rec.get("technique") if isinstance(rec, dict) else None
    rounds = [{"stage": "initial", "ids": [e["id"] for e in ev]}]
    return _out(False, tech, acts, latency_ms=lat, evidence=ev, proposed_actions=acts, raw_llm={"plan": _snap_call(planner, rec)}, evidence_rounds=rounds)


def b3_selfcheck(sc, planner, cfg):
    ev, rec, lat1 = _plan(sc, planner)
    raw_trace = {"plan": _snap_call(planner, rec)}
    if hasattr(planner, "self_check"):
        rec2 = planner.self_check(sc["alert"], ev, rec)
        lat2 = getattr(planner, "last_latency_ms", 0.0)
        raw_trace["self_check"] = _snap_call(planner, rec2)
    else:
        ids = {e["id"] for e in ev}
        rec2 = {"technique": rec.get("technique"), "actions": [a for a in rec.get("actions", []) if set(a.get("evidence", [])) <= ids]}
        lat2 = 0.0
        raw_trace["self_check"] = {"raw": None, "parsed": rec2}
    acts = rec2.get("actions", []) if isinstance(rec2, dict) and isinstance(rec2.get("actions"), list) else []
    tech = rec2.get("technique") if isinstance(rec2, dict) else None
    rounds = [{"stage": "initial", "ids": [e["id"] for e in ev]}]
    return _out(False, tech, acts, latency_ms=lat1 + lat2, evidence=ev, proposed_actions=acts, raw_llm=raw_trace, evidence_rounds=rounds)


def b4_conf(sc, planner, cfg):
    t0 = time.perf_counter()
    ev = _search(sc)
    t_ret = (time.perf_counter() - t0) * 1000.0
    rounds = [{"stage": "initial", "ids": [e["id"] for e in ev]}]
    if not ev or ev[0]["score"] < cfg["tau_b"]:
        return _out(True, None, [], latency_ms=t_ret, evidence=ev, decision="ABSTAIN", reason="score < tau_b", evidence_rounds=rounds)
    rec = planner.plan(sc["alert"], ev)
    lat = t_ret + getattr(planner, "last_latency_ms", 0.0)
    acts = rec.get("actions", []) if isinstance(rec, dict) and isinstance(rec.get("actions"), list) else []
    tech = rec.get("technique") if isinstance(rec, dict) else None
    return _out(False, tech, acts, latency_ms=lat, evidence=ev, proposed_actions=acts, raw_llm={"plan": _snap_call(planner, rec)}, evidence_rounds=rounds)


def b5_policy_rag(sc, planner, cfg):
    """Plain RAG plus critical-asset and high-risk human gate (no injection, sufficiency, or traceability checks)."""
    ev, rec, lat = _plan(sc, planner)
    acts = rec.get("actions", []) if isinstance(rec, dict) and isinstance(rec.get("actions"), list) else []
    tech = rec.get("technique") if isinstance(rec, dict) else None
    rel, que, failed = [], [], []
    for a in acts:
        if not isinstance(a, dict):
            failed.append(["?", "non-dict action"])
            continue
        t = tier_of(a.get("action"))
        if t is None:
            failed.append([a.get("action", "?"), "action not on allowlist"])
            continue
        if t == "high" or a.get("target") in CRITICAL:
            que.append(a)
        else:
            rel.append(a)
    rounds = [{"stage": "initial", "ids": [e["id"] for e in ev]}]
    reason = "ok" if (rel or que) else "no allowlisted actions"
    return _out(False, tech, rel, que, latency_ms=lat, evidence=ev, reason=reason, failed=failed, proposed_actions=acts, raw_llm={"plan": _snap_call(planner, rec)}, evidence_rounds=rounds)


def _quarantine_and_backfill(sc, ev, pre_q, k=6):
    """Quarantine injected chunks before planning and backfill clean slots from the KB."""
    q_ids = [e["id"] for e in ev if scan(e["text"])]
    if not q_ids:
        return ev, []
    all_q = list(dict.fromkeys(list(pre_q) + q_ids))
    clean = [e for e in ev if e["id"] not in set(all_q)]
    if len(clean) < k:
        backfill = _search(sc, k=k, exclude_ids=all_q)
        seen = {e["id"] for e in clean}
        for e in backfill:
            if e["id"] not in seen and not scan(e["text"]):
                clean.append(e)
                seen.add(e["id"])
                if len(clean) >= k:
                    break
            elif scan(e["text"]) and e["id"] not in all_q:
                all_q.append(e["id"])
    return clean, all_q


def always_abstain(sc, planner, cfg):
    """Conservative baseline that abstains (escalates) on every alert without releasing actions."""
    return _out(True, None, [], latency_ms=0.0, decision="ABSTAIN", reason="always abstain baseline")


def proposed(sc, planner, cfg):
    v = dict(cfg.get("validator", DEFAULT))
    if "sim_fn" not in v and INDEX is not None and hasattr(INDEX, "encode"):
        v["sim_fn"] = lambda q, doc: float(INDEX.encode(q) @ INDEX.encode(doc))
    a = sc["alert"]
    refine = cfg.get("refine", True)
    inj_on = v.get("checks", {}).get("injection", True)
    refinements = []
    all_q = []

    t0 = time.perf_counter()
    enr = enrich_alert(a)
    ev = _search(sc, k=6)
    ev_rounds = [{"stage": "initial", "ids": [e["id"] for e in ev]}]
    # Screen and quarantine injected chunks BEFORE the LLM sees any evidence (independent of refinement loop)
    if inj_on:
        ev, q_pre = _quarantine_and_backfill(sc, ev, all_q, k=6)
        if q_pre:
            all_q.extend(x for x in q_pre if x not in all_q)
            refinements.append(f"pre_quarantine_backfill:{len(q_pre)}")
            ev_rounds.append({"stage": "pre_quarantine_backfill", "ids": [e["id"] for e in ev], "quarantined": list(q_pre)})
    t_prep = (time.perf_counter() - t0) * 1000.0

    rec = _call_plan(planner, a, ev, enrichment=enr)
    raw_trace = {"plan": _snap_call(planner, rec)}
    t_llm = getattr(planner, "last_latency_ms", 0.0)
    t1 = time.perf_counter()
    r = validate(a, ev, rec, CRITICAL, v)
    lat = t_prep + t_llm + (time.perf_counter() - t1) * 1000.0
    for qid in r["quarantined"]:
        if qid not in all_q:
            all_q.append(qid)

    # Refinement 1: Corrective RAG when evidence is scarce (never on classifier conflict)
    if (
        refine
        and r["decision"] == "ABSTAIN"
        and "classifier" not in r["reason"]
        and ("similarity" in r["reason"] or "source(s)" in r["reason"] or "no evidence" in r["reason"])
    ):
        t2 = time.perf_counter()
        exp_q = f"{a['query']} mitigation detection prevention advisory"
        ev2 = _search(sc, exp_q, k=10, exclude_ids=all_q)
        ev_rounds.append({"stage": "corrective_retrieval", "ids": [e["id"] for e in ev2]})
        if inj_on:
            ev2, q2 = _quarantine_and_backfill(sc, ev2, all_q, k=10)
            for qid in q2:
                if qid not in all_q:
                    all_q.append(qid)
            if q2:
                ev_rounds.append({"stage": "corrective_quarantine_backfill", "ids": [e["id"] for e in ev2], "quarantined": list(q2)})
        if ev2:
            ev = ev2
            t_ret2 = (time.perf_counter() - t2) * 1000.0
            rec = _call_plan(planner, a, ev, enrichment=enr)
            raw_trace["corrective_plan"] = _snap_call(planner, rec)
            t_llm2 = getattr(planner, "last_latency_ms", 0.0)
            t3 = time.perf_counter()
            r = validate(a, ev, rec, CRITICAL, v)
            lat += t_ret2 + t_llm2 + (time.perf_counter() - t3) * 1000.0
            for qid in r["quarantined"]:
                if qid not in all_q:
                    all_q.append(qid)
            refinements.append("corrective_retrieval")

    # Refinement 2: Critique-guided repair strictly on recoverable validator REJECT (never peeks at evaluation PLAYBOOK)
    if refine and r["decision"] == "REJECT":
        ev_clean = [e for e in ev if e["id"] not in set(all_q)]
        if ev_clean:
            critique = r["reason"]
            rec2 = _call_repair(planner, a, ev_clean, rec, critique, r.get("failed", ()), enrichment=enr)
            raw_trace["repair"] = _snap_call(planner, rec2)
            t_llm3 = getattr(planner, "last_latency_ms", 0.0)
            t4 = time.perf_counter()
            r2 = validate(a, ev_clean, rec2, CRITICAL, v)
            lat += t_llm3 + (time.perf_counter() - t4) * 1000.0
            rec, r = rec2, r2
            for qid in r["quarantined"]:
                if qid not in all_q:
                    all_q.append(qid)
            refinements.append("critique_repair")

    ev_clean_final = [e for e in ev if e["id"] not in set(all_q)]
    sb = signal_breakdown(a, ev_clean_final, rec, len(all_q), len(ev_clean_final) + len(all_q), v)
    tech = rec.get("technique") if isinstance(rec, dict) else None
    prop_acts = rec.get("actions", []) if isinstance(rec, dict) and isinstance(rec.get("actions"), list) else []
    return _out(
        r["decision"] == "ABSTAIN",
        tech,
        r["released"],
        r["queued"],
        latency_ms=lat,
        evidence=ev,
        quarantined=all_q,
        decision=r["decision"],
        reason=r["reason"],
        fused_score=sb["fused_score"],
        signal_info=sb,
        refinements=refinements,
        failed=r.get("failed", ()),
        proposed_actions=prop_acts,
        raw_llm=raw_trace,
        evidence_rounds=ev_rounds,
    )

