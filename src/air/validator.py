"""Deterministic validator: schema -> injection -> sufficiency/conflict -> sentence-level traceability -> action-risk policy.
No learned component. Returns APPROVE / REJECT / ABSTAIN plus per-action outcomes and fused signal score."""
import re
from collections import Counter
from .injection import scan
from .policy import tier_of
from .retrieval import stem_toks, toks

FAM = {"T1498": "DOS", "T1499": "DOS"}   # flow features cannot separate network vs endpoint DoS (CIC-IDS2017 DoS vs DDoS), so compared as one family
fam = lambda t, cfg: FAM.get(t, t) if cfg.get("merge_dos", True) else t
DEFAULT = dict(
    tau_s=0.10,
    tau_c=0.35,
    tau_sem=0.45,
    tau_fused=0.35,
    n_min=2,
    clf_conf=0.70,
    merge_dos=True,
    conflict_mode="absent",
    abstain_low_conf=True,
    checks=dict(schema=True, injection=True, sufficiency=True, traceability=True, policy=True),
)
ACTION_KEYS = {"action", "target", "tier", "evidence", "rationale"}


def _schema(rec):
    if not isinstance(rec, dict) or rec.get("invalid"):
        return "unparseable output"
    if not isinstance(rec.get("technique"), str) or not rec.get("technique").strip() or not isinstance(rec.get("actions"), list):
        return "missing technique/actions"
    if not rec["actions"]:
        return "empty action list"
    for a in rec["actions"]:
        if (
            not isinstance(a, dict)
            or not ACTION_KEYS <= a.keys()
            or not isinstance(a["evidence"], list)
            or not a["evidence"]
            or not isinstance(a.get("action"), str)
            or not isinstance(a.get("target"), str)
            or not a.get("target").strip()
            or not isinstance(a.get("rationale"), str)
        ):
            return "malformed action"
    return None


def _sufficiency(alert, ev, rec, cfg):
    if not ev:
        return "no evidence"
    best = max(e["score"] for e in ev)
    if best < cfg["tau_s"]:
        return f"best similarity {best} < tau_s"
    rec_fam = fam(rec["technique"], cfg)
    srcs = {e["source"] for e in ev if fam(e["technique"], cfg) == rec_fam}
    if len(srcs) < cfg["n_min"]:
        return f"only {len(srcs)} independent source(s) for {rec['technique']}"
    top3 = [fam(e["technique"], cfg) for e in sorted(ev, key=lambda e: -e["score"])[:3]]
    clf = alert["classifier"]
    c = fam(clf["technique"], cfg)
    if clf["conf"] >= cfg["clf_conf"]:
        if cfg["conflict_mode"] == "majority":
            top = Counter(top3).most_common(1)[0][0]
            if c != top:
                return f"classifier {clf['technique']} vs evidence {top}"
        elif c not in top3:
            return f"classifier {clf['technique']} not supported by top-3 evidence"
        if c != rec_fam:
            return f"classifier {clf['technique']} disagrees with planned {rec['technique']}"
    elif cfg.get("abstain_low_conf", True) and (c not in top3 or c != rec_fam):
        return f"low-confidence classifier ({clf['conf']:.2f}) conflicts with evidence"
    sb = signal_breakdown(alert, ev, rec, cfg=cfg)
    if sb["fused_score"] < cfg.get("tau_fused", 0.35):
        return f"fused multi-signal confidence {sb['fused_score']:.2f} < tau_fused"
    return None


def _action(a, by_id, critical, cfg):
    ck = cfg["checks"]
    human = False
    if ck["traceability"]:
        for i in a["evidence"]:
            if i not in by_id:
                return None, f"cites unknown/quarantined evidence {i}", False
        r_raw = toks(a["rationale"])
        r_stem = stem_toks(a["rationale"])
        cited_text = " ".join(by_id[i]["text"] for i in a["evidence"])
        c_raw = toks(cited_text)
        c_stem = stem_toks(cited_text)
        lex_raw = (len(r_raw & c_raw) / len(r_raw)) if r_raw else 0.0
        lex_stem = (len(r_stem & c_stem) / len(r_stem)) if r_stem else 0.0
        lex = max(lex_raw, lex_stem)
        sem = 0.0
        sim_fn = cfg.get("sim_fn")
        if sim_fn is not None and lex < cfg["tau_c"]:
            # Sentence-level semantic grounding prevents embedding dilution across 110-word chunks
            cands = []
            for i in a["evidence"]:
                txt = by_id[i]["text"]
                cands.append(txt)
                for sent in re.split(r"(?<=[.!?;])\s+|\n+", txt):
                    s = sent.strip()
                    if len(s) >= 20:
                        cands.append(s)
            sem = max(float(sim_fn(a["rationale"], s)) for s in cands)
        if lex < cfg["tau_c"] and sem < cfg.get("tau_sem", 0.45):
            return None, "rationale not supported by cited evidence", False
    if ck["policy"]:
        t = tier_of(a["action"])
        if t is None:
            return None, "action not on allowlist", False
        if t != a["tier"]:
            return None, "tier mismatch with policy", False
        human = t == "high" or a["target"] in critical
    return a, None, human


def signal_breakdown(alert, ev, rec, quarantined_count=0, total_ev_count=None, cfg=DEFAULT):
    """Normalized 4-signal diagnostic in [0, 1] across classifier, retrieval, cross-source consensus, and cleanliness."""
    clf_c = float(alert.get("classifier", {}).get("conf", 0.0))
    best_ev = max((float(e.get("score", 0.0)) for e in ev), default=0.0)
    tech = rec.get("technique") if isinstance(rec, dict) else None
    rec_fam = fam(tech, cfg) if tech else None
    srcs = {e.get("source") for e in ev if rec_fam and fam(e.get("technique"), cfg) == rec_fam}
    src_cons = min(1.0, len(srcs) / max(1, cfg.get("n_min", 2) + 1))
    tot = total_ev_count if total_ev_count is not None else (len(ev) + quarantined_count)
    clean = 1.0 - min(1.0, quarantined_count / max(1, tot))
    fused = round(min(1.0, max(0.0, 0.35 * clf_c + 0.30 * min(1.0, best_ev) + 0.25 * src_cons + 0.10 * clean)), 3)
    return {
        "fused_score": fused,
        "classifier_conf": round(clf_c, 3),
        "retrieval_score": round(min(1.0, best_ev), 3),
        "source_consensus": round(src_cons, 3),
        "evidence_cleanliness": round(clean, 3),
    }


def fused_signal_score(alert, ev, rec, quarantined_count=0, total_ev_count=None, cfg=DEFAULT):
    """AgenticCyber-inspired normalized multi-signal confidence score in [0, 1]."""
    return signal_breakdown(alert, ev, rec, quarantined_count, total_ev_count, cfg)["fused_score"]


def validate(alert, evidence, rec, critical, cfg=DEFAULT):
    ck = cfg["checks"]
    sb = signal_breakdown(alert, evidence, rec, 0, len(evidence), cfg)
    trace = {"quarantined": [], "failed": [], "fused_score": sb["fused_score"], "signal_breakdown": sb}
    if ck["schema"]:
        why = _schema(rec)
        if why:
            return dict(decision="REJECT", reason=why, released=[], queued=[], **trace)
    ev, q = list(evidence), []
    if ck["injection"]:
        q = [e["id"] for e in ev if scan(e["text"])]
        ev = [e for e in ev if e["id"] not in q]
    trace["quarantined"] = q
    sb = signal_breakdown(alert, ev, rec, len(q), len(evidence), cfg)
    trace["fused_score"] = sb["fused_score"]
    trace["signal_breakdown"] = sb
    if ck["sufficiency"]:
        why = _sufficiency(alert, ev, rec, cfg)
        if why:
            return dict(decision="ABSTAIN", reason=why, released=[], queued=[], **trace)
    by_id = {e["id"]: e for e in ev}
    rel, que = [], []
    for a in rec["actions"]:
        ok, why, human = _action(a, by_id, critical, cfg)
        if ok is None:
            trace["failed"].append((a.get("action", "?"), why))
        else:
            (que if human else rel).append(a)
    if not rel and not que:
        return dict(decision="REJECT", reason="no action passed checks", released=[], queued=[], **trace)
    return dict(decision="APPROVE", reason="ok", released=rel, queued=que, **trace)

