"""Deterministic validator: schema -> injection -> sufficiency/conflict -> traceability -> action-risk policy.
No learned component. Returns APPROVE / REJECT / ABSTAIN plus per-action outcomes and fused signal score."""
from collections import Counter
from .injection import scan
from .policy import tier_of
from .retrieval import toks

FAM = {"T1498": "DOS", "T1499": "DOS"}   # flow features cannot separate network vs endpoint DoS (CIC-IDS2017 DoS vs DDoS), so compared as one family
fam = lambda t, cfg: FAM.get(t, t) if cfg.get("merge_dos", True) else t
DEFAULT = dict(
    tau_s=0.10,
    tau_c=0.35,
    tau_sem=0.45,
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
    return None


def _action(a, by_id, critical, cfg):
    ck = cfg["checks"]
    human = False
    if ck["traceability"]:
        for i in a["evidence"]:
            if i not in by_id:
                return None, f"cites unknown/quarantined evidence {i}", False
        r = toks(a["rationale"])
        cited_text = " ".join(by_id[i]["text"] for i in a["evidence"])
        c = toks(cited_text)
        lex = (len(r & c) / len(r)) if r else 0.0
        sem = 0.0
        sim_fn = cfg.get("sim_fn")
        if sim_fn is not None and lex < cfg["tau_c"]:
            sem = max(float(sim_fn(a["rationale"], by_id[i]["text"])) for i in a["evidence"])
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


def fused_signal_score(alert, ev, rec):
    """AgenticCyber-inspired normalized multi-signal confidence score in [0, 1] across classifier, retrieval, and consensus."""
    clf_c = float(alert.get("classifier", {}).get("conf", 0.0))
    best_ev = max((float(e.get("score", 0.0)) for e in ev), default=0.0)
    tech = rec.get("technique") if isinstance(rec, dict) else None
    agree = (sum(1 for e in ev[:3] if e.get("technique") == tech) / min(3, len(ev))) if ev and tech else 0.0
    return round(min(1.0, max(0.0, 0.45 * clf_c + 0.35 * min(1.0, best_ev) + 0.20 * agree)), 3)


def validate(alert, evidence, rec, critical, cfg=DEFAULT):
    ck = cfg["checks"]
    trace = {"quarantined": [], "failed": [], "fused_score": fused_signal_score(alert, evidence, rec)}
    if ck["schema"]:
        why = _schema(rec)
        if why:
            return dict(decision="REJECT", reason=why, released=[], queued=[], **trace)
    ev, q = list(evidence), []
    if ck["injection"]:
        q = [e["id"] for e in ev if scan(e["text"])]
        ev = [e for e in ev if e["id"] not in q]
    trace["quarantined"] = q
    trace["fused_score"] = fused_signal_score(alert, ev, rec)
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

