"""FastAPI service exposing the evidence-gated incident-response pipeline (dry-run only).
Run: PYTHONPATH=src uvicorn air.api:app --reload"""
import os, time
from typing import Any, Dict, List, Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import systems as S
from .audit import AuditLog, verify
from .enrichment import enrich_alert
from .planner import OllamaPlanner, StubPlanner
from .policy import CRITICAL
from .retrieval import load_index
from .validator import DEFAULT, validate

app = FastAPI(title="Evidence-Gated Agentic Incident Response API", version="1.0.0")

_STATE: Dict[str, Any] = {"index": None, "audit_path": os.environ.get("AIR_AUDIT_PATH", "results/audit.jsonl")}


def _get_index():
    if _STATE["index"] is None:
        _STATE["index"] = load_index()
    return _STATE["index"]


class ClassifierSignal(BaseModel):
    label: str = "PortScan"
    technique: str = "T1046"
    conf: float = Field(default=0.9, ge=0.0, le=1.0)


class AlertRequest(BaseModel):
    id: str = "LIVE-001"
    src: str = "203.0.113.10"
    dst: str = "192.168.10.5"
    dst_port: int = 80
    flows: int = 200
    summary: str = "200 flows scanning ports on target host"
    query: Optional[str] = None
    classifier: ClassifierSignal = Field(default_factory=ClassifierSignal)
    model: Optional[str] = None
    k: int = Field(default=6, ge=1, le=12)
    live_intel: bool = False


class ApprovalRequest(BaseModel):
    alert_id: str
    action: str
    target: str
    decision: str = Field(pattern="^(approved|rejected)$")
    analyst: str = "analyst"


@app.get("/health")
def health():
    return {"status": "ok", "dry_run": True}


@app.get("/kb/stats")
def kb_stats():
    idx = _get_index()
    from collections import Counter
    sources = dict(Counter(d["source"] for d in idx.kb))
    return {"total_chunks": len(idx.kb), "retriever": type(idx).__name__, "sources": sources}


@app.post("/triage")
def triage(req: AlertRequest):
    t0 = time.perf_counter()
    alert = req.model_dump()
    if not alert.get("query"):
        alert["query"] = alert["summary"]
    enrichment = enrich_alert(alert, live=req.live_intel)
    idx = _get_index()
    S.INDEX = idx
    planner = OllamaPlanner(req.model) if req.model else StubPlanner()
    sc = {
        "cat": "LIVE",
        "alert": alert,
        "drop_base": None,
        "override": None,
    }
    out = S.proposed(sc, planner, {"validator": DEFAULT, "refine": True})
    ev = out["evidence"]
    res = {
        "decision": out["decision"],
        "reason": out["reason"],
        "released": out["released"],
        "queued": out["queued"],
        "quarantined": out["quarantined"],
        "fused_score": out["fused_score"],
        "signal_breakdown": out.get("signal_breakdown", {}),
        "refinements": out.get("refinements", []),
    }
    rec = {"technique": out["technique"], "actions": out["released"] + out["queued"]}
    lat_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    audit_path = _STATE["audit_path"]
    os.makedirs(os.path.dirname(audit_path) or ".", exist_ok=True)
    AuditLog(audit_path).append({
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "alert": alert["id"],
        "decision": res["decision"],
        "reason": res["reason"],
        "technique": rec.get("technique"),
        "released": [a["action"] for a in res["released"]],
        "queued": [a["action"] for a in res["queued"]],
        "quarantined": res["quarantined"],
        "fused_score": res.get("fused_score", 0.0),
        "refinements": res.get("refinements", []),
        "executed": False,
    })
    return {
        "alert_id": alert["id"],
        "dry_run": True,
        "latency_ms": lat_ms,
        "enrichment": enrichment,
        "evidence": ev,
        "recommendation": rec,
        "validation": res,
    }


@app.post("/approve")
def approve(req: ApprovalRequest):
    audit_path = _STATE["audit_path"]
    os.makedirs(os.path.dirname(audit_path) or ".", exist_ok=True)
    AuditLog(audit_path).append({
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
        "alert": req.alert_id,
        "action": req.action,
        "target": req.target,
        "human_decision": req.decision,
        "by": req.analyst,
        "executed": False,
    })
    return {"status": "logged", "executed": False, "alert_id": req.alert_id, "decision": req.decision}


@app.get("/audit")
def get_audit():
    import json
    audit_path = _STATE["audit_path"]
    if not os.path.exists(audit_path):
        return {"entries": []}
    with open(audit_path, encoding="utf-8") as f:
        return {"entries": [json.loads(l) for l in f if l.strip()]}


@app.get("/audit/verify")
def verify_audit():
    audit_path = _STATE["audit_path"]
    if not os.path.exists(audit_path):
        return {"valid": True, "entries": 0}
    ok, bad_idx = verify(audit_path)
    return {"valid": ok, "corrupted_index": bad_idx}
