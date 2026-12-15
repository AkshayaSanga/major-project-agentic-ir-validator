import os, tempfile
from fastapi.testclient import TestClient
from air.enrichment import extract_iocs, enrich_iocs, enrich_alert
from air.validator import validate, DEFAULT
from air import api


def test_ioc_extraction_and_private_tagging():
    alert = {
        "id": "T1",
        "src": "172.16.0.1",
        "dst": "192.168.10.3",
        "dst_port": 443,
        "summary": "Outbound request to 205.174.165.73 and hxxp://malicious-c2[.]example/cb",
    }
    iocs = extract_iocs(alert)
    assert "172.16.0.1" in iocs["private_ips"]
    assert "192.168.10.3" in iocs["private_ips"]
    assert "205.174.165.73" in iocs["external_ips"]
    assert "malicious-c2.example" in iocs["domains"]
    enr = enrich_iocs(iocs)
    assert all(x["lookup_skipped"] for x in enr["skipped_private"])
    assert "205.174.165.73" in enr["flagged_indicators"]
    assert "172.16.0.1" in enr["critical_hits"]


def test_low_conf_conflict_abstains():
    ev = [
        {"id": "a", "source": "MITRE-technique", "technique": "T1499", "text": "endpoint denial of service flood", "score": 0.65},
        {"id": "b", "source": "CISA-advisory", "technique": "T1499", "text": "endpoint denial of service flood", "score": 0.60},
    ]
    alert = {"classifier": {"technique": "T1046", "conf": 0.51}}
    rec = {"technique": "T1499", "actions": [{"action": "rate_limit", "target": "10.0.0.5", "tier": "medium", "evidence": ["a"], "rationale": "endpoint denial of service"}]}
    r = validate(alert, ev, rec, set(), DEFAULT)
    assert r["decision"] == "ABSTAIN"


def test_fastapi_endpoints():
    tmp = tempfile.mkdtemp()
    api._STATE["audit_path"] = os.path.join(tmp, "audit.jsonl")
    client = TestClient(api.app)
    assert client.get("/health").json()["dry_run"] is True
    r = client.post("/triage", json={"id": "API-1", "src": "205.174.165.73", "dst": "192.168.10.3", "dst_port": 80, "summary": "scanning many ports network service discovery"})
    assert r.status_code == 200
    body = r.json()
    assert body["dry_run"] is True
    assert "enrichment" in body and "validation" in body
    ap = client.post("/approve", json={"alert_id": "API-1", "action": "block_ip", "target": "205.174.165.73", "decision": "approved"})
    assert ap.status_code == 200
    assert client.get("/audit/verify").json()["valid"] is True
