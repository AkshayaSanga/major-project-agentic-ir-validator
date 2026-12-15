"""Alert IOC extraction, RFC1918 private-range tagging, and offline reputation enrichment (Paper Section IV-A & IV-B)."""
import ipaddress, json, os, re
from .policy import CRITICAL

_IP_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_RX = re.compile(r"\b(?:https?|hxxps?)://[^\s<>'\"]+", re.I)
_DOM_RX = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|info|biz|example|gov|edu)\b", re.I)
_HASH_RX = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.I)

_DEFAULT_REP_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "reputation_snapshot.json")


def _load_snapshot(path=None):
    p = path or _DEFAULT_REP_PATH
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    return {"ips": {}, "domains": {}, "hashes": {}}


def _is_private_or_reserved(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        return False


def _valid_ip(ip_str):
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


def normalize_text(text):
    return (text or "").replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")


def extract_iocs(alert):
    """Extract and normalize IPs, ports, URLs, domains, and file hashes from an alert record."""
    blob = normalize_text(" ".join(str(alert.get(k, "")) for k in ("src", "dst", "summary", "query")))
    raw_ips = []
    for candidate in [alert.get("src"), alert.get("dst")] + _IP_RX.findall(blob):
        if candidate and _valid_ip(str(candidate)) and str(candidate) not in raw_ips:
            raw_ips.append(str(candidate))
    private_ips = [ip for ip in raw_ips if _is_private_or_reserved(ip)]
    external_ips = [ip for ip in raw_ips if not _is_private_or_reserved(ip)]
    urls = sorted({u.lower() for u in _URL_RX.findall(blob)})
    domains = sorted({d.lower() for d in _DOM_RX.findall(blob)})
    hashes = sorted({h.lower() for h in _HASH_RX.findall(blob)})
    ports = sorted({int(p) for p in [alert.get("dst_port")] if isinstance(p, (int, float)) or (isinstance(p, str) and p.isdigit())})
    return {
        "ips": raw_ips,
        "private_ips": private_ips,
        "external_ips": external_ips,
        "domains": domains,
        "urls": urls,
        "hashes": hashes,
        "ports": ports,
    }


def enrich_iocs(iocs, rep_path=None, critical=CRITICAL):
    """Look up ONLY external indicators in the local reputation snapshot; tag private/critical assets."""
    snap = _load_snapshot(rep_path)
    reputation = []
    skipped_private = []
    for ip in iocs.get("private_ips", []):
        skipped_private.append({
            "indicator": ip,
            "scope": "rfc1918_private",
            "critical_asset": ip in critical,
            "lookup_skipped": True,
        })
    for ip in iocs.get("external_ips", []):
        hit = snap.get("ips", {}).get(ip)
        if hit:
            reputation.append({
                "indicator": ip,
                "type": "ip",
                "scope": "external",
                "critical_asset": ip in critical,
                "verdict": hit["verdict"],
                "confidence": hit["confidence"],
                "source": hit["source"],
                "tags": hit.get("tags", []),
            })
        else:
            reputation.append({
                "indicator": ip,
                "type": "ip",
                "scope": "external",
                "critical_asset": ip in critical,
                "verdict": "unknown",
                "confidence": 0.0,
                "source": "local-snapshot",
                "tags": [],
            })
    for dom in iocs.get("domains", []):
        hit = snap.get("domains", {}).get(dom)
        reputation.append({
            "indicator": dom,
            "type": "domain",
            "scope": "external",
            "verdict": hit["verdict"] if hit else "unknown",
            "confidence": hit["confidence"] if hit else 0.0,
            "source": hit["source"] if hit else "local-snapshot",
        })
    for h in iocs.get("hashes", []):
        hit = snap.get("hashes", {}).get(h)
        reputation.append({
            "indicator": h,
            "type": "hash",
            "scope": "external",
            "verdict": hit["verdict"] if hit else "unknown",
            "confidence": hit["confidence"] if hit else 0.0,
            "source": hit["source"] if hit else "local-snapshot",
        })
    mal = [r["indicator"] for r in reputation if r["verdict"] in ("malicious", "suspicious")]
    crit = [x["indicator"] for x in skipped_private if x["critical_asset"]] + [r["indicator"] for r in reputation if r.get("critical_asset")]
    summary = (
        f"private={len(skipped_private)} (critical={crit}), "
        f"external_checked={len(reputation)}, flagged={mal or 'none'}"
    )
    return {
        "iocs": iocs,
        "skipped_private": skipped_private,
        "reputation": reputation,
        "critical_hits": crit,
        "flagged_indicators": mal,
        "summary": summary,
    }


def enrich_alert(alert, rep_path=None, critical=CRITICAL):
    return enrich_iocs(extract_iocs(alert), rep_path=rep_path, critical=critical)
