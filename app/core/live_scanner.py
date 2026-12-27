import concurrent.futures, ipaddress, os, socket
from urllib.parse import urlparse
import requests
from config.keywords import refang_text
from core.enricher import CVE_RE, DOMAIN_RE, OPENSEARCH_BASE, OPENSEARCH_INDEX

S = "https" + "://"
ES_BASE = f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}"
THREATFOX_AUTH_KEY = os.getenv("THREATFOX_AUTH_KEY", "").strip()
UA = {"User-Agent": "cti-sentinel-scanner/1.0"}

def _normalize_target(raw: str) -> tuple[str, str]:
    val = refang_text(str(raw or "")).strip().strip("<>[]\"'`")
    if not val:
        return "invalid", ""
    val = val.split()[0]
    if CVE_RE.match(val):
        return "cve", val.upper()
    host = (urlparse(val).hostname or "") if "://" in val else val.split("/")[0].split(":")[0]
    host = host.strip().lower().strip(".")
    if not host:
        return "invalid", ""
    try:
        return "ip", str(ipaddress.ip_address(host))
    except ValueError:
        return ("domain", host) if DOMAIN_RE.match(host) else ("invalid", host)

def _is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False

def _check_opensearch(target: str) -> str:
    safe_wc = "".join(ch for ch in target if ch not in '*?\\/"()[]{}^~:')
    fields = ["iocs^3", "summary_en^2", "threat_actor^2", "monitored_entity^2", "raw_text"]
    body = {
        "size": 1, "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"should": [{"term": {"iocs.keyword": target}}, {"term": {"iocs.keyword": target.upper()}}, {"query_string": {"query": f"*{safe_wc}*", "fields": fields, "analyze_wildcard": True, "lenient": True}}], "minimum_should_match": 1}},
    }
    try:
        r = requests.post(f"{ES_BASE}/_search", json=body, timeout=8)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        total = (r.json().get("hits") or {}).get("total", {}).get("value", 0)
        if total == 0:
            return "0 local matches"
        top = (r.json().get("hits") or {}).get("hits", [])[0].get("_source") or {}
        return f"**{total} hit(s)** (latest: `{top.get('severity')}` `{top.get('attack_type')}` on `{str(top.get('@timestamp') or '')[:10]}`)"
    except Exception as e:
        return f"Error (`{str(e)[:50]}`)"

def _check_hudson_rock(kind: str, target: str) -> str:
    ep = f"search-by-ip?ip={target}" if kind == "ip" else f"search-by-domain?domain={target}"
    try:
        r = requests.get(f"{S}cavalier.hudsonrock.com/api/json/v2/osint-tools/{ep}", headers=UA, timeout=12)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        if kind == "ip":
            st = d.get("stealers") or []
            return f"**{len(st)} infected host(s)**" if st else "No infostealer records"
        emp, usr = int(d.get("employees") or 0), int(d.get("users") or 0)
        return f"**{emp} employees**, **{usr} users**" if (emp + usr) else "No infostealer records"
    except Exception as e:
        return f"Timeout/Error (`{type(e).__name__}`)"

def _check_crtsh(domain: str) -> str:
    try:
        r = requests.get(f"{S}crt.sh/?q=%25.{domain}&exclude=expired&output=json", headers=UA, timeout=12)
        if r.status_code != 200 or not r.text.strip().startswith("["):
            return "0 active certs (or busy)"
        entries = r.json()
        return f"`{len(entries)}` active cert(s)"
    except Exception as e:
        return f"Timeout (`{type(e).__name__}`)"

def _check_urlscan(kind: str, target: str) -> str:
    try:
        r = requests.get(f"{S}urlscan.io/api/v1/search/?q={kind}:{target}&size=5", headers=UA, timeout=12)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        return f"`{int(r.json().get('total') or 0)}` public scan(s)"
    except Exception as e:
        return f"Error (`{type(e).__name__}`)"

def _check_internetdb(ip: str) -> str:
    if not _is_public_ip(ip):
        return "Skipped (non-public IP)"
    try:
        r = requests.get(f"{S}internetdb.shodan.io/{ip}", headers=UA, timeout=10)
        if r.status_code == 404:
            return "No open ports indexed"
        d = r.json()
        return f"Ports: `{', '.join(map(str, (d.get('ports') or [])[:10])) or 'none'}` | Vulns: `{len(d.get('vulns') or [])}`"
    except Exception as e:
        return f"Error (`{type(e).__name__}`)"

def _check_threatfox(target: str) -> str:
    if not THREATFOX_AUTH_KEY:
        return "Skipped (no Auth-Key)"
    try:
        r = requests.post(f"{S}threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": THREATFOX_AUTH_KEY, **UA}, json={"query": "search_ioc", "search_term": target}, timeout=10)
        hits = (r.json().get("data") or []) if r.status_code == 200 and r.json().get("query_status") == "ok" else []
        return f"**MALICIOUS ({len(hits)} hit)** (`{hits[0].get('malware_printable', 'Unknown')}`)" if hits else "Clean"
    except Exception as e:
        return f"Error (`{type(e).__name__}`)"

def _check_cvedb(cve: str) -> str:
    try:
        r = requests.get(f"{S}cvedb.shodan.io/cve/{cve}", headers=UA, timeout=12)
        if r.status_code != 200:
            return f"HTTP {r.status_code}"
        d = r.json()
        return f"CVSS: `{d.get('cvss_v3') or d.get('cvss') or 'N/A'}` | KEV: **{'YES' if d.get('kev') else 'No'}**\n{' '.join(str(d.get('summary') or '').split())[:260]}"
    except Exception as e:
        return f"Error (`{type(e).__name__}`)"

def run_live_scan(raw_target: str) -> str:
    kind, target = _normalize_target(raw_target)
    if kind == "invalid":
        return "Usage: `/scan <domain | public_ip | CVE-YYYY-NNNN>` (e.g. `/scan example-corp.com`, `/scan 1.1.1.1`, `/scan CVE-2024-0001`)"
    if kind == "cve":
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as p:
            return f"\U0001F50E **LIVE CVE SCAN:** `{target}`\n\n\u2022 **OpenSearch:** {p.submit(_check_opensearch, target).result()}\n\u2022 **Shodan CVEDB:** {p.submit(_check_cvedb, target).result()}"
    if kind == "ip":
        if not _is_public_ip(target):
            return f"\U0001F50E **LOCAL-ONLY IP SCAN:** `{target}`\n\n\u2022 **OpenSearch:** {_check_opensearch(target)}\n\u2022 **External APIs:** Skipped (private IP protected)"
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as p:
            f = [p.submit(_check_opensearch, target), p.submit(_check_internetdb, target), p.submit(_check_hudson_rock, "ip", target), p.submit(_check_urlscan, "ip", target), p.submit(_check_threatfox, target)]
            return f"\U0001F50E **LIVE IP SCAN:** `{target}`\n\n\u2022 **OpenSearch:** {f[0].result()}\n\u2022 **Shodan InternetDB:** {f[1].result()}\n\u2022 **Hudson Rock:** {f[2].result()}\n\u2022 **urlscan.io:** {f[3].result()}\n\u2022 **ThreatFox:** {f[4].result()}"
    resolved = None
    try:
        resolved = socket.gethostbyname(target)
    except Exception:
        pass
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as p:
        f = [p.submit(_check_opensearch, target), p.submit(_check_hudson_rock, "domain", target), p.submit(_check_crtsh, target), p.submit(_check_urlscan, "domain", target), p.submit(_check_threatfox, target)]
        idb = p.submit(_check_internetdb, resolved) if (resolved and _is_public_ip(resolved)) else None
        dns_s = f"`{resolved}` ({idb.result()})" if idb else (f"`{resolved}`" if resolved else "Unresolved")
        return f"\U0001F50E **LIVE DOMAIN SCAN:** `{target}`\n\n\u2022 **OpenSearch:** {f[0].result()}\n\u2022 **Hudson Rock:** {f[1].result()}\n\u2022 **crt.sh:** {f[2].result()}\n\u2022 **urlscan.io:** {f[3].result()}\n\u2022 **ThreatFox:** {f[4].result()}\n\u2022 **DNS + Shodan:** {dns_s}"[:3950]