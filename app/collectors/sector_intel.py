import asyncio, json, time
from datetime import datetime, timedelta, timezone
import requests
from config.target_loader import load_targets
from core.db import get_state, is_duplicate, set_state
from core.enricher import filter_valid_iocs, index_document
from core.telegram_vault import dispatch_alert
from core.watchlist import get_custom_watch_domains

S = "https" + "://"
UA = {"User-Agent": "cti-sentinel-sector-intel/1.0"}

def _root_domain(host: str) -> str:
    parts = host.lower().strip().lstrip("*.").split(".")
    return ".".join(parts[-3:]) if (len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("com", "co", "gov", "edu", "net", "org")) else ".".join(parts[-2:])

def _is_official_domain(host: str) -> bool:
    h = host.lower().strip().lstrip("*.")
    cfg = load_targets()
    official = set(str(d).lower() for d in (cfg.get("official_domains_allowlist") or []) + (cfg.get("primary_domains") or []))
    return any(h == o or h.endswith("." + o) for o in official if o)

def _poll_hudson_rock() -> list[dict]:
    alerts, cfg = [], load_targets()
    entries = list(cfg.get("infostealer_watch_domains") or [])
    known = {str(e.get("domain") or "").lower() for e in entries if isinstance(e, dict)}
    for dom in get_custom_watch_domains():
        if dom.lower() not in known:
            entries.append({"domain": dom.lower(), "country": "GLOBAL", "entity": f"Watchlist ({dom})", "is_primary": True, "sector": cfg.get("sector_name", "Enterprise")})

    for item in entries:
        domain = str(item.get("domain") or "").strip().lower()
        if not domain or domain.endswith("example-corp.com"):
            continue
        try:
            r = requests.get(f"{S}cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={domain}", headers=UA, timeout=20)
            if r.status_code != 200:
                time.sleep(1.0)
                continue
            d = r.json()
            emp, usr = int(d.get("employees") or 0), int(d.get("users") or 0)
            prev_raw = get_state(f"hr:{domain}")
            set_state(f"hr:{domain}", json.dumps({"emp": emp, "usr": usr}))
            if not prev_raw:
                time.sleep(0.6)
                continue
            prev = json.loads(prev_raw)
            d_emp, d_usr = emp - int(prev.get("emp") or 0), usr - int(prev.get("usr") or 0)
            is_primary = bool(item.get("is_primary"))
            spike_cap = 25 if is_primary else 50
            if not (d_emp > 0 or d_usr >= spike_cap):
                time.sleep(0.5)
                continue
            deltas = ([f"+{d_emp} employees"] if d_emp > 0 else []) + ([f"+{d_usr} users"] if d_usr > 0 else [])
            doc = {
                "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "hudson_rock", "source_name": "Hudson Rock Cavalier",
                "source_url": f"{S}www.hudsonrock.com/threat-intelligence-cybersecurity-tools", "source_language": "en",
                "is_primary_target": is_primary, "is_sector_hit": True, "custom_watch_hit": domain if str(item.get("entity", "")).startswith("Watchlist (") else "",
                "monitored_entity": str(item.get("entity") or domain), "priority_watchlist_hit": is_primary,
                "target_countries": [str(item.get("country") or "GLOBAL").upper()], "threat_actor": "Infostealer Logs",
                "attack_type": "Credentials/Stealer", "target_sector": str(item.get("sector") or cfg.get("sector_name", "Enterprise")),
                "severity": "Critical" if d_emp > 0 else "High",
                "summary_en": f"Infostealer alert for {domain}: {', '.join(deltas)} (total {emp} emp / {usr} usr).",
                "iocs": filter_valid_iocs([domain]), "raw_text": json.dumps(d)[:2500],
            }
            index_document(doc)
            alerts.append(doc)
            time.sleep(0.8)
        except Exception as e:
            print(f"[-] Hudson Rock error ({domain}): {e}")
    return alerts

def _poll_crtsh_lookalikes() -> list[dict]:
    alerts, cfg = [], load_targets()
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    queries = list(cfg.get("brand_phishing_queries") or [])
    for item in queries:
        brand = str(item.get("brand") or "").strip().lower()
        if len(brand) < 4 or brand == "examplecorp":
            continue
        try:
            r = requests.get(f"{S}crt.sh/?q=%25{brand}%25&exclude=expired&output=json", headers=UA, timeout=25)
            if r.status_code != 200 or not r.text.strip().startswith("["):
                time.sleep(1.5)
                continue
            for entry in (r.json() or [])[:100]:
                nb = str(entry.get("not_before") or "")
                try:
                    dt = datetime.fromisoformat(nb.replace("Z", "+00:00"))
                    if (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt) < cutoff:
                        continue
                except Exception:
                    continue
                for line in str(entry.get("name_value") or "").splitlines():
                    host = line.strip().lower().lstrip("*.")
                    if not host or "." not in host or _is_official_domain(host):
                        continue
                    root = _root_domain(host)
                    if _is_official_domain(root) or is_duplicate(f"crtsh:{root}"):
                        continue
                    is_p = bool(item.get("is_primary"))
                    doc = {
                        "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "crtsh", "source_name": "crt.sh TLS Monitor",
                        "source_url": f"{S}crt.sh/?id={entry.get('id', '')}", "source_language": "en",
                        "is_primary_target": is_p, "is_sector_hit": True, "custom_watch_hit": "",
                        "monitored_entity": str(item.get("entity") or brand), "priority_watchlist_hit": is_p,
                        "target_countries": [str(item.get("country") or "GLOBAL").upper()], "threat_actor": "Unknown (Phishing Infra)",
                        "attack_type": "Phishing/Lookalike", "target_sector": cfg.get("sector_name", "Enterprise"),
                        "severity": "Critical" if is_p else "High",
                        "summary_en": f"Newly issued TLS certificate impersonating '{brand}': {host} (Issuer: {str(entry.get('issuer_name') or '')[:80]}).",
                        "iocs": filter_valid_iocs([host, root]), "raw_text": json.dumps(entry)[:2000],
                    }
                    index_document(doc)
                    alerts.append(doc)
            time.sleep(2.0)
        except Exception as e:
            print(f"[-] crt.sh error ({brand}): {e}")
    return alerts

def _poll_cisa_kev() -> list[dict]:
    alerts, cfg = [], load_targets()
    vendors = [str(v).lower() for v in (cfg.get("edge_vendors_kev") or [])]
    cutoff = datetime.now(timezone.utc) - timedelta(days=14)
    try:
        r = requests.get(f"{S}www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", headers=UA, timeout=25)
        if r.status_code != 200:
            return alerts
        for v in (r.json().get("vulnerabilities") or []):
            cve = str(v.get("cveID") or "").strip().upper()
            added = str(v.get("dateAdded") or "")
            try:
                if datetime.strptime(added, "%Y-%m-%d").replace(tzinfo=timezone.utc) < cutoff:
                    continue
            except Exception:
                continue
            blob = f"{v.get('vendorProject', '')} {v.get('product', '')} {v.get('vulnerabilityName', '')}".lower()
            if vendors and not any(k in blob for k in vendors):
                continue
            if not cve or is_duplicate(f"kev:{cve}"):
                continue
            doc = {
                "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "cisa_kev", "source_name": "CISA KEV Catalog",
                "source_url": f"{S}nvd.nist.gov/vuln/detail/{cve}", "source_language": "en",
                "is_primary_target": False, "is_sector_hit": True, "custom_watch_hit": "",
                "monitored_entity": f"{v.get('vendorProject', 'Vendor')} {v.get('product', '')}".strip(), "priority_watchlist_hit": False,
                "target_countries": ["GLOBAL"], "threat_actor": "Active Exploitation (KEV)",
                "attack_type": "Vulnerability/Exploit", "target_sector": cfg.get("sector_name", "Enterprise"), "severity": "Critical",
                "summary_en": f"Actively exploited edge/network CVE added to CISA KEV ({added}): {cve} - {v.get('vulnerabilityName', '')}.",
                "iocs": [cve], "raw_text": json.dumps(v)[:2000],
            }
            index_document(doc)
            alerts.append(doc)
    except Exception as e:
        print(f"[-] CISA KEV error: {e}")
    return alerts

async def poll_sector_intel(client):
    for fn in (_poll_hudson_rock, _poll_crtsh_lookalikes):
        for doc in await asyncio.to_thread(fn):
            await dispatch_alert(client, doc, topic_key="news")

async def poll_cisa_kev(client):
    for doc in await asyncio.to_thread(_poll_cisa_kev):
        await dispatch_alert(client, doc, topic_key="news")