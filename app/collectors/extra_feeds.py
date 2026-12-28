import os
import asyncio, time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
import feedparser, requests
from bs4 import BeautifulSoup
from collectors.sector_intel import _is_official_domain, _root_domain
from config.keywords import detect_sector_entity, matches_primary_target
from config.target_loader import load_targets
from core.db import is_duplicate
from core.enricher import extract_and_index, filter_valid_iocs, index_document
from core.telegram_vault import dispatch_alert
from core.watchlist import get_custom_watch_domains

S = "https" + "://"
UA = {"User-Agent": "cti-sentinel-extra-feeds/1.0"}

def _should_alert(doc: dict | None) -> bool:
    return bool(doc and (doc.get("is_primary_target") or doc.get("is_sector_hit") or doc.get("custom_watch_hit")))

def _poll_ransomfeed() -> list[dict]:
    alerts, cutoff = [], datetime.now(timezone.utc) - timedelta(days=30)
    try:
        feed = feedparser.parse(f"{S}ransomfeed.it/rss-complete.php")
        for entry in feed.entries[:60]:
            pub = getattr(entry, "published_parsed", None)
            if pub and datetime(*pub[:6], tzinfo=timezone.utc) < cutoff:
                continue
            eid = getattr(entry, "id", "") or getattr(entry, "link", "")
            title = (getattr(entry, "title", "") or "").strip()
            if not eid or not title or is_duplicate(f"rfeed:{eid}"):
                continue
            summary = BeautifulSoup(getattr(entry, "summary", "") or "", "html.parser").get_text(" ", strip=True)
            doc = extract_and_index(f"Ransomware victim claim: {title}\n{summary}", "darkweb", "RansomFeed.it", getattr(entry, "link", ""))
            if _should_alert(doc):
                alerts.append(doc)
    except Exception as e:
        print(f"[-] RansomFeed error: {e}")
    return alerts

def _poll_openphish() -> list[dict]:
    alerts, cfg = [], load_targets()
    try:
        r = requests.get(f"{S}openphish.com/feed.txt", timeout=25)
        if r.status_code != 200:
            return alerts
        for url in (ln.strip() for ln in r.text.splitlines() if ln.strip().startswith(("http://", "https://"))):
            host = (urlparse(url).hostname or "").lower()
            if not host or _is_official_domain(host):
                continue
            is_p, ent = matches_primary_target(url), detect_sector_entity(url)
            if not is_p and not ent:
                continue
            root = _root_domain(host)
            if _is_official_domain(root) or is_duplicate(f"openphish:{root}"):
                continue
            doc = {
                "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "openphish", "source_name": "OpenPhish",
                "source_url": url, "source_language": "en", "is_primary_target": is_p, "is_sector_hit": bool(is_p or ent),
                "monitored_entity": ent or cfg.get("organization_name", "Target"), "priority_watchlist_hit": is_p,
                "target_countries": cfg.get("primary_country_codes") or ["GLOBAL"], "threat_actor": "Unknown (Phishing)",
                "attack_type": "Phishing/Lookalike", "target_sector": cfg.get("sector_name", "Enterprise"),
                "severity": "Critical" if is_p else "High", "summary_en": f"Active phishing URL on {host}: {url[:180]}",
                "iocs": filter_valid_iocs([url, host, root]), "raw_text": url,
            }
            index_document(doc)
            alerts.append(doc)
    except Exception as e:
        print(f"[-] OpenPhish error: {e}")
    return alerts

def _poll_ioda_outages() -> list[dict]:
    alerts, cfg = [], load_targets()
    now_ts = int(time.time())
    for item in (cfg.get("ioda_countries") or []):
        code, cname, is_p, min_score = str(item.get("code") or "").upper(), str(item.get("name") or ""), bool(item.get("is_primary")), float(item.get("min_score") or 3000)
        if len(code) != 2:
            continue
        try:
            r = requests.get(f"{S}api.ioda.inetintel.cc.gatech.edu/v2/outages/events?entityType=country&entityCode={code}&from={now_ts - 21600}&until={now_ts}&format=ioda&overall=false", headers=UA, timeout=20)
            if r.status_code != 200:
                continue
            for ev in (r.json().get("data") or []):
                score = float(ev.get("score") or 0)
                if score < min_score:
                    continue
                ev_from = int(ev.get("from") or now_ts)
                if is_duplicate(f"ioda:{code}:{ev.get('datasource', 'bgp')}:{ev_from // 7200}"):
                    continue
                doc = {
                    "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "ioda_outage", "source_name": "Georgia Tech IODA",
                    "source_url": f"{S}ioda.inetintel.cc.gatech.edu/country/{code}", "source_language": "en",
                    "is_primary_target": is_p, "is_sector_hit": True, "monitored_entity": f"{cname or code} National Backbone",
                    "priority_watchlist_hit": is_p, "target_countries": [code], "threat_actor": "Unknown (DDoS / BGP / Outage)",
                    "attack_type": "DDoS", "target_sector": cfg.get("sector_name", "Telecom"),
                    "severity": "Critical" if (is_p or score >= 15000) else "High",
                    "summary_en": f"Major connectivity drop in {cname or code} via {ev.get('datasource', 'bgp')} (IODA score: {int(score)}).",
                    "iocs": [], "raw_text": str(ev)[:2000],
                }
                index_document(doc)
                alerts.append(doc)
            time.sleep(0.4)
        except Exception as e:
            print(f"[-] IODA error ({code}): {e}")
    return alerts

def _poll_urlscan_phishing() -> list[dict]:
    alerts, cfg = [], load_targets()
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    queries = list(cfg.get("brand_phishing_queries") or [])
    known = {str(q.get("brand") or "").lower() for q in queries}
    for dom in get_custom_watch_domains():
        lbl = dom.split(".")[0].lower()
        if len(lbl) >= 4 and lbl not in known:
            queries.append({"brand": lbl, "country": "GLOBAL", "entity": f"Watchlist ({dom})", "is_primary": True})
    for item in queries:
        brand = str(item.get("brand") or "").strip().lower()
        if len(brand) < 4 or brand == "examplecorp":
            continue
        try:
            r = requests.get(f"{S}urlscan.io/api/v1/search/?q=page.domain:*{brand}*&size=25", headers=UA, timeout=25)
            if r.status_code != 200:
                time.sleep(2.0)
                continue
            for res in (r.json().get("results") or []):
                task, page = res.get("task") or {}, res.get("page") or {}
                try:
                    if datetime.fromisoformat(str(task.get("time") or "").replace("Z", "+00:00")) < cutoff:
                        continue
                except Exception:
                    continue
                domain = str(page.get("domain") or "").lower().strip()
                if not domain or brand.replace("-", "") not in domain.replace("-", "") or _is_official_domain(domain):
                    continue
                root = _root_domain(domain)
                if _is_official_domain(root) or is_duplicate(f"urlscan:{root}"):
                    continue
                is_p = bool(item.get("is_primary"))
                doc = {
                    "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "urlscan", "source_name": "urlscan.io Phishing Hunt",
                    "source_url": str(res.get("result") or "").replace("/api/v1/result/", "/result/"), "source_language": "en",
                    "is_primary_target": is_p, "is_sector_hit": True, "monitored_entity": str(item.get("entity") or brand),
                    "priority_watchlist_hit": is_p, "target_countries": [str(item.get("country") or "GLOBAL").upper()],
                    "threat_actor": "Unknown (Phishing Infra)", "attack_type": "Phishing/Lookalike",
                    "target_sector": cfg.get("sector_name", "Enterprise"), "severity": "Critical" if is_p else "High",
                    "summary_en": f"Live lookalike webpage impersonating '{brand}' on {domain} (IP: {page.get('ip') or 'N/A'}).",
                    "iocs": filter_valid_iocs([domain, root, page.get("ip"), task.get("url")]), "raw_text": f"urlscan {domain}",
                }
                index_document(doc)
                alerts.append(doc)
            time.sleep(2.0)
        except Exception as e:
            print(f"[-] urlscan error ({brand}): {e}")
    return alerts

_LAST_PHISHSTATS_TS = 0.0


def _poll_urlhaus() -> list[dict]:
    """abuse.ch URLhaus recent active malware distribution URLs (uses Auth-Key header)."""
    key = (os.getenv("URLHAUS_AUTH_KEY") or os.getenv("THREATFOX_AUTH_KEY") or "").strip()
    if not key:
        return []
    alerts, cfg = [], load_targets()
    try:
        r = requests.get(
            f"{S}urlhaus-api.abuse.ch/v1/urls/recent/",
            headers={**UA, "Auth-Key": key},
            timeout=20,
        )
        if r.status_code != 200:
            return alerts
        data = r.json() if r.text.strip().startswith("{") else {}
        for item in (data.get("urls") or []):
            if str(item.get("url_status") or "").lower() not in ("online", ""):
                continue
            url = str(item.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            host = (str(item.get("host") or "") or (urlparse(url).hostname or "")).lower()
            if not host or _is_official_domain(host):
                continue
            is_p, ent = matches_primary_target(url), detect_sector_entity(url)
            if not is_p and not ent:
                continue
            root = _root_domain(host)
            if _is_official_domain(root) or is_duplicate(f"urlhaus:{root}"):
                continue
            tags = [str(t) for t in (item.get("tags") or []) if t]
            threat = str(item.get("threat") or "malware_download")
            tag_str = f" [{', '.join(tags[:3])}]" if tags else ""
            ref = str(item.get("urlhaus_reference") or url)
            doc = {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "source_type": "urlhaus",
                "source_name": "abuse.ch URLhaus",
                "source_url": ref,
                "source_language": "en",
                "is_primary_target": is_p,
                "is_sector_hit": bool(ent),
                "monitored_entity": ent or "None",
                "target_countries": list(cfg.get("primary_country_codes") or [])[:1] if is_p else [],
                "threat_actor": ", ".join(tags[:2]) if tags else "Malware Distribution",
                "attack_type": "Malware/C2",
                "target_sector": cfg.get("sector_name", "Unknown") if ent else "Unknown",
                "severity": "Critical" if is_p else "High",
                "summary_en": f"Active malware distribution URL ({threat}{tag_str}) on {host}: {url[:160]}",
                "iocs": filter_valid_iocs([url, host, root]),
                "raw_text": f"{url} | {threat} | {', '.join(tags)}",
            }
            index_document(doc)
            if _should_alert(doc):
                alerts.append(doc)
    except Exception as e:
        print(f"[-] URLhaus error: {type(e).__name__}: {str(e)[:100]}")
    return alerts


def _poll_phishstats() -> list[dict]:
    """PhishStats JSON API (90-min cooldown; anonymous or optional X-API-Key)."""
    global _LAST_PHISHSTATS_TS
    now = time.time()
    if (now - _LAST_PHISHSTATS_TS) < 5400:
        return []
    _LAST_PHISHSTATS_TS = now
    alerts, cfg = [], load_targets()
    headers = dict(UA)
    api_key = (os.getenv("PHISHSTATS_API_KEY") or "").strip()
    if api_key:
        headers["X-API-Key"] = api_key
    try:
        r = requests.get(
            f"{S}api.phishstats.info/api/phishing?_sort=-id&_p=0&_size=100",
            headers=headers,
            timeout=20,
        )
        if r.status_code != 200:
            return alerts
        rows = r.json() if r.text.strip().startswith("[") else []
        for row in rows:
            try:
                score = float(row.get("score") or 0)
            except (TypeError, ValueError):
                score = 0.0
            if score < 5.0:
                continue
            url = str(row.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            host = (str(row.get("host") or "") or (urlparse(url).hostname or "")).lower()
            if not host or _is_official_domain(host):
                continue
            title = str(row.get("title") or "").strip()
            blob = f"{url} {title}".strip()
            is_p, ent = matches_primary_target(blob), detect_sector_entity(blob)
            if not is_p and not ent:
                continue
            root = _root_domain(host)
            if _is_official_domain(root) or is_duplicate(f"phishstats:{root}"):
                continue
            ip = str(row.get("ip") or "").strip()
            title_tag = f" (title: '{title[:60]}')" if title else ""
            doc = {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "source_type": "phishstats",
                "source_name": "PhishStats",
                "source_url": url,
                "source_language": "en",
                "is_primary_target": is_p,
                "is_sector_hit": bool(ent),
                "monitored_entity": ent or "None",
                "target_countries": list(cfg.get("primary_country_codes") or [])[:1] if is_p else [],
                "threat_actor": "Unknown (Phishing)",
                "attack_type": "Phishing/Lookalike",
                "target_sector": cfg.get("sector_name", "Unknown") if ent else "Unknown",
                "severity": "Critical" if is_p else "High",
                "summary_en": f"PhishStats high-confidence phishing (score {score:.1f}) on {host}{title_tag}: {url[:150]}",
                "iocs": filter_valid_iocs([url, host, root] + ([ip] if ip else [])),
                "raw_text": blob,
            }
            index_document(doc)
            if _should_alert(doc):
                alerts.append(doc)
    except Exception as e:
        print(f"[-] PhishStats error: {type(e).__name__}: {str(e)[:100]}")
    return alerts

async def poll_extra_feeds(client):
    for fn, topic in [(_poll_ransomfeed, "ransomware"), (_poll_openphish, "news"), (_poll_ioda_outages, "news"), (_poll_urlhaus, "news"), (_poll_phishstats, "news")]:
        for doc in await asyncio.to_thread(fn):
            await dispatch_alert(client, doc, topic_key=topic)

async def poll_urlscan_feeds(client):
    for doc in await asyncio.to_thread(_poll_urlscan_phishing):
        await dispatch_alert(client, doc, topic_key="news")