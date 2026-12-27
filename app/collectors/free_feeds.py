import time
import asyncio, os, re
from datetime import datetime, timedelta, timezone
import feedparser, requests
from bs4 import BeautifulSoup
from config.keywords import detect_sector_entity, matches_primary_target
from config.target_loader import load_targets
from core.db import is_duplicate
from core.enricher import extract_and_index, filter_valid_iocs, index_document
from core.telegram_vault import dispatch_alert

S = "https" + "://"
RANSOMWARE_LIVE_KEY = os.getenv("RANSOMWARE_LIVE_KEY", "").strip()
OTX_API_KEY = os.getenv("OTX_API_KEY", "").strip()
THREATFOX_AUTH_KEY = os.getenv("THREATFOX_AUTH_KEY", "").strip()

def _is_recent_iso(iso_str: str, max_days: int = 30) -> bool:
    if not iso_str:
        return False
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt) >= (datetime.now(timezone.utc) - timedelta(days=max_days))
    except Exception:
        return False

def _should_alert(doc: dict | None) -> bool:
    return bool(doc and (doc.get("is_primary_target") or doc.get("is_sector_hit") or doc.get("custom_watch_hit")))

def _fetch_ransomware_live() -> list[dict]:
    alerts, cfg = [], load_targets()
    codes = list(dict.fromkeys([c.upper() for c in (cfg.get("primary_country_codes") or []) + (cfg.get("region_country_codes") or []) if len(str(c)) == 2]))
    primary_set = {c.upper() for c in (cfg.get("primary_country_codes") or [])}
    if RANSOMWARE_LIVE_KEY and codes:
        for code in codes:
            try:
                r = requests.get(f"{S}api-pro.ransomware.live/victims/?country={code}", headers={"X-API-KEY": RANSOMWARE_LIVE_KEY}, timeout=20)
                if r.status_code != 200:
                    continue
                payload = r.json()
                victims = payload.get("victims", []) if isinstance(payload, dict) else payload
                for v in victims:
                    victim = (v.get("victim") or v.get("post_title") or "Unknown").strip()
                    group = (v.get("group") or v.get("group_name") or "Unknown").strip()
                    website = (v.get("website") or "").strip().lower()
                    if is_duplicate(f"rwlive:{group}:{victim}"):
                        continue
                    blob = f"{victim} {website} {v.get('activity', '')}"
                    is_p = (code in primary_set) or matches_primary_target(blob)
                    ent = detect_sector_entity(blob)
                    doc = {
                        "source_type": "ransomware_live", "source_name": group, "source_language": "en",
                        "threat_actor": group, "attack_type": "Ransomware", "target_sector": str(v.get("activity") or "Unknown"),
                        "severity": "Critical" if (is_p or ent) else "High",
                        "is_primary_target": is_p, "is_sector_hit": bool(is_p or ent),
                        "monitored_entity": ent or (victim if is_p else "None"), "priority_watchlist_hit": is_p,
                        "target_countries": [code], "summary_en": f"{group} claimed victim {victim} ({website or 'N/A'}) in {code}.",
                        "source_url": v.get("post_url") or "", "iocs": filter_valid_iocs([website]) if website else [],
                    }
                    index_document(doc)
                    pub = str(v.get("published") or v.get("discovered") or "")
                    if _should_alert(doc) and ((not pub) or _is_recent_iso(pub[:19], 30)):
                        alerts.append(doc)
            except Exception as e:
                print(f"[-] Ransomware.live error ({code}): {e}")
    return alerts

def _fetch_rss_and_otx() -> list[dict]:
    alerts, cfg = [], load_targets()
    for url in (cfg.get("rss_feeds") or []):
        try:
            feed = feedparser.parse(url)
            src = feed.feed.get("title", "RSS")[:40]
            for entry in feed.entries[:15]:
                link = getattr(entry, "link", "")
                title = re.sub(r"\s+-\s+[^-]+$", "", getattr(entry, "title", "") or "").strip()
                if not link or not title or is_duplicate(f"rss:{link}") or is_duplicate(f"title:{title.lower()[:90]}"):
                    continue
                summary = BeautifulSoup(getattr(entry, "summary", "") or "", "html.parser").get_text(" ", strip=True)
                doc = extract_and_index(f"{title}\n{summary[:600]}", "osint_news", src, link)
                if _should_alert(doc):
                    alerts.append(doc)
        except Exception as e:
            print(f"[-] RSS error ({url}): {e}")

    if OTX_API_KEY:
        for q_term in (cfg.get("otx_search_terms") or []):
            try:
                r = requests.get(f"{S}otx.alienvault.com/api/v1/search/pulses?q={q_term}&sort=-modified&limit=8", headers={"X-OTX-API-KEY": OTX_API_KEY, "User-Agent": "cti-sentinel/2.0", "Connection": "close"}, timeout=20)
                if r.status_code != 200:
                    continue
                for p in (r.json().get("results") or []):
                    if not _is_recent_iso(p.get("modified") or p.get("created"), 30) or is_duplicate(f"otx:{p['id']}"):
                        continue
                    iocs = [ind.get("indicator") for ind in (p.get("indicators") or []) if ind.get("indicator")]
                    doc = extract_and_index(f"OTX Pulse: {p.get('name')}\n{p.get('description', '')}", "otx", p.get("author_name", "OTX"), f"{S}otx.alienvault.com/pulse/{p['id']}", True, iocs[:30])
                    if _should_alert(doc):
                        alerts.append(doc)
            except Exception as e:
                print(f"[-] OTX error ({q_term}): {e}"); time.sleep(2.5)

    if THREATFOX_AUTH_KEY:
        try:
            r = requests.post(f"{S}threatfox-api.abuse.ch/api/v1/", headers={"Auth-Key": THREATFOX_AUTH_KEY}, json={"query": "get_iocs", "days": 1}, timeout=25)
            if r.status_code == 200:
                for ioc in (r.json().get("data") or []):
                    raw = f"Malware IOC {ioc.get('ioc')} ({ioc.get('malware_printable')}) tags: {' '.join(ioc.get('tags') or [])}"
                    if (not matches_primary_target(raw) and not detect_sector_entity(raw)) or is_duplicate(f"tfox:{ioc.get('id')}"):
                        continue
                    doc = extract_and_index(raw, "threatfox", ioc.get("malware_printable", "ThreatFox"), ioc.get("reference") or "", True, [ioc.get("ioc")])
                    if _should_alert(doc):
                        alerts.append(doc)
        except Exception as e:
            print(f"[-] ThreatFox error: {e}")
    return alerts

async def poll_all_free_feeds(client):
    for fn, topic in [(_fetch_ransomware_live, "ransomware"), (_fetch_rss_and_otx, "news")]:
        for doc in await asyncio.to_thread(fn):
            await dispatch_alert(client, doc, topic_key=topic)