import asyncio, os
from datetime import datetime, timedelta, timezone
import requests
from core.enricher import OPENSEARCH_BASE, OPENSEARCH_INDEX
from core.ioc_exporter import send_daily_ioc_bundle
from core.telegram_vault import send_system_alert

ES_BASE = f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}"
TZ_OFFSET = int(os.getenv("TIMEZONE_OFFSET_HOURS", "0"))
TZ_LABEL = os.getenv("TIMEZONE_LABEL", "UTC")
SOURCE_FRIENDLY = {
    "telegram": "Telegram", "dark_forum": "Dark Web Forums", "darkweb": "Tor Leak Sites",
    "ransomware_live": "Ransomware Trackers", "osint_news": "Cyber News / OSINT",
    "cisa_kev": "CISA Active CVEs", "crtsh": "Phishing Certs", "urlscan": "urlscan Phishing",
    "ripestat_bgp": "RIPEstat BGP", "hudson_rock": "Hudson Rock Telemetry", "ioda_outage": "IODA Outages",
}
SKIP_ACTORS = {"Unknown", "Infostealer Logs", "Unknown (Phishing Infra)", "Active Exploitation (KEV)", "BGP / Routing Anomaly"}

def _clean_trunc(text: str, limit: int = 125) -> str:
    s = " ".join(str(text or "").split())
    return s if len(s) <= limit else s[:limit].rsplit(" ", 1)[0].rstrip(".,;:-") + "..."

def _fetch_24h_stats() -> dict:
    q = {
        "size": 0,
        "aggs": {"l24": {"filter": {"range": {"@timestamp": {"gte": "now-24h"}}}, "aggs": {
            "real": {"filter": {"bool": {"must_not": [{"term": {"source_type.keyword": "hudson_rock"}}]}}, "aggs": {
                "primary": {"filter": {"term": {"is_primary_target": True}}},
                "sector": {"filter": {"term": {"is_sector_hit": True}}},
                "actors": {"terms": {"field": "threat_actor.keyword", "size": 8}},
                "sources": {"terms": {"field": "source_type.keyword", "size": 6}},
            }},
            "hr": {"filter": {"term": {"source_type.keyword": "hudson_rock"}}},
        }}},
    }
    r = requests.post(f"{ES_BASE}/_search", json=q, timeout=15)
    r.raise_for_status()
    d = r.json()
    real = d.get("aggregations", {}).get("l24", {}).get("real", {})
    actors = [(b["key"], b["doc_count"]) for b in real.get("actors", {}).get("buckets", []) if b["key"] not in SKIP_ACTORS][:5]
    return {
        "total_all": d.get("hits", {}).get("total", {}).get("value", 0),
        "c_real": real.get("doc_count", 0),
        "c_primary": real.get("primary", {}).get("doc_count", 0),
        "c_sector": real.get("sector", {}).get("doc_count", 0),
        "c_hr": d.get("aggregations", {}).get("l24", {}).get("hr", {}).get("doc_count", 0),
        "actors": actors,
        "sources": [(b["key"], b["doc_count"]) for b in real.get("sources", {}).get("buckets", [])],
    }

def _fetch_top_incidents(limit: int = 4) -> list[dict]:
    q = {
        "size": limit, "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-24h"}}}], "must_not": [{"term": {"source_type.keyword": "hudson_rock"}}]}},
    }
    try:
        r = requests.post(f"{ES_BASE}/_search", json=q, timeout=12)
        return [h.get("_source") or {} for h in (r.json().get("hits") or {}).get("hits") or []] if r.status_code == 200 else []
    except Exception:
        return []

def build_digest_message(channel_count: int, onion_count: int) -> str:
    label = (datetime.now(timezone.utc) + timedelta(hours=TZ_OFFSET)).strftime(f"%d %b %Y, %I:%M %p ({TZ_LABEL})")
    try:
        st, incs = _fetch_24h_stats(), _fetch_top_incidents(4)
    except Exception as e:
        return f"\U0001F4CA **Daily CTI Briefing** ({label})\nOpenSearch error: `{str(e)[:120]}`"
    actors = ", ".join(f"{k} ({v})" for k, v in st["actors"]) or "No named groups active"
    sources = ", ".join(f"{SOURCE_FRIENDLY.get(k, k)} ({v})" for k, v in st["sources"][:5]) or "None"
    hl_rows = []
    for d in incs:
        dot = "\U0001F534" if d.get("severity") == "Critical" else "\U0001F7E0"
        ent = d.get("monitored_entity")
        lbl = ent if ent not in (None, "None") else ",".join(d.get("target_countries") or ["GLOBAL"])
        hl_rows.append(f"{dot} **{lbl}** - `{d.get('attack_type')}`: {_clean_trunc(d.get('summary_en', ''), 115)}")
    hl = "\n".join(hl_rows) or "\u2022 Quiet 24 hours - no confirmed attacks or leaks."
    return (
        f"\U0001F4CA **DAILY CYBER THREAT BRIEFING**\n\U0001F552 {label}\n\n"
        f"**Confirmed Attacks & Leaks (24h):** `{st['c_real']}` (Primary: `{st['c_primary']}` | Sector: `{st['c_sector']}`)\n"
        f"**Infostealer Telemetry (Hudson Rock):** `{st['c_hr']}` spikes tracked separately\n\n"
        f"**Top Highlights:**\n{hl}\n\n"
        f"**Active Threat Groups:** {actors}\n**Sources:** {sources}\n\n"
        f"\U0001F7E2 **Sensors Online:** `{channel_count}` Telegram channels | `{onion_count}` Tor sites | Archive: `{st['total_all']}` docs"
    )[:3950]

async def daily_digest_loop(client, get_counts_fn):
    while True:
        now = datetime.now(timezone.utc)
        target = now.replace(hour=5, minute=0, second=0, microsecond=0)
        if target <= now:
            target += timedelta(days=1)
        await asyncio.sleep((target - now).total_seconds())
        try:
            ch, on = await get_counts_fn()
            msg = await asyncio.to_thread(build_digest_message, ch, on)
            await send_daily_ioc_bundle(client, days=7)
            await send_system_alert(client, msg)
        except Exception as e:
            print(f"[!] daily_digest_loop error: {e}")