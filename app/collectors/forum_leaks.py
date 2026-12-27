import asyncio, hashlib
from datetime import datetime, timedelta, timezone
import feedparser, requests
from bs4 import BeautifulSoup
from config.keywords import matches_cyber_source
from config.target_loader import load_targets
from core.db import is_duplicate
from core.enricher import extract_and_index
from core.telegram_vault import dispatch_alert
from core.watchlist import match_custom_watchlist

S = "https" + "://"
UA = {"User-Agent": "cti-sentinel-fast-lane/1.0"}

def _should_alert(doc: dict | None) -> bool:
    return bool(doc and (doc.get("is_primary_target") or doc.get("is_sector_hit") or doc.get("custom_watch_hit")))

def _poll_custom_forum_feeds() -> list[dict]:
    alerts, cfg = [], load_targets()
    cutoff = datetime.now(timezone.utc) - timedelta(days=14)
    for url in (cfg.get("dark_forum_feeds") or []):
        try:
            feed = feedparser.parse(url)
            src = feed.feed.get("title", "Dark Forum Feed")[:40]
            for entry in feed.entries[:40]:
                pub = getattr(entry, "published_parsed", None)
                if pub and datetime(*pub[:6], tzinfo=timezone.utc) < cutoff:
                    continue
                title = (getattr(entry, "title", "") or "").strip()
                link = getattr(entry, "link", "") or url
                summary = BeautifulSoup(getattr(entry, "summary", "") or "", "html.parser").get_text(" ", strip=True)
                raw = f"Dark forum/leak post: {title}\n{summary[:600]}"
                if not (matches_cyber_source(raw) or match_custom_watchlist(raw)):
                    continue
                if is_duplicate(f"dforum:{hashlib.sha256((link + title).encode()).hexdigest()}"):
                    continue
                doc = extract_and_index(raw, "dark_forum", src, link)
                if _should_alert(doc):
                    alerts.append(doc)
        except Exception as e:
            print(f"[-] Dark forum RSS error ({url}): {e}")
    return alerts

def _poll_ransomlook_fast() -> list[dict]:
    alerts = []
    try:
        r = requests.get(f"{S}www.ransomlook.io/api/recent/50", headers=UA, timeout=20)
        if r.status_code != 200:
            return alerts
        for item in (r.json() or [])[:50]:
            title = str(item.get("post_title") or item.get("name") or "").strip()
            group = str(item.get("group_name") or "RansomLook").strip()
            desc = str(item.get("description") or "")
            raw = f"Ransomware/market post by {group}: {title}\n{desc[:400]}"
            if not title or not (matches_cyber_source(raw) or match_custom_watchlist(raw)):
                continue
            if is_duplicate(f"rlfast:{group}:{title}"):
                continue
            doc = extract_and_index(raw, "dark_forum", group, item.get("link") or f"{S}www.ransomlook.io/")
            if _should_alert(doc):
                alerts.append(doc)
    except Exception as e:
        print(f"[-] RansomLook fast-lane error: {e}")
    return alerts

async def poll_forum_fast_lane(client):
    for fn in (_poll_custom_forum_feeds, _poll_ransomlook_fast):
        for doc in await asyncio.to_thread(fn):
            await dispatch_alert(client, doc, topic_key="leaks")