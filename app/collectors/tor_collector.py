import asyncio, hashlib, os, re, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urljoin, urlparse
import requests, urllib3
from bs4 import BeautifulSoup
from config.keywords import matches_cyber_source
from config.target_loader import load_targets
from core.db import is_duplicate
from core.enricher import extract_and_index
from core.telegram_vault import dispatch_alert, dispatch_quarantined_file
from core.watchlist import match_custom_watchlist

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
TOR_PROXY = os.getenv("TOR_SOCKS_PROXY", "socks5h://tor-proxy:9050")
QUARANTINE_DIR = os.getenv("QUARANTINE_DIR", "/tmp/quarantine")
LIVE_FILE = os.path.join(os.getenv("DATA_DIR", "/data"), "live_onions.txt")
MAX_FILE_BYTES = 25 * 1024 * 1024
_HOST_COOLDOWN: dict[str, tuple[int, float]] = {}
SAFE_EXTS = {".txt", ".csv", ".json", ".sql", ".log", ".md", ".xml", ".ndjson"}
BLOCKED_EXTS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".sh", ".apk", ".iso", ".msi", ".jar", ".vbs", ".js", ".docm", ".xlsm", ".zip", ".rar", ".7z"}
DANGEROUS_MAGIC = (b"MZ", b"\x7fELF", b"\xca\xfe\xba\xbe", b"PK\x03\x04", b"Rar!", b"7z\xbc\xaf")

def get_active_onion_targets() -> list[str]:
    targets, seen = [], set()
    sources = [os.getenv("ONION_TARGETS", "").split(","), load_targets().get("onion_targets") or []]
    if os.path.exists(LIVE_FILE):
        try:
            with open(LIVE_FILE, "r", encoding="utf-8") as f:
                sources.append(f.read().split(","))
        except Exception:
            pass
    for grp in sources:
        for u in grp:
            u = str(u or "").strip()
            if u and u not in seen:
                seen.add(u)
                targets.append(u)
    return targets

def _tor_session() -> requests.Session:
    s = requests.Session()
    s.proxies.update({"http": TOR_PROXY, "https": TOR_PROXY})
    s.headers.update({"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"})
    return s

def _save_quarantine(content: str, prefix: str) -> tuple[str, str]:
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    raw = content.encode("utf-8", errors="replace")
    sha = hashlib.sha256(raw).hexdigest()
    path = os.path.join(QUARANTINE_DIR, re.sub(r"[^a-zA-Z0-9._-]", "_", f"{prefix}_{sha[:12]}.txt")[:120])
    with open(path, "wb") as f:
        f.write(raw)
    return path, sha

def _scrape_single(url: str) -> list[dict]:
    hits, host = [], (urlparse(url).hostname or "onion_site").lower()
    now = time.time()
    fails, cd = _HOST_COOLDOWN.get(host, (0, 0.0))
    if cd > now:
        return hits
    try:
        r = _tor_session().get(url, timeout=(15, 22), verify=False)
        r.raise_for_status()
        _HOST_COOLDOWN.pop(host, None)
    except Exception:
        fails += 1
        _HOST_COOLDOWN[host] = (0, now + 7200) if fails >= 3 else (fails, 0.0)
        return hits

    soup = BeautifulSoup(r.text, "html.parser")
    blocks = soup.select("article, div.post, div.paste, div.card, div.victim, pre, tr") or ([soup.body] if soup.body else [])
    for block in blocks[:60]:
        text = block.get_text(" ", strip=True)
        if len(text) < 40 or (not matches_cyber_source(text) and not match_custom_watchlist(text)):
            continue
        if is_duplicate(f"onion:{host}:{hashlib.sha256(text[:500].encode()).hexdigest()}"):
            continue
        doc = extract_and_index(text, "darkweb", host, url)
        if doc:
            hits.append({"doc": doc, "raw_text": text, "host": host})
    return hits

async def poll_tor_targets(client):
    targets = get_active_onion_targets()
    if not targets:
        return
    def _run():
        out = []
        with ThreadPoolExecutor(max_workers=5) as ex:
            for f in as_completed([ex.submit(_scrape_single, u) for u in targets]):
                try:
                    out.extend(f.result() or [])
                except Exception:
                    pass
        return out
    for hit in await asyncio.to_thread(_run):
        doc = hit["doc"]
        if not (doc.get("is_primary_target") or doc.get("is_sector_hit") or doc.get("custom_watch_hit")):
            continue
        path, sha = _save_quarantine(hit["raw_text"], hit["host"][:20])
        try:
            await dispatch_quarantined_file(client, path, sha, doc)
        finally:
            if os.path.exists(path):
                os.remove(path)