import re, threading
from urllib.parse import urlparse
from config.keywords import normalize_text
from core.db import add_watch_item, list_watch_items, remove_watch_item

DOMAIN_WATCH_RE = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,15}$", re.IGNORECASE)
STOPWORDS = {"the", "and", "for", "with", "from", "this", "that", "com", "net", "org", "gov", "http", "https", "www", "hack", "leak", "data", "news"}
MAX_WATCH_ITEMS = 50
_cache_lock = threading.Lock()
_compiled_cache: list[tuple[str, str, re.Pattern]] | None = None

def invalidate_watchlist_cache():
    global _compiled_cache
    with _cache_lock:
        _compiled_cache = None

def _compile_entry(term: str, kind: str) -> re.Pattern:
    norm = normalize_text(term)
    esc = re.escape(norm)
    if kind == "domain":
        return re.compile(rf"(?<![a-z0-9-]){esc}(?![a-z0-9-])", re.IGNORECASE)
    return re.compile(rf"\b{esc}\b" if (norm.isascii() and norm.replace(" ", "").isalnum()) else esc, re.IGNORECASE)

def _get_compiled() -> list[tuple[str, str, re.Pattern]]:
    global _compiled_cache
    with _cache_lock:
        if _compiled_cache is None:
            _compiled_cache = [(t, k, _compile_entry(t, k)) for t, k, _ in list_watch_items()]
        return list(_compiled_cache)

def _clean_watch_term(raw: str) -> tuple[str, str]:
    val = " ".join(str(raw or "").strip().strip("\"'`<>[]").split())
    if "://" in val and " " not in val:
        val = (urlparse(val).hostname or "").strip().lower().strip(".")
    elif "/" in val and " " not in val and "." in val.split("/")[0]:
        val = val.split("/")[0].split(":")[0].strip().lower().strip(".")
    val = val.lstrip("*.").strip()
    return (val.lower(), "domain") if DOMAIN_WATCH_RE.match(val) else (val, "keyword")

def add_watch_entry(raw: str) -> tuple[bool, str]:
    term, kind = _clean_watch_term(raw)
    if len(term) < 3 or len(term) > 80:
        return False, "Term must be between 3 and 80 characters (e.g., `/watch_add example-corp.com`)."
    if term.lower() in STOPWORDS:
        return False, f"`{term}` is too generic."
    if len(list_watch_items()) >= MAX_WATCH_ITEMS:
        return False, f"Watchlist limit reached (`{MAX_WATCH_ITEMS}`)."
    if not add_watch_item(term, kind):
        return False, f"`{term}` is already on your watchlist."
    invalidate_watchlist_cache()
    return True, f"Added `{term}` (`{kind}`) to your priority watchlist."

def remove_watch_entry(raw: str) -> tuple[bool, str]:
    term, _ = _clean_watch_term(raw)
    if not term:
        return False, "Usage: `/watch_del <domain_or_keyword>`"
    if not remove_watch_item(term):
        return False, f"`{term}` was not found in your watchlist."
    invalidate_watchlist_cache()
    return True, f"Removed `{term}` from your watchlist."

def match_custom_watchlist(text: str) -> str | None:
    if not text:
        return None
    norm = normalize_text(text)
    for term, _, pat in _get_compiled():
        if pat.search(norm):
            return term
    return None

def get_custom_watch_domains() -> list[str]:
    return [t for t, k, _ in _get_compiled() if k == "domain"]

def format_watchlist() -> str:
    rows = list_watch_items()
    if not rows:
        return "\U0001F3AF **CUSTOM PRIORITY WATCHLIST** (`0` items)\n\nAdd a domain: `/watch_add example-corp.com`"
    domains = [t for t, k, _ in rows if k == "domain"]
    keywords = [t for t, k, _ in rows if k != "domain"]
    lines = [f"\U0001F3AF **CUSTOM PRIORITY WATCHLIST** (`{len(rows)}`/{MAX_WATCH_ITEMS})"]
    if domains:
        lines.append("\n**Watched Domains:**\n" + "\n".join(f"\u2022 `{d}`" for d in domains))
    if keywords:
        lines.append("\n**Watched Keywords:**\n" + "\n".join(f"\u2022 `{k}`" for k in keywords))
    return "\n".join(lines)