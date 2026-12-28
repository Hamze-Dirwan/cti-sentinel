import json, os, re
from datetime import datetime, timezone
import requests
from config.keywords import (
    NOISE_REGEX, PRIORITY_EMOJI_TEASER_REGEX, TEASER_OR_PANEL_REGEX,
    build_ollama_prompt, detect_sector_entity, detect_target_countries,
    matches_cyber_source, matches_primary_target, matches_scope_cyber,
    normalize_text, refang_text,
)
from config.target_loader import load_targets
from core.db import is_duplicate
from core.watchlist import match_custom_watchlist

H, S = "http" + "://", "https" + "://"
OLLAMA_URL = os.getenv("OLLAMA_URL", H + "host.docker.internal:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
OPENSEARCH_BASE = os.getenv("OPENSEARCH_BASE", H + "opensearch:9200").rstrip("/")
OPENSEARCH_INDEX = os.getenv("OPENSEARCH_INDEX", "cti-threats")
OPENSEARCH_URL = f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}/_doc"

IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,15}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-zA-Z]{2,15}$")

FIND_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
FIND_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
FIND_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
FIND_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{2,}\.)+[a-zA-Z]{2,10}\b", re.IGNORECASE)
ATTACHED_LEAK_FILE_RE = re.compile(r"\[Attached File:[^\]]+\.(?:xlsx|xls|csv|tsv|sql|db|sqlite|mdb|zip|rar|7z|tar|gz|bak|dump|json)\b", re.IGNORECASE)

BENIGN_DOMAINS = {
    "t.me", "telegram.me", "telegram.org", "twitter.com", "x.com", "facebook.com",
    "instagram.com", "youtube.com", "youtu.be", "linkedin.com", "github.com",
    "google.com", "news.google.com", "ransomware.live", "ransomlook.io",
    "bleepingcomputer.com", "thehackernews.com", "therecord.media", "darkreading.com",
    "cisa.gov", "crt.sh", "hudsonrock.com", "otx.alienvault.com", "bazaar.abuse.ch",
    "urlhaus.abuse.ch", "threatfox.abuse.ch", "wikipedia.org", "reddit.com", "example.com",
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "icloud.com", "proton.me", "protonmail.com", "mail.ru", "yandex.ru",
    "pastebin.com", "ghostbin.com", "rentry.co", "mega.nz", "mediafire.com",
    "drive.google.com", "dropbox.com", "discord.gg", "discord.com",
}
FILE_EXTS = {
    ".lnk", ".hta", ".exe", ".dll", ".zip", ".rar", ".7z", ".pdf", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".csv", ".sql", ".js", ".ps1", ".bat",
    ".sh", ".py", ".apk", ".png", ".jpg", ".jpeg", ".gif", ".mp4", ".iso", ".bin",
    ".php", ".html", ".htm", ".vbs", ".msi", ".jar", ".scr",
}
NON_ACTOR_NAMES = {"group/apt name or unknown", "group/apt name", "unknown", "none", "n/a", "null", "undisclosed", "the hacker news", "bleepingcomputer", "therecord", "alienvault", "otx", "ransomlook", "dark reading"}
VALID_CYBER_TYPES = {"Threat/Planned Attack", "Data Leak", "Ransomware", "DDoS", "Defacement", "APT/Espionage", "Credentials/Stealer", "Vulnerability/Exploit"}
GENERIC_HASHTAGS = {"cyber", "cyberattack", "cybersecurity", "hack", "hacked", "hacking", "hacker", "leak", "leaks", "leaked", "breach", "databreach", "dump", "data", "database", "ddos", "ransomware", "malware", "phishing", "exploit", "cve", "osint", "cti", "news", "breaking", "urgent", "alert", "update", "soon", "target", "targets", "telecom", "telco", "gov", "government"}

def _clean_actor(actor: str) -> str:
    val = str(actor or "").strip()
    return "Unknown" if (not val or val.lower() in NON_ACTOR_NAMES or "group/apt" in val.lower()) else val[:80]

def _extract_hashtag_actor(text: str) -> str:
    for tag in re.findall(r"#([A-Za-z][A-Za-z0-9_+-]{2,30})\b", text or ""):
        low = tag.lower()
        if not low.startswith("op") and low not in GENERIC_HASHTAGS and low not in NON_ACTOR_NAMES:
            return tag
    return "Unknown"

def _is_benign_host(val: str) -> bool:
    v = val.lower().removeprefix("www.")
    if os.path.splitext(v)[1] in FILE_EXTS:
        return True
    return any(v == b or v.endswith("." + b) for b in BENIGN_DOMAINS)

def extract_regex_iocs(text: str) -> list[str]:
    found = []
    if not text:
        return found
    text = refang_text(text)
    found.extend(c.upper() for c in FIND_CVE_RE.findall(text))
    found.extend(h.lower() for h in FIND_HASH_RE.findall(text))
    found.extend(ip for ip in FIND_IPV4_RE.findall(text) if not ip.startswith(("0.", "127.", "10.", "192.168.", "255.")))
    found.extend(d.lower() for d in FIND_DOMAIN_RE.findall(text) if not _is_benign_host(d))
    return found[:25]

def filter_valid_iocs(raw_iocs: list) -> list[str]:
    clean, seen = [], set()
    for item in raw_iocs or []:
        val = refang_text(str(item or "")).strip().strip(".,;:\"'()[]<>")
        if not val or len(val) < 4 or val.lower() in ("unknown", "none", "n/a", "null"):
            continue
        valid = False
        if IPV4_RE.match(val):
            valid = all(0 <= int(p) <= 255 for p in val.split(".")) and not val.startswith(("0.", "127.", "255."))
        elif CVE_RE.match(val) or HASH_RE.match(val) or EMAIL_RE.match(val):
            valid = True
        elif val.startswith((H, S)) and "." in val and " " not in val:
            valid = not any(b in val.lower() for b in ("t.me/", "news.google.com", "twitter.com", "x.com"))
        elif DOMAIN_RE.match(val) and not _is_benign_host(val):
            valid = True
        if valid and val.lower() not in seen:
            seen.add(val.lower())
            clean.append(val)
    return clean[:30]

def _parse_json_response(text: str) -> dict:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip(), flags=re.IGNORECASE | re.DOTALL).strip()
    start, end = cleaned.find("{"), cleaned.rfind("}")
    if start != -1 and end > start:
        cleaned = cleaned[start : end + 1]
    return json.loads(re.sub(r",\s*([}\]])", r"\1", cleaned))

def _compute_severity(attack_type: str, prio: bool, is_primary: bool, is_sector: bool, custom_hit: str | None, iocs: list) -> str:
    if prio or custom_hit:
        return "Critical"
    if attack_type in ("Ransomware", "Data Leak", "Credentials/Stealer") and (is_primary or is_sector or iocs):
        return "Critical"
    if attack_type in ("APT/Espionage", "DDoS", "Defacement", "Threat/Planned Attack", "Vulnerability/Exploit"):
        return "High"
    return "Medium"

def index_document(doc: dict, doc_id: str | None = None) -> bool:
    doc.setdefault("@timestamp", datetime.now(timezone.utc).isoformat())
    url = f"{OPENSEARCH_URL}/{doc_id}" if doc_id else OPENSEARCH_URL
    try:
        r = (requests.put if doc_id else requests.post)(url, json=doc, timeout=15)
        return r.status_code in (200, 201)
    except Exception as e:
        print(f"[!] OpenSearch index error: {e}")
        return False

def extract_and_index(
    raw_text: str, source_type: str, source_name: str, source_url: str = "",
    force_analyze: bool = False, extra_iocs: list | None = None,
    skip_dedupe: bool = False, skip_ioc_dedupe: bool = False,
) -> dict | None:
    if not raw_text:
        return None
    custom_hit = match_custom_watchlist(raw_text)
    prio_early = matches_primary_target(raw_text)
    if len(raw_text.strip()) < (6 if (prio_early or custom_hit) else 15):
        return None
    pre_ok = matches_cyber_source(raw_text) if source_type in ("telegram", "darkweb", "dark_forum") else matches_scope_cyber(raw_text)
    if not force_analyze and not pre_ok and not detect_sector_entity(raw_text) and not custom_hit:
        return None

    try:
        resp = requests.post(
            OLLAMA_URL,
            json={"model": OLLAMA_MODEL, "prompt": build_ollama_prompt(raw_text), "stream": False, "keep_alive": "10m", "options": {"temperature": 0.0, "num_ctx": 4096, "num_predict": 420}},
            timeout=90,
        )
        resp.raise_for_status()
        parsed = _parse_json_response(resp.json()["response"])
    except Exception as e:
        print(f"[!] Ollama parsing failed ({source_name}): {e}")
        return None

    attack_type = str(parsed.get("attack_type") or "Other").strip()
    summary_en = str(parsed.get("summary_en") or "").strip()
    is_incident = bool(parsed.get("is_actual_cyber_incident"))
    norm_raw = normalize_text(raw_text)
    in_target = prio_early or bool(detect_sector_entity(raw_text)) or bool(custom_hit)

    if source_type in ("telegram", "darkweb", "dark_forum") and not NOISE_REGEX.search(norm_raw):
        if ATTACHED_LEAK_FILE_RE.search(raw_text) and in_target:
            is_incident = True
            attack_type = "Data Leak" if attack_type in ("Other", "Threat/Planned Attack") else attack_type
            summary_en = summary_en or f"Leaked data file posted on {source_name}: {raw_text.strip()[:200]}"
        elif (TEASER_OR_PANEL_REGEX.search(norm_raw) or (PRIORITY_EMOJI_TEASER_REGEX.search(raw_text) and (prio_early or custom_hit))) and in_target:
            is_incident = True
            attack_type = "Threat/Planned Attack" if attack_type == "Other" else attack_type
            summary_en = summary_en or f"Pre-attack warning detected on {source_name}: {raw_text.strip()[:160]}"
        elif not is_incident and (attack_type in VALID_CYBER_TYPES or bool(custom_hit)):
            is_incident = True
    if not is_incident:
        return None

    combined = raw_text + "\n" + summary_en
    custom_hit = custom_hit or match_custom_watchlist(combined)
    entity = detect_sector_entity(raw_text, allow_generic=True) or detect_sector_entity(summary_en, allow_generic=False)
    det_countries = detect_target_countries(combined)
    if not (bool(parsed.get("relevant_to_scope")) or det_countries or entity or custom_hit or prio_early):
        return None

    threat_actor = _clean_actor(parsed.get("threat_actor"))
    if threat_actor == "Unknown":
        threat_actor = _extract_hashtag_actor(raw_text)
    iocs = filter_valid_iocs((parsed.get("iocs") or []) + (extra_iocs or []) + extract_regex_iocs(raw_text))
    if source_type in ("osint_news", "telegram") and not custom_hit and attack_type == "Other" and threat_actor == "Unknown" and not iocs:
        return None

    is_primary = prio_early or bool(parsed.get("is_primary_target"))
    is_sector = bool(prio_early or entity)
    raw_countries = [str(c).strip().upper() for c in (parsed.get("target_countries") or []) if len(str(c).strip()) == 2]
    countries = list(dict.fromkeys(det_countries + raw_countries[:4]))
    cfg = load_targets()
    target_sector = cfg.get("sector_name", "Enterprise") if is_sector else str(parsed.get("target_sector") or "Unknown").strip()

    if not skip_dedupe:
        norm_fp = re.sub(r"[^a-z0-9\u0600-\u06ff]+", "", raw_text.lower())[:160]
        if len(norm_fp) >= 45 and not skip_ioc_dedupe and is_duplicate(f"repost:{norm_fp}"):
            return None
        if iocs and not skip_ioc_dedupe:
            week_bucket = datetime.now(timezone.utc).strftime("%Y-W%W")
            if is_duplicate(f"inc:{week_bucket}:{attack_type.lower()}:{sorted(iocs)[0].lower()}"):
                return None

    doc = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "source_type": source_type, "source_name": source_name, "source_url": source_url,
        "source_language": parsed.get("source_language", "unknown"),
        "is_primary_target": is_primary, "is_sector_hit": is_sector,
        "custom_watch_hit": custom_hit or "",
        "monitored_entity": entity or (cfg.get("organization_name") if is_primary else "None"),
        "priority_watchlist_hit": prio_early, "target_countries": countries or ["GLOBAL"],
        "threat_actor": threat_actor, "attack_type": attack_type, "target_sector": target_sector,
        "severity": _compute_severity(attack_type, prio_early, is_primary, is_sector, custom_hit, iocs),
        "summary_en": summary_en, "iocs": iocs, "raw_text": raw_text[:4000],
    }
    index_document(doc)
    return doc