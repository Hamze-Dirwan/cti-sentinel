import asyncio, csv, os, re, zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
import requests
from telethon.errors import FloodWaitError

from config.target_loader import load_targets
from core.enricher import BENIGN_DOMAINS, CVE_RE, DOMAIN_RE, HASH_RE, IPV4_RE, OPENSEARCH_BASE, OPENSEARCH_INDEX
from core.telegram_vault import ALERT_GROUP_ID, _topic_id

ES_BASE = f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}"
DATA_DIR = os.getenv("DATA_DIR", "/data")
EXPORT_ROOT = os.path.join(DATA_DIR, "exports")
LATEST_DIR = os.path.join(EXPORT_ROOT, "latest")
TZ_OFFSET = int(os.getenv("TIMEZONE_OFFSET_HOURS", "0"))

HIGH_CONF_ATTACKER_SOURCES = {"crtsh", "urlscan", "openphish", "feodo_tracker", "urlhaus", "malwarebazaar", "threatfox", "otx", "cisa_kev"}
VICTIM_ONLY_SOURCES = {"hudson_rock", "ransomware_live", "ransomware_press"}
SHARED_INFRA = {
    "cloudflare.com", "pages.dev", "workers.dev", "amazonaws.com", "cloudfront.net",
    "azurewebsites.net", "googleusercontent.com", "firebaseapp.com", "web.app",
    "github.io", "gitlab.io", "netlify.app", "vercel.app", "herokuapp.com",
    "blogspot.com", "wordpress.com", "wixsite.com", "bit.ly", "drive.google.com", "dropbox.com",
}

def _is_protected_domain(host: str) -> bool:
    cfg = load_targets()
    h = host.lower().strip().lstrip("*.")
    for tld in (cfg.get("protected_tlds") or []):
        if h.endswith(str(tld).lower()):
            return True
    protected = (
        set(str(d).lower() for d in (cfg.get("official_domains_allowlist") or []))
        | set(str(d).lower() for d in (cfg.get("primary_domains") or []))
        | {str(x.get("domain") or "").lower() for x in (cfg.get("infostealer_watch_domains") or []) if isinstance(x, dict)}
        | set(BENIGN_DOMAINS) | SHARED_INFRA
    )
    return any(h == p or h.endswith("." + p) for p in protected if p)

def _classify_ioc(raw_val: str) -> tuple[str, str]:
    v = str(raw_val or "").strip()
    if not v:
        return "other", ""
    if CVE_RE.match(v):
        return "cve", v.upper()
    if IPV4_RE.match(v):
        return "ip", v
    if HASH_RE.match(v):
        return "hash", v.lower()
    if v.lower().startswith(("http://", "https://")):
        host = (urlparse(v).hostname or "").lower().strip(".")
        if host and IPV4_RE.match(host):
            return "ip", host
        return ("domain", host) if (host and DOMAIN_RE.match(host)) else ("url", v)
    low = v.lower().lstrip("*.").strip(".")
    return ("domain", low) if DOMAIN_RE.match(low) else ("other", v)

def _clean_cdb(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", str(text or "unknown")).strip("_")[:64] or "cti"

def build_ioc_export(days: int = 7) -> dict:
    os.makedirs(LATEST_DIR, exist_ok=True)
    date_tag = (datetime.now(timezone.utc) + timedelta(hours=TZ_OFFSET)).strftime("%Y-%m-%d")
    query = {
        "size": 1000,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{days}d"}}}, {"exists": {"field": "iocs"}}]}},
    }
    r = requests.post(f"{ES_BASE}/_search", json=query, timeout=20)
    r.raise_for_status()
    hits = (r.json().get("hits") or {}).get("hits") or []

    rows, seen = [], set()
    block_ips, block_domains, block_hashes, watch_cves = {}, {}, {}, {}
    excluded_victims = 0

    for h in hits:
        src = h.get("_source") or {}
        is_p, is_s = bool(src.get("is_primary_target")), bool(src.get("is_sector_hit"))
        stype = str(src.get("source_type") or "unknown").lower()
        if not (is_p or is_s or stype in HIGH_CONF_ATTACKER_SOURCES):
            continue
        scope = "+".join(([("PRIMARY")] if is_p else []) + ([("SECTOR")] if is_s else [])) or "GENERAL"
        sev, actor = str(src.get("severity") or "Medium"), str(src.get("threat_actor") or "Unknown")
        atype, ent = str(src.get("attack_type") or "Other"), str(src.get("monitored_entity") or "None")
        summary = " ".join(str(src.get("summary_en") or "").split())[:240]
        cdb_meta = _clean_cdb(f"{stype}_{sev}_{atype}")

        for raw_ioc in (src.get("iocs") or []):
            ioc_type, norm = _classify_ioc(raw_ioc)
            if not norm or ioc_type == "other":
                continue
            if stype in VICTIM_ONLY_SOURCES:
                rec = "VICTIM_CONTEXT_DO_NOT_BLOCK"
                excluded_victims += 1
            elif ioc_type == "cve":
                rec = "PATCH_OR_DETECT"
                watch_cves.setdefault(norm, f"{norm} | {sev} | {summary[:120]}")
            elif ioc_type == "domain" and _is_protected_domain(norm):
                rec = "PROTECTED_DOMAIN_DO_NOT_BLOCK"
                excluded_victims += 1
            elif stype in HIGH_CONF_ATTACKER_SOURCES:
                rec = "BLOCK_CANDIDATE"
                if ioc_type == "ip":
                    block_ips.setdefault(norm, cdb_meta)
                elif ioc_type == "domain":
                    block_domains.setdefault(norm, cdb_meta)
                elif ioc_type == "hash":
                    block_hashes.setdefault(norm, cdb_meta)
            else:
                rec = "REVIEW_BEFORE_BLOCK"
            if (ioc_type, norm, rec) in seen:
                continue
            seen.add((ioc_type, norm, rec))
            rows.append({
                "ioc": norm, "ioc_type": ioc_type, "recommendation": rec, "scope": scope, "severity": sev,
                "source_type": stype, "threat_actor": actor, "attack_type": atype,
                "countries": ",".join(src.get("target_countries") or []), "monitored_entity": ent,
                "seen_utc": str(src.get("@timestamp") or "")[:19], "summary": summary,
            })

    files_written = []
    csv_path = os.path.join(LATEST_DIR, "review_all_iocs.csv")
    fields = ["ioc", "ioc_type", "recommendation", "scope", "severity", "source_type", "threat_actor", "attack_type", "countries", "monitored_entity", "seen_utc", "summary"]
    with open(csv_path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    files_written.append(csv_path)

    for name, lines in [
        ("blocklist_ips.txt", sorted(block_ips)), ("blocklist_domains.txt", sorted(block_domains)),
        ("blocklist_hashes.txt", sorted(block_hashes)), ("watch_cves.txt", sorted(watch_cves.values())),
        ("siem_cdb_ips.txt", [f"{k}:{v}" for k, v in sorted(block_ips.items())]),
        ("siem_cdb_domains.txt", [f"{k}:{v}" for k, v in sorted(block_domains.items())]),
        ("siem_cdb_hashes.txt", [f"{k}:{v}" for k, v in sorted(block_hashes.items())]),
    ]:
        p = os.path.join(LATEST_DIR, name)
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            if lines:
                f.write("\n".join(lines) + "\n")
        files_written.append(p)

    zip_path = os.path.join(EXPORT_ROOT, f"cti_iocs_{date_tag}.zip")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fp in files_written:
            zf.write(fp, arcname=os.path.basename(fp))
    return {"zip_path": zip_path, "date_tag": date_tag, "days": days, "total_review_rows": len(rows), "ips": len(block_ips), "domains": len(block_domains), "hashes": len(block_hashes), "cves": len(watch_cves), "excluded_victims": excluded_victims}

async def send_daily_ioc_bundle(client, days: int = 7) -> dict:
    stats = await asyncio.to_thread(build_ioc_export, days)
    if not ALERT_GROUP_ID or stats["total_review_rows"] == 0:
        return stats
    caption = (
        f"\U0001F4E6 **DAILY IOC & SIEM BLOCKLIST PACK** (`{stats['date_tag']}` | Last {days}d)\n"
        f"\u2022 Blocklist Candidates: `{stats['ips']}` IPs | `{stats['domains']}` domains | `{stats['hashes']}` hashes | `{stats['cves']}` CVEs\n"
        f"\u2022 Review CSV: `{stats['total_review_rows']}` rows (`{stats['excluded_victims']}` victim/official domains excluded)"
    )[:1000]
    try:
        await client.send_file(ALERT_GROUP_ID, stats["zip_path"], caption=caption, reply_to=_topic_id("iocs") or _topic_id("general"), force_document=True)
    except FloodWaitError as e:
        await asyncio.sleep(e.seconds + 2)
    except Exception as e:
        print(f"[!] IOC bundle upload error: {e}")
    return stats