import asyncio, json, socket, time
from datetime import datetime, timezone
import requests
from config.target_loader import load_targets
from core.db import get_state, is_duplicate, set_state
from core.enricher import index_document
from core.telegram_vault import dispatch_alert

S = "https" + "://"
RIPE_API = S + "stat.ripe.net/data"
UA = {"User-Agent": "cti-sentinel-bgp-monitor/1.0"}

def _ripe_get(endpoint: str, params: dict) -> dict | None:
    try:
        r = requests.get(f"{RIPE_API}/{endpoint}/data.json", params=params, headers=UA, timeout=25)
        return (r.json().get("data") or {}) if r.status_code == 200 else None
    except Exception as e:
        print(f"[-] RIPEstat {endpoint} error: {e}")
        return None

def _make_doc(entity: str, sev: str, atype: str, summary: str, iocs: list[str], url: str, raw: dict, is_primary: bool = True) -> dict:
    doc = {
        "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "ripestat_bgp", "source_name": "RIPEstat BGP/RPKI",
        "source_url": url, "source_language": "en", "is_primary_target": is_primary, "is_sector_hit": True,
        "custom_watch_hit": "", "monitored_entity": entity, "priority_watchlist_hit": is_primary,
        "target_countries": load_targets().get("primary_country_codes") or ["GLOBAL"],
        "threat_actor": "BGP / Routing Anomaly", "attack_type": atype, "target_sector": load_targets().get("sector_name", "Enterprise"),
        "severity": sev, "summary_en": summary, "iocs": iocs[:10], "raw_text": json.dumps(raw, ensure_ascii=False)[:3000],
    }
    index_document(doc)
    return doc

def _check_asns_sync() -> list[dict]:
    alerts, cfg = [], load_targets()
    hour_b = datetime.now(timezone.utc).strftime("%Y-%m-%d-%H")
    for item in (cfg.get("bgp_asns") or []):
        asn = int(item.get("asn") or 0)
        if asn <= 0 or (64496 <= asn <= 65535):
            continue  # Skip RFC documentation/private ASNs
        data = _ripe_get("routing-status", {"resource": f"AS{asn}"})
        if not data:
            continue
        pfx = int(((data.get("announced_space") or {}).get("v4") or {}).get("prefixes") or 0)
        vis = (data.get("visibility") or {}).get("v4") or {}
        vis_pct = round((int(vis.get("ris_peers_seeing") or 0) / max(int(vis.get("total_ris_peers") or 1), 1)) * 100.0, 1)
        prev_raw = get_state(f"bgp:asn:{asn}")
        set_state(f"bgp:asn:{asn}", json.dumps({"prefixes": pfx, "vis_pct": vis_pct}))
        if not prev_raw:
            continue
        prev = json.loads(prev_raw)
        drop = int(prev.get("prefixes") or 0) - pfx
        drop_pct = (drop / max(int(prev.get("prefixes") or 1), 1)) * 100.0
        if ((int(prev.get("prefixes") or 0) >= 5 and drop >= 3 and drop_pct >= 20.0) or (float(prev.get("vis_pct") or 100) >= 75 and vis_pct < 50)) and not is_duplicate(f"bgp_drop:{asn}:{hour_b}"):
            alerts.append(_make_doc(item.get("entity") or f"AS{asn}", "Critical", "BGP/Outage", f"BGP drop on AS{asn}: prefixes {prev.get('prefixes')} -> {pfx} (-{drop_pct:.1f}%), RIS visibility {vis_pct:.1f}%.", [f"AS{asn}"], f"{S}stat.ripe.net/app/launchpad/AS{asn}", {"asn": asn, "prev": prev, "cur": {"prefixes": pfx, "vis_pct": vis_pct}}))
        time.sleep(0.3)
    return alerts

def _check_prefixes_sync() -> list[dict]:
    alerts, cfg = [], load_targets()
    day_b, hour_b = datetime.now(timezone.utc).strftime("%Y-%m-%d"), datetime.now(timezone.utc).strftime("%Y-%m-%d-%H")
    for item in (cfg.get("bgp_prefixes") or []):
        pfx = str(item.get("prefix") or "").strip()
        exp = {int(a) for a in (item.get("expected_asns") or [])}
        if not pfx or pfx.startswith(("192.0.2.", "198.51.100.", "203.0.113.")):
            continue
        ov = _ripe_get("prefix-overview", {"resource": pfx})
        if not ov:
            continue
        origins = {int(a["asn"]) for a in (ov.get("asns") or []) if a.get("asn")}
        entity, is_p = str(item.get("entity") or pfx), bool(item.get("is_primary", True))
        if not ov.get("announced") and not is_duplicate(f"bgp_down:{pfx}:{hour_b}"):
            alerts.append(_make_doc(entity, "Critical", "BGP/Outage", f"BGP prefix withdrawal: {pfx} ({entity}) is not announced in global RIS tables.", [pfx], f"{S}stat.ripe.net/app/launchpad/{pfx}", ov, is_p))
            continue
        unexp = sorted(origins - exp) if exp else []
        if unexp and not is_duplicate(f"bgp_hijack:{pfx}:{'_'.join(map(str, unexp))}:{day_b}"):
            alerts.append(_make_doc(entity, "Critical", "BGP/Hijack", f"Unexpected origin ASN for {pfx} ({entity}): observed {[f'AS{a}' for a in unexp]} vs expected {[f'AS{a}' for a in sorted(exp)]}.", [pfx] + [f"AS{a}" for a in unexp], f"{S}stat.ripe.net/app/launchpad/{pfx}", ov, is_p))
        for o_asn in sorted(origins):
            rp = _ripe_get("rpki-validation", {"resource": str(o_asn), "prefix": pfx}) or {}
            st = str(rp.get("status") or "unknown").lower()
            if st in ("invalid", "invalid_asn", "invalid_length") and not is_duplicate(f"bgp_rpki:{pfx}:{o_asn}:{st}:{day_b}"):
                alerts.append(_make_doc(entity, "Critical", "BGP/RPKI-Invalid", f"RPKI INVALID ({st}) for {pfx} originated by AS{o_asn} ({entity}).", [pfx, f"AS{o_asn}"], f"{S}stat.ripe.net/app/launchpad/{pfx}", rp, is_p))
            time.sleep(0.25)
    return alerts

def _check_domains_sync() -> list[dict]:
    alerts, cfg = [], load_targets()
    for item in (cfg.get("bgp_domains") or []):
        dom = str(item.get("domain") or "").strip().lower()
        if not dom or dom.endswith("example-corp.com"):
            continue
        try:
            ip = socket.gethostbyname(dom)
        except Exception:
            continue
        ni = _ripe_get("network-info", {"resource": ip}) or {}
        cur = {"ip": ip, "prefix": str(ni.get("prefix") or ""), "asns": sorted(str(a) for a in (ni.get("asns") or []))}
        prev_raw = get_state(f"bgp:dom:{dom}")
        set_state(f"bgp:dom:{dom}", json.dumps(cur))
        if prev_raw:
            prev = json.loads(prev_raw)
            if (prev.get("asns") != cur["asns"] or prev.get("prefix") != cur["prefix"]) and not is_duplicate(f"bgp_dom:{dom}:{cur['prefix']}:{'_'.join(cur['asns'])}"):
                alerts.append(_make_doc(str(item.get("entity") or dom), "High", "BGP/Route-Change", f"ASN/Prefix shift for {dom}: {prev.get('prefix')}/{prev.get('asns')} -> {cur['prefix']}/{cur['asns']}.", [dom, ip, cur["prefix"]], f"{S}stat.ripe.net/app/launchpad/{ip}", {"prev": prev, "cur": cur}, bool(item.get("is_primary", True))))
    return alerts

async def poll_bgp_monitor(client):
    for fn in (_check_asns_sync, _check_prefixes_sync, _check_domains_sync):
        for doc in await asyncio.to_thread(fn):
            await dispatch_alert(client, doc, topic_key="news")