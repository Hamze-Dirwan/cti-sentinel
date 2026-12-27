import json, os, re, threading, time
import requests
from config.target_loader import load_targets
from core.enricher import OPENSEARCH_BASE, OPENSEARCH_INDEX

ES_BASE = f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}"
MISP_GALAXY_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
MITRE_STIX_URLS = [
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json",
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/ics-attack/ics-attack.json",
]
CACHE_PATH = os.path.join(os.getenv("DATA_DIR", "/data"), "mitre_attack_cache.json")
CACHE_TTL_SEC = 7 * 86400
MITRE_ID_RE = re.compile(r"\bT[01]\d{3}(?:\.\d{3})?\b", re.IGNORECASE)
TARGET_VERB_RE = re.compile(r"\b(?:target\w*|victim\w*|attack\w*|espionage|spy\w*|compromis\w*|against)\b", re.IGNORECASE)
TACTIC_ORDER = [
    "initial-access", "execution", "persistence", "privilege-escalation",
    "defense-evasion", "credential-access", "lateral-movement", "discovery",
    "collection", "command-and-control", "exfiltration", "impact",
    "network-effects", "remote-service-effects", "impair-process-control",
]
SKIP_ACTORS = {
    "unknown", "none", "n/a", "undisclosed", "infostealer logs", "unknown (phishing)",
    "unknown (phishing infra)", "unknown (ddos / bgp / outage)",
    "active exploitation (kev)", "bgp / routing anomaly", "malware distribution",
}
_lock = threading.Lock()
_mem_cache: dict | None = None


def _clean_desc(text: str, limit: int = 190) -> str:
    s = re.sub(r"\(Citation:[^)]+\)", "", str(text or ""))
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = " ".join(s.split())
    return (s[:limit].rsplit(" ", 1)[0].rstrip(".,;:") + "...") if len(s) > limit else s


def _compile_scope_rx(terms: list[str]) -> re.Pattern | None:
    pats = [rf"\b{re.escape(str(t).strip())}\b" for t in (terms or []) if len(str(t or "").strip()) >= 3]
    return re.compile("|".join(pats), re.IGNORECASE) if pats else None


def _select_balanced_ttps(by_tactic: dict[str, list[str]], limit: int = 8) -> list[str]:
    picked, seen = [], set()
    ordered = [t for t in TACTIC_ORDER if t in by_tactic] + [t for t in by_tactic if t not in TACTIC_ORDER]
    for depth in range(3):
        for tac in ordered:
            items = by_tactic.get(tac) or []
            if depth < len(items) and items[depth] not in seen:
                seen.add(items[depth])
                picked.append(items[depth])
                if len(picked) >= limit:
                    return picked
    return picked


def _download_and_build_index() -> dict:
    objs = []
    for url in MITRE_STIX_URLS:
        try:
            r = requests.get(url, timeout=90)
            r.raise_for_status()
            objs.extend((r.json() or {}).get("objects") or [])
        except Exception as e:
            print(f"[-] STIX bundle warning ({url}): {e}")
    if not objs:
        raise RuntimeError("All MITRE STIX bundle fetches failed")

    techniques, tech_meta, entities, campaigns = {}, {}, {}, {}
    for o in objs:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        otype = o.get("type")
        ref = next((x for x in (o.get("external_references") or []) if x.get("source_name") == "mitre-attack" and x.get("external_id")), None)
        ext, murl = (ref.get("external_id", "").upper(), ref.get("url", "")) if ref else ("", "")
        if otype == "attack-pattern" and ext:
            name = str(o.get("name") or "").strip()
            phases = [p.get("phase_name", "") for p in (o.get("kill_chain_phases") or []) if p.get("phase_name")]
            primary_tac = next((t for t in TACTIC_ORDER if t in phases), phases[0] if phases else "other")
            techniques[o["id"]] = (ext, name, primary_tac)
            tech_meta[ext] = {"name": name, "tactics": phases[:3], "url": murl, "desc": _clean_desc(o.get("description") or "", 260)}
        elif otype in ("intrusion-set", "malware") and ext:
            name = str(o.get("name") or "").strip()
            raw_al = o.get("aliases") or o.get("x_mitre_aliases") or []
            aliases = [str(a).strip() for a in raw_al if str(a).strip() and str(a).strip().lower() != name.lower()]
            full_desc = str(o.get("description") or "")
            entities[o["id"]] = {
                "kind": otype, "name": name, "gid": ext, "url": murl, "aliases": aliases[:6],
                "desc": _clean_desc(full_desc), "context": [full_desc], "by_tactic": {}, "all_ttps": set(), "software": set(),
            }
        elif otype == "campaign":
            campaigns[o["id"]] = {"desc": str(o.get("description") or ""), "ttps": []}

    camp_to_groups: dict[str, list[str]] = {}
    for o in objs:
        if o.get("type") != "relationship" or o.get("revoked"):
            continue
        rtype, src, tgt = o.get("relationship_type"), o.get("source_ref", ""), o.get("target_ref", "")
        rdesc = str(o.get("description") or "")
        if rtype == "attributed-to" and src in campaigns and tgt in entities:
            camp_to_groups.setdefault(src, []).append(tgt)
            entities[tgt]["context"].append(campaigns[src]["desc"])
            if rdesc:
                entities[tgt]["context"].append(rdesc)
        elif rtype == "uses":
            if src in entities and tgt in techniques:
                tid, tname, tac = techniques[tgt]
                entry = f"{tid} {tname}"
                entities[src]["all_ttps"].add(entry)
                entities[src]["by_tactic"].setdefault(tac, set()).add(entry)
                if rdesc:
                    entities[src]["context"].append(rdesc)
            elif src in entities and tgt in entities and entities[src]["kind"] == "intrusion-set" and entities[tgt]["kind"] == "malware":
                entities[src]["software"].add(entities[tgt]["name"])
                if rdesc:
                    entities[src]["context"].append(rdesc)
            elif src in campaigns and tgt in techniques:
                campaigns[src]["ttps"].append(techniques[tgt])

    for cid, gids in camp_to_groups.items():
        for tid, tname, tac in campaigns[cid]["ttps"]:
            entry = f"{tid} {tname}"
            for gid in gids:
                entities[gid]["all_ttps"].add(entry)
                entities[gid]["by_tactic"].setdefault(tac, set()).add(entry)

    cfg = load_targets()
    primary_rx = _compile_scope_rx((cfg.get("apt_primary_terms") or []) + (cfg.get("primary_keywords") or []))
    sector_rx = _compile_scope_rx([cfg.get("sector_name") or ""] + (cfg.get("sector_keywords") or []))
    region_rx = _compile_scope_rx(cfg.get("apt_region_terms") or [])

    alias_map, primary_apts, sector_apts = {}, [], []
    seen_p, seen_s = set(), set()
    for e in entities.values():
        if not e["all_ttps"]:
            continue
        bt = {tac: sorted(vals, key=lambda x: (0 if x.startswith("T1") else 1, x))[:6] for tac, vals in e["by_tactic"].items()}
        rec = {
            "kind": e["kind"], "name": e["name"], "gid": e["gid"], "url": e["url"],
            "aliases": e["aliases"], "desc": e["desc"], "software": sorted(e["software"])[:8],
            "ttp_count": len(e["all_ttps"]), "ttps": _select_balanced_ttps(bt, 8), "by_tactic": bt,
        }
        for key in ([e["name"]] + e["aliases"] + ([e["gid"]] if e["gid"] else [])):
            k = key.strip().lower()
            if len(k) >= 3 and (k not in alias_map or e["kind"] == "intrusion-set"):
                alias_map[k] = rec
        if e["kind"] == "intrusion-set":
            ctx = "\n".join(e["context"])
            if primary_rx and primary_rx.search(ctx) and e["name"] not in seen_p:
                seen_p.add(e["name"])
                primary_apts.append(rec)
            if sector_rx and sector_rx.search(ctx) and (not region_rx or region_rx.search(ctx)) and e["name"] not in seen_s:
                seen_s.add(e["name"])
                sector_apts.append(rec)

    try:
        mg = requests.get(MISP_GALAXY_URL, timeout=60)
        if mg.status_code == 200:
            for v in (mg.json().get("values") or []):
                name = str(v.get("value") or "").strip()
                if not name:
                    continue
                meta, desc = v.get("meta") or {}, str(v.get("description") or "")
                syns = [str(s).strip() for s in (meta.get("synonyms") or []) if str(s).strip() and str(s).strip().lower() != name.lower()]
                victims_blob = " ".join(str(c) for c in (meta.get("cfr-suspected-victims") or []))
                cats_blob = " ".join(str(c) for c in (meta.get("cfr-target-category") or []))
                mitre_rec = next((alias_map[c.lower()] for c in ([name] + syns) if c.lower() in alias_map), None)
                rec = mitre_rec or {
                    "kind": "misp-galaxy", "name": name, "gid": "MISP", "url": (meta.get("refs") or [""])[0],
                    "aliases": syns[:6], "desc": _clean_desc(desc), "software": [],
                    "ttp_count": 0, "ttps": [], "by_tactic": {},
                }
                for cand in ([name] + syns):
                    k = cand.strip().lower()
                    if len(k) >= 3 and k not in alias_map:
                        alias_map[k] = rec
                if primary_rx and (primary_rx.search(victims_blob) or (primary_rx.search(desc) and TARGET_VERB_RE.search(desc))) and rec["name"] not in seen_p:
                    seen_p.add(rec["name"])
                    primary_apts.append(rec)
                if sector_rx and (sector_rx.search(cats_blob) or sector_rx.search(desc)) and (not region_rx or region_rx.search(victims_blob) or region_rx.search(desc)) and rec["name"] not in seen_s:
                    seen_s.add(rec["name"])
                    sector_apts.append(rec)
    except Exception as e:
        print(f"[-] MISP Galaxy fetch warning: {e}")

    primary_apts.sort(key=lambda x: (1 if x["ttp_count"] > 0 else 0, x["ttp_count"]), reverse=True)
    sector_apts.sort(key=lambda x: (1 if x["ttp_count"] > 0 else 0, x["ttp_count"]), reverse=True)
    index = {
        "schema_v": 6, "updated_at": int(time.time()), "aliases": alias_map,
        "techniques": tech_meta, "primary_apts": primary_apts[:15], "sector_apts": sector_apts[:15],
    }
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    with open(CACHE_PATH, "w", encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False)
    print(f"[*] MITRE STIX + MISP Galaxy cached: {len(alias_map)} aliases, {len(primary_apts)} primary APTs, {len(sector_apts)} sector APTs.")
    return index


def _get_mitre_index() -> dict:
    global _mem_cache
    with _lock:
        now = int(time.time())
        if _mem_cache and _mem_cache.get("schema_v") == 6 and (now - int(_mem_cache.get("updated_at") or 0)) < CACHE_TTL_SEC:
            return _mem_cache
        if os.path.isfile(CACHE_PATH):
            try:
                with open(CACHE_PATH, "r", encoding="utf-8") as f:
                    disk = json.load(f)
                if disk.get("schema_v") == 6 and (now - int(disk.get("updated_at") or 0)) < CACHE_TTL_SEC and disk.get("aliases"):
                    _mem_cache = disk
                    return _mem_cache
            except Exception:
                pass
        try:
            _mem_cache = _download_and_build_index()
            return _mem_cache
        except Exception as e:
            print(f"[-] Live MITRE/MISP fetch failed: {e}")
            return _mem_cache or {"aliases": {}, "techniques": {}, "primary_apts": [], "sector_apts": []}


def lookup_mitre_group(actor: str) -> dict | None:
    if not actor or actor.strip().lower() in SKIP_ACTORS:
        return None
    aliases = _get_mitre_index().get("aliases") or {}
    alow = actor.strip().lower()
    if alow in aliases:
        return aliases[alow]
    for k, rec in aliases.items():
        if len(k) >= 4 and (k in alow or alow in k):
            return rec
    return None


def get_apt_ttps_line(doc: dict) -> str:
    idx = _get_mitre_index()
    techs = idx.get("techniques") or {}
    actor = str(doc.get("threat_actor") or "").strip()
    atype = str(doc.get("attack_type") or "").strip()
    blob = f"{actor} {doc.get('summary_en', '')} {doc.get('raw_text', '')[:1500]}"

    explicit = [f"{tid} ({techs[tid]['name']})" if tid in techs else tid for tid in dict.fromkeys(m.upper() for m in MITRE_ID_RE.findall(blob))]
    matched = lookup_mitre_group(actor)
    if not matched and atype == "APT/Espionage":
        blow = blob.lower()
        for k, rec in (idx.get("aliases") or {}).items():
            if rec.get("kind") == "intrusion-set" and len(k) >= 5 and re.search(rf"\b{re.escape(k)}\b", blow):
                matched = rec
                break
    if not (matched and matched.get("ttps")) and not explicit:
        return ""
    parts = []
    if explicit:
        parts.append("Observed: " + ", ".join(explicit[:5]))
    if matched and matched.get("ttps"):
        gid = f" ({matched['gid']})" if matched.get("gid") else ""
        parts.append(f"MITRE {matched['name']}{gid} [{matched['ttp_count']} TTPs]: " + " | ".join(matched["ttps"][:6]))
    return "\n**MITRE ATT&CK TTPs:** " + " ; ".join(parts)


def build_apt_profile_report(scope: str = "primary", days: int = 90) -> str:
    idx = _get_mitre_index()
    cfg = load_targets()
    field = "is_primary_target" if scope == "primary" else "is_sector_hit"
    label = cfg.get("organization_name", "PRIMARY") if scope == "primary" else cfg.get("sector_name", "SECTOR")
    icon = "\U0001F3AF" if scope == "primary" else "\U0001F4E1"
    title = f"{icon} **{str(label).upper()} THREAT ACTORS & APT PROFILE**"
    q = {
        "size": 0,
        "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": f"now-{days}d"}}}, {"term": {field: True}}], "must_not": [{"term": {"source_type.keyword": "hudson_rock"}}]}},
        "aggs": {"actors": {"terms": {"field": "threat_actor.keyword", "size": 30}, "aggs": {"types": {"terms": {"field": "attack_type.keyword", "size": 3}}}}},
    }
    merged = {}
    try:
        r = requests.post(f"{ES_BASE}/_search", json=q, timeout=12)
        r.raise_for_status()
        for b in (r.json().get("aggregations", {}).get("actors", {}).get("buckets") or []):
            raw_name = str(b.get("key") or "").strip()
            if not raw_name or raw_name.lower() in SKIP_ACTORS:
                continue
            norm_k = re.sub(r"[^a-z0-9]+", "", raw_name.lower())
            if not norm_k:
                continue
            merged.setdefault(norm_k, {"name": raw_name, "count": 0, "types": []})
            merged[norm_k]["count"] += int(b.get("doc_count") or 0)
            for t in (b.get("types", {}).get("buckets") or []):
                if t["key"] not in merged[norm_k]["types"]:
                    merged[norm_k]["types"].append(t["key"])
    except Exception as e:
        return f"{title}\n\nOpenSearch error: `{str(e)[:120]}`"

    top_obs = sorted(merged.values(), key=lambda x: x["count"], reverse=True)[:5]
    blocks = [f"{title} (`Last {days}d` | Live MITRE STIX 2.1 + MISP Galaxy)"]
    obs_lines = ["**1. Observed in Your Live Feed:**"]
    if not top_obs:
        obs_lines.append("• No named actors logged in your feed yet.")
    for item in top_obs:
        mitre = lookup_mitre_group(item["name"])
        atypes = ", ".join(item["types"][:3]) or "Incident"
        if mitre and mitre.get("ttps"):
            ttp_str = " | ".join(mitre["ttps"][:4])
            obs_lines.append(f"• **{item['name']}** (`{mitre['gid']}`) — `{item['count']}` hit(s) (`{atypes}`)\n  Key TTPs ({mitre['ttp_count']}): `{ttp_str}`")
        else:
            obs_lines.append(f"• **{item['name']}** — `{item['count']}` hit(s) (`{atypes}`) *(not yet in MITRE)*")
    blocks.append("\n".join(obs_lines))

    mitre_list = idx.get("primary_apts" if scope == "primary" else "sector_apts") or []
    if mitre_list:
        m_lines = [f"**2. Known MITRE / MISP APTs Targeting This Scope ({len(mitre_list)} found):**"]
        for g in mitre_list[:5]:
            al = f" (aka {', '.join(g['aliases'][:3])})" if g.get("aliases") else ""
            ttp_str = " | ".join((g.get("ttps") or [])[:4])
            ttp_ln = f"\n  Key TTPs ({g['ttp_count']}): `{ttp_str}`" if ttp_str else ""
            m_lines.append(f"• **{g['name']}** `{g['gid']}`{al}\n  {g['desc']}{ttp_ln}")
        m_lines.append("\nTip: Run `/apt <group_name>` (e.g. `/apt APT29`) for the full kill-chain TTP breakdown.")
        blocks.append("\n".join(m_lines))

    out = ""
    for blk in blocks:
        if len(out) + len(blk) + 2 <= 3950:
            out = f"{out}\n\n{blk}" if out else blk
    return out


def build_single_apt_dossier(query: str) -> str:
    q = str(query or "").strip()
    if not q:
        return "Usage: `/apt <group | malware | Txxxx>`\nExamples: `/apt APT29`, `/apt LockBit`, `/apt T1566.001`"
    idx = _get_mitre_index()
    if MITRE_ID_RE.fullmatch(q):
        tid = q.upper()
        meta = (idx.get("techniques") or {}).get(tid)
        if not meta:
            return f"Technique `{tid}` not found in live MITRE ATT&CK STIX cache."
        tacs = ", ".join(meta.get("tactics") or ["N/A"])
        return f"\U0001F52C **MITRE TECHNIQUE:** `{tid}` — **{meta['name']}**\n**Tactics:** `{tacs}`\n**Description:** {meta['desc']}\n**Ref:** {meta.get('url') or 'N/A'}"

    rec = lookup_mitre_group(q)
    if not rec:
        return f"No MITRE ATT&CK or MISP Galaxy actor matched `{q}`. Try an official alias or technique ID (e.g. `/apt APT29`, `/apt T1566.001`)."

    es_cnt = 0
    try:
        r = requests.post(
            f"{ES_BASE}/_count",
            json={"query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-90d"}}}], "should": [{"match_phrase": {"threat_actor": rec["name"]}}, {"match_phrase": {"raw_text": rec["name"]}}], "minimum_should_match": 1}}},
            timeout=6,
        )
        if r.status_code == 200:
            es_cnt = int(r.json().get("count") or 0)
    except Exception:
        pass

    lines = [f"\U0001F575\ufe0f **MITRE / MISP DOSSIER:** **{rec['name']}** (`{rec['gid']}` | `{rec['kind']}`)"]
    if rec.get("aliases"):
        lines.append(f"**Aliases:** {', '.join(rec['aliases'][:6])}")
    lines.append(f"**Local OpenSearch Hits (90d):** `{es_cnt}`")
    if rec.get("desc"):
        lines.append(f"**Profile:** {rec['desc']}")
    if rec.get("software"):
        sw_str = ", ".join(rec["software"][:8])
        lines.append(f"**Known Malware/Tools:** `{sw_str}`")
    if rec.get("by_tactic"):
        lines.append(f"\n**Kill-Chain TTPs ({rec['ttp_count']} total):**")
        for tac in TACTIC_ORDER:
            if tac in rec["by_tactic"]:
                lbl = tac.replace("-", " ").title()
                tlist = " | ".join(rec["by_tactic"][tac][:3])
                lines.append(f"• **{lbl}:** `{tlist}`")
    if rec.get("url"):
        lines.append(f"\n**Ref:** {rec['url']}")
    return "\n".join(lines)[:3950]