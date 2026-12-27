import re as _re


def _safe_err(e) -> str:
    return _re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot<REDACTED>", str(e))
import asyncio, os, socket, time
from datetime import datetime, timedelta, timezone
import requests
from telethon import events
from collectors.telegram_listener import list_monitored_dialogs
from collectors.tor_collector import get_active_onion_targets
from core.apt_ttps import build_apt_profile_report, build_single_apt_dossier
from core.bot_panel import bot_edit_dm, bot_send_dm, bot_send_dm_file, send_dm_control_panel, send_dm_force_reply, send_group_launcher_card
from core.daily_digest import SOURCE_FRIENDLY, TZ_LABEL, TZ_OFFSET, build_digest_message
from core.enricher import OPENSEARCH_BASE, OPENSEARCH_INDEX
from core.ioc_exporter import build_ioc_export
from core.live_scanner import run_live_scan
from core.watchlist import add_watch_entry, format_watchlist, remove_watch_entry

H, S = "http" + "://", "https" + "://"
ES_BASE = f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}"
ALERT_GROUP_ID = int(os.getenv("ALERT_GROUP_ID", "0"))
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "").strip()
START_TS = time.time()

BOT_MENU_COMMANDS = [
    {"command": "menu", "description": "Open clickable Control Panel"},
    {"command": "status", "description": "Live health of OpenSearch, Ollama, Tor & sensors"},
    {"command": "brief", "description": "Instant 24h CTI Executive Briefing"},
    {"command": "scan", "description": "Live scan a domain, public IP, or CVE"},
    {"command": "search", "description": "Search OpenSearch alerts, actors & IOCs"},
    {"command": "alerts", "description": "Latest primary-scope attacks & leaks"},
    {"command": "sector", "description": "Latest sector attacks & leaks"},
    {"command": "primary_apt", "description": "Top active primary-scope APTs & TTPs (MITRE + MISP)"},
    {"command": "sector_apt", "description": "Top active sector APTs & TTPs (MITRE + MISP)"},
    {"command": "apt", "description": "MITRE/MISP kill-chain dossier for any APT, malware, or Txxxx"},
    {"command": "iocs", "description": "Export CSV & SIEM blocklist ZIP (7d)"},
    {"command": "watch", "description": "Show custom priority watchlist"},
    {"command": "watch_add", "description": "Add domain or keyword to watchlist"},
    {"command": "watch_del", "description": "Remove domain or keyword from watchlist"},
    {"command": "channels", "description": "List monitored channels & Tor sites"},
    {"command": "help", "description": "Show all commands"},
]

def sync_telegram_bot_menu():
    if not TG_BOT_TOKEN:
        return
    base = f"{S}api.telegram.org/bot{TG_BOT_TOKEN}"
    try:
        requests.post(f"{base}/deleteMyCommands", json={"scope": {"type": "all_group_chats"}}, timeout=8)
        requests.post(f"{base}/setMyCommands", json={"commands": BOT_MENU_COMMANDS, "scope": {"type": "all_private_chats"}}, timeout=10)
    except Exception:
        pass

def _fmt_time(iso_ts: str) -> str:
    try:
        dt = datetime.fromisoformat(str(iso_ts).replace("Z", "+00:00"))
        dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
        return (dt + timedelta(hours=TZ_OFFSET)).strftime(f"%d %b, %I:%M %p {TZ_LABEL}")
    except Exception:
        return str(iso_ts or "")[:16]

def _query_latest(field: str, limit: int) -> tuple[list[dict], int]:
    q = {"size": limit, "sort": [{"@timestamp": {"order": "desc"}}], "query": {"bool": {"filter": [{"term": {field: True}}], "must_not": [{"term": {"source_type.keyword": "hudson_rock"}}]}}}
    r = requests.post(f"{ES_BASE}/_search", json=q, timeout=10)
    r.raise_for_status()
    docs = [h.get("_source") or {} for h in (r.json().get("hits") or {}).get("hits") or []]
    return docs, 0

def _search_es(term: str, limit: int = 6) -> tuple[int, list[dict]]:
    safe = "".join(c for c in term.strip() if c not in '*?\\/"()[]{}^~:')
    fields = ["summary_en^2", "threat_actor^3", "monitored_entity^3", "iocs^3", "source_name", "raw_text"]
    body = {"size": limit, "sort": [{"@timestamp": {"order": "desc"}}], "query": {"bool": {"should": [{"term": {"iocs.keyword": term.strip()}}, {"query_string": {"query": f"*{safe}*", "fields": fields, "analyze_wildcard": True, "lenient": True}}], "minimum_should_match": 1}}}
    r = requests.post(f"{ES_BASE}/_search", json=body, timeout=10)
    r.raise_for_status()
    return (r.json().get("hits") or {}).get("total", {}).get("value", 0), [h.get("_source") or {} for h in (r.json().get("hits") or {}).get("hits") or []]

def _format_hits(title: str, docs: list[dict], total: int | None = None) -> str:
    if not docs:
        return f"{title}\n\nNo matching incidents found."
    lines = [f"{title} ({len(docs)} shown" + (f" of {total}" if total is not None else "") + ")"]
    for i, d in enumerate(docs, 1):
        dot = "\U0001F534" if d.get("severity") == "Critical" else "\U0001F7E0"
        ent = d.get("monitored_entity")
        target = ent if ent and ent != "None" else ",".join(d.get("target_countries") or ["GLOBAL"])
        src = SOURCE_FRIENDLY.get(str(d.get("source_type") or ""), str(d.get("source_type") or ""))
        iocs = f"\n   \U0001F517 IOCs: `{', '.join((d.get('iocs') or [])[:4])}`" if d.get("iocs") else ""
        lines.append(f"{dot} **{i}. {target}** — `{d.get('attack_type', 'Incident')}`\n   \U0001F552 {_fmt_time(d.get('@timestamp'))} | {src}\n   {' '.join(str(d.get('summary_en') or '').split())[:160]}{iocs}")
    return "\n\n".join(lines)[:3950]

def _check_status(ch: int, onions: int) -> str:
    hrs, rem = divmod(int(time.time() - START_TS), 3600)
    try:
        es = f"\U0001F7E2 Online (`{requests.get(f'{ES_BASE}/_count', timeout=5).json().get('count', 0):,}` docs)"
    except Exception:
        es = "\U0001F534 Down"
    try:
        ol = "\U0001F7E2 Online" if requests.get(H + "host.docker.internal:11434/api/tags", timeout=5).status_code == 200 else "\U0001F534 Error"
    except Exception:
        ol = "\U0001F534 Down"
    try:
        with socket.create_connection(("tor-proxy", 9050), timeout=3):
            tor = f"\U0001F7E2 Online (`{onions}` `.onion` sites)"
    except Exception:
        tor = "\U0001F534 Down"
    return f"\U0001F6E1\ufe0f **SYSTEM STATUS**\n\n\u2022 **Uptime:** `{hrs}h {rem // 60}m`\n\u2022 **OpenSearch:** {es}\n\u2022 **Ollama LLM:** {ol}\n\u2022 **Tor Proxy:** {tor}\n\u2022 **Telegram Sensors:** `{ch}` channels"

async def execute_dm_command(tg_client, user_id: int, cmd: str, arg: str) -> bool:
    try:
        if cmd in ("/start", "/menu"):
            return await asyncio.to_thread(send_dm_control_panel, user_id)
        if cmd in ("/help", "/commands"):
            return (await asyncio.to_thread(bot_send_dm, user_id, "\U0001F9ED **COMMANDS:** `/menu`, `/status`, `/brief`, `/alerts`, `/sector`, `/scan <target>`, `/search <term>`, `/iocs [days]`, `/watch`, `/watch_add <term>`, `/watch_del <term>`, `/channels`"))[0]
        if cmd == "/status":
            d = await list_monitored_dialogs(tg_client)
            return (await asyncio.to_thread(bot_send_dm, user_id, await asyncio.to_thread(_check_status, len(d), len(get_active_onion_targets()))))[0]
        if cmd == "/brief":
            d = await list_monitored_dialogs(tg_client)
            return (await asyncio.to_thread(bot_send_dm, user_id, await asyncio.to_thread(build_digest_message, len(d), len(get_active_onion_targets()))))[0]
        if cmd == "/primary_apt":
            return (await asyncio.to_thread(bot_send_dm, user_id, await asyncio.to_thread(build_apt_profile_report, "primary", 90)))[0]
        if cmd == "/sector_apt":
            return (await asyncio.to_thread(bot_send_dm, user_id, await asyncio.to_thread(build_apt_profile_report, "sector", 90)))[0]
        if cmd in ("/apt", "/mitre"):
            if not arg:
                return await asyncio.to_thread(send_dm_force_reply, user_id, "/apt")
            return (await asyncio.to_thread(bot_send_dm, user_id, await asyncio.to_thread(build_single_apt_dossier, arg)))[0]
        if cmd == "/alerts":
            docs, _ = await asyncio.to_thread(_query_latest, "is_primary_target", 5)
            return (await asyncio.to_thread(bot_send_dm, user_id, _format_hits("\U0001F6A8 **LATEST PRIMARY ALERTS**", docs)))[0]
        if cmd == "/sector":
            docs, _ = await asyncio.to_thread(_query_latest, "is_sector_hit", 5)
            return (await asyncio.to_thread(bot_send_dm, user_id, _format_hits("\U0001F4E1 **LATEST SECTOR ALERTS**", docs)))[0]
        if cmd == "/watch":
            return (await asyncio.to_thread(bot_send_dm, user_id, await asyncio.to_thread(format_watchlist)))[0]
        if cmd == "/watch_add":
            if not arg:
                return await asyncio.to_thread(send_dm_force_reply, user_id, "/watch_add")
            ok_w, msg = await asyncio.to_thread(add_watch_entry, arg)
            return (await asyncio.to_thread(bot_send_dm, user_id, ("\u2705 " if ok_w else "\u26a0\ufe0f ") + msg))[0]
        if cmd == "/watch_del":
            if not arg:
                return await asyncio.to_thread(send_dm_force_reply, user_id, "/watch_del")
            ok_w, msg = await asyncio.to_thread(remove_watch_entry, arg)
            return (await asyncio.to_thread(bot_send_dm, user_id, ("\U0001F5D1\ufe0f " if ok_w else "\u26a0\ufe0f ") + msg))[0]
        if cmd == "/scan":
            if not arg:
                return await asyncio.to_thread(send_dm_force_reply, user_id, "/scan")
            ok, mid = await asyncio.to_thread(bot_send_dm, user_id, f"\U0001F50E Scanning `{arg.split()[0]}`...")
            rep = await asyncio.to_thread(run_live_scan, arg)
            if not await asyncio.to_thread(bot_edit_dm, user_id, mid, rep):
                await asyncio.to_thread(bot_send_dm, user_id, rep)
            return ok
        if cmd == "/search":
            if not arg:
                return await asyncio.to_thread(send_dm_force_reply, user_id, "/search")
            tot, docs = await asyncio.to_thread(_search_es, arg, 6)
            return (await asyncio.to_thread(bot_send_dm, user_id, _format_hits(f"\U0001F50D **SEARCH:** `{arg}`", docs, tot)))[0]
        if cmd == "/iocs":
            days = int(arg) if arg.isdigit() and 1 <= int(arg) <= 90 else 7
            st = await asyncio.to_thread(build_ioc_export, days)
            if st["total_review_rows"] == 0:
                return (await asyncio.to_thread(bot_send_dm, user_id, f"No IOCs found in last {days} days."))[0]
            return await asyncio.to_thread(bot_send_dm_file, user_id, st["zip_path"], f"\U0001F4E6 **IOC Pack ({days}d):** `{st['ips']}` IPs | `{st['domains']}` domains | `{st['hashes']}` hashes")
        if cmd == "/channels":
            d = await list_monitored_dialogs(tg_client)
            return (await asyncio.to_thread(bot_send_dm, user_id, f"\U0001F4E1 **ACTIVE SENSORS:** `{len(d)}` Telegram channels | `{len(get_active_onion_targets())}` Tor `.onion` sites"))[0]
    except Exception as e:
        await asyncio.to_thread(bot_send_dm, user_id, f"\u26a0\ufe0f Error: `{str(e)[:180]}`")
    return True

def register_vault_commands(client):
    if not ALERT_GROUP_ID:
        return
    sync_telegram_bot_menu()
    @client.on(events.NewMessage(chats=[ALERT_GROUP_ID]))
    async def group_cmd_redirector(event):
        text = (event.raw_text or "").strip()
        if not text.startswith("/"):
            return
        p = text.split(maxsplit=1)
        cmd, arg = p[0].lower().split("@")[0], (p[1].strip() if len(p) > 1 else "")
        try:
            await event.delete()
        except Exception:
            pass
        if cmd == "/panel":
            await asyncio.to_thread(send_group_launcher_card, 1)
        elif int(event.sender_id or 0) > 0:
            await execute_dm_command(client, int(event.sender_id), cmd, arg)