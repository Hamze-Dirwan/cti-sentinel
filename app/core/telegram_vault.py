import asyncio, os
from telethon import functions
from telethon.errors import FloodWaitError
from core.apt_ttps import get_apt_ttps_line
from core.brief_generator import generate_incident_brief

ALERT_GROUP_ID = int(os.getenv("ALERT_GROUP_ID", "0"))
TOPIC_PRIMARY = int(os.getenv("TOPIC_PRIMARY", "0"))
TOPIC_SECTOR = int(os.getenv("TOPIC_SECTOR", "0"))
TOPICS = {
    "leaks": int(os.getenv("TOPIC_LEAKS", "0")), "ransomware": int(os.getenv("TOPIC_RANSOMWARE", "0")),
    "news": int(os.getenv("TOPIC_NEWS", "0")), "iocs": int(os.getenv("TOPIC_IOCS", "0")),
    "primary": TOPIC_PRIMARY, "sector": TOPIC_SECTOR, "general": int(os.getenv("TOPIC_GENERAL", "1")),
}

def _topic_id(key: str) -> int | None:
    if key == "general":
        return None
    tid = TOPICS.get(key, 0)
    return tid if tid > 0 else None

def _primary_dest_topic(fallback: str) -> int | None:
    return TOPIC_PRIMARY if TOPIC_PRIMARY > 0 else _topic_id(fallback)

async def send_system_alert(client, text: str):
    if not ALERT_GROUP_ID:
        return
    try:
        await client.send_message(ALERT_GROUP_ID, text[:4000], reply_to=_topic_id("general"), link_preview=False)
    except FloodWaitError as e:
        await asyncio.sleep(e.seconds + 2)
    except Exception as e:
        print(f"[!] System alert error: {e}")

def _format_alert_card(doc: dict, banner: str) -> str:
    iocs = ", ".join((doc.get("iocs") or [])[:8]) or "None"
    countries = ", ".join(doc.get("target_countries") or []) or "GLOBAL"
    ent = doc.get("monitored_entity")
    ent_line = f"**Target Entity:** {ent} (`{countries}`)\n" if ent and ent != "None" else f"**Region:** `{countries}`\n"
    cw_line = f"**Watchlist Match:** `{doc['custom_watch_hit']}`\n" if doc.get("custom_watch_hit") else ""
    return (
        f"{banner} | `{doc.get('severity', 'Medium')}` | `{doc.get('attack_type', 'Other')}`\n"
        f"{cw_line}{ent_line}**Actor:** {doc.get('threat_actor', 'Unknown')}\n**Sector:** {doc.get('target_sector', 'Unknown')}\n"
        f"**Source:** `{doc.get('source_type')}` - {doc.get('source_name')} (`{doc.get('source_language', '?')}`)\n\n"
        f"**Summary:** {doc.get('summary_en', 'N/A')}\n\n**IOCs:** `{iocs}`{get_apt_ttps_line(doc)}\n**Ref:** {doc.get('source_url', 'N/A')}"
    )[:4000]

async def _send_brief_reply(client, doc: dict, reply_to_id: int | None, artifact_name: str = ""):
    if not ALERT_GROUP_ID or not doc:
        return
    try:
        brief = await asyncio.to_thread(generate_incident_brief, doc, artifact_name)
        if brief:
            await client.send_message(ALERT_GROUP_ID, brief[:4000], reply_to=reply_to_id, link_preview=False)
    except FloodWaitError as e:
        await asyncio.sleep(e.seconds + 2)
    except Exception as e:
        print(f"[!] Brief reply error: {e}")

async def send_primary_alert(client, doc: dict, topic_key: str = "news", include_brief: bool = True):
    if not ALERT_GROUP_ID:
        return None
    banner = "\U0001F4E6 **FOLLOW-UP LEAK FILE ATTACHED**" if doc.get("is_followup_file") else (
        "\U0001F534 **PRIORITY TARGET ALERT**" if doc.get("priority_watchlist_hit") else (
            f"\U0001F3AF **CUSTOM WATCHLIST ALERT ({doc['custom_watch_hit']})**" if doc.get("custom_watch_hit") else "\U0001F6A8 **PRIMARY SCOPE ALERT**"
        )
    )
    target_tid = _primary_dest_topic(topic_key)
    sent = None
    try:
        sent = await client.send_message(ALERT_GROUP_ID, _format_alert_card(doc, banner), reply_to=target_tid, link_preview=False)
        if include_brief:
            await _send_brief_reply(client, doc, sent.id if sent else target_tid)
        iocs = doc.get("iocs") or []
        if iocs and _topic_id("iocs"):
            await client.send_message(ALERT_GROUP_ID, f"\U0001F9FE **Extracted IOCs** | {doc.get('threat_actor')} (`{doc.get('source_name')}`)\n```\n" + "\n".join(iocs[:100])[:3700] + "\n```", reply_to=_topic_id("iocs"), link_preview=False)
    except FloodWaitError as e:
        await asyncio.sleep(e.seconds + 2)
    return sent

async def send_sector_alert(client, doc: dict, include_brief: bool = True):
    if not ALERT_GROUP_ID or TOPIC_SECTOR <= 0:
        return None
    banner = "\U0001F4E6 **FOLLOW-UP LEAK FILE (SECTOR)**" if doc.get("is_followup_file") else (
        "\U0001F6E1\ufe0f **EDGE KEV ALERT (EXPLOITED IN WILD)**" if doc.get("source_type") == "cisa_kev" else "\U0001F4E1 **SECTOR INTELLIGENCE ALERT**"
    )
    sent = None
    try:
        sent = await client.send_message(ALERT_GROUP_ID, _format_alert_card(doc, banner), reply_to=TOPIC_SECTOR, link_preview=False)
        if include_brief:
            await _send_brief_reply(client, doc, sent.id if sent else TOPIC_SECTOR)
    except FloodWaitError as e:
        await asyncio.sleep(e.seconds + 2)
    return sent

async def dispatch_alert(client, doc: dict, topic_key: str = "news"):
    if doc.get("is_primary_target") or doc.get("custom_watch_hit"):
        await send_primary_alert(client, doc, topic_key=topic_key, include_brief=True)
    if doc.get("is_sector_hit") and TOPIC_SECTOR > 0:
        await send_sector_alert(client, doc, include_brief=True)

async def _forward_message_to_topic(client, message, chat, target_tid: int | None):
    msg_ids = [message.id]
    if message.grouped_id:
        recent = await client.get_messages(chat, min_id=max(1, message.id - 10), max_id=message.id + 10)
        msg_ids = sorted([m.id for m in recent if m.grouped_id == message.grouped_id])
    try:
        kwargs = {"from_peer": await client.get_input_entity(chat), "id": msg_ids, "to_peer": await client.get_input_entity(ALERT_GROUP_ID)}
        if target_tid:
            kwargs["top_msg_id"] = target_tid
        await client(functions.messages.ForwardMessagesRequest(**kwargs))
    except FloodWaitError as e:
        await asyncio.sleep(e.seconds + 2)
    except Exception as e:
        await client.send_message(ALERT_GROUP_ID, f"\u26a0\ufe0f Forwarding restricted (`{e}`). Raw text:\n\n{(message.raw_text or '')[:3500]}", reply_to=target_tid, link_preview=False)

async def dispatch_telegram_leak(client, message, chat, doc: dict):
    fname = getattr(getattr(message, "file", None), "name", "") or ""
    if doc.get("is_primary_target") or doc.get("custom_watch_hit"):
        dest_tid = _primary_dest_topic("leaks")
        sent = await send_primary_alert(client, doc, topic_key="leaks", include_brief=False)
        await _forward_message_to_topic(client, message, chat, dest_tid)
        await _send_brief_reply(client, doc, sent.id if sent else dest_tid, artifact_name=fname)
    if doc.get("is_sector_hit") and TOPIC_SECTOR > 0:
        sent = await send_sector_alert(client, doc, include_brief=False)
        await _forward_message_to_topic(client, message, chat, TOPIC_SECTOR)
        await _send_brief_reply(client, doc, sent.id if sent else TOPIC_SECTOR, artifact_name=fname)

async def dispatch_quarantined_file(client, filepath: str, sha256: str, doc: dict):
    fname = os.path.basename(filepath)
    for cond, scope, dest in [
        (doc.get("is_primary_target") or doc.get("custom_watch_hit"), "PRIMARY / WATCHLIST", _primary_dest_topic("leaks")),
        (doc.get("is_sector_hit") and TOPIC_SECTOR > 0, "SECTOR", TOPIC_SECTOR),
    ]:
        if not cond:
            continue
        caption = f"\U0001F9C5 **DARK WEB ARTIFACT ({scope})**\n**Entity:** {doc.get('monitored_entity', 'N/A')}\n**Actor:** {doc.get('threat_actor', 'Unknown')}\n**SHA-256:** `{sha256}`\n**Source:** {doc.get('source_name')}\n**Summary:** {doc.get('summary_en', '')}"[:1000]
        try:
            sent = await client.send_file(ALERT_GROUP_ID, filepath, caption=caption, reply_to=dest, force_document=True)
            await _send_brief_reply(client, doc, sent.id if sent else dest, artifact_name=fname)
        except FloodWaitError as e:
            await asyncio.sleep(e.seconds + 2)