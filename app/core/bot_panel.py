import re as _re
import time as _time


def _safe_err(e) -> str:
    return _re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot<REDACTED>", str(e))


def _tg_post(url: str, **kwargs):
    for attempt in range(2):
        try:
            return requests.post(url, **kwargs)
        except Exception:
            if attempt == 0 and "files" not in kwargs:
                _time.sleep(1.5)
                continue
            raise
import asyncio, html, os, re, time, requests

S = "https" + "://"
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "").strip()
ALERT_GROUP_ID = int(os.getenv("ALERT_GROUP_ID", "0"))
BOT_USERNAME = os.getenv("TG_BOT_USERNAME", "your_cti_bot").strip().lstrip("@")
GROUP_NAME = os.getenv("ALERT_GROUP_NAME", "CTI Alert Vault")

_MEMBER_CACHE: dict[int, float] = {}
_PARTICIPANTS_SET: set[int] = set()
_PARTICIPANTS_EXP: float = 0.0
_DM_PENDING: dict[int, tuple[str, float]] = {}

DM_PANEL_KEYBOARD = {"inline_keyboard": [
    [{"text": "\U0001F6E1\ufe0f Status", "callback_data": "cmd:status"}, {"text": "\U0001F4CA 24h Brief", "callback_data": "cmd:brief"}],
    [{"text": "\U0001F6A8 Primary Alerts", "callback_data": "cmd:alerts"}, {"text": "\U0001F4E1 Sector Alerts", "callback_data": "cmd:sector"}],
    [{"text": "\U0001F3AF Primary APTs", "callback_data": "cmd:primary_apt"}, {"text": "\U0001F4E1 Sector APTs", "callback_data": "cmd:sector_apt"}, {"text": "\U0001F52C APT Dossier...", "callback_data": "ask:apt"}],
    [{"text": "\U0001F4E6 IOCs ZIP (7d)", "callback_data": "cmd:iocs"}, {"text": "\U0001F3AF Watchlist", "callback_data": "cmd:watch"}],
    [{"text": "\U0001F50E Live Scan...", "callback_data": "ask:scan"}, {"text": "\U0001F50D Search...", "callback_data": "ask:search"}],
    [{"text": "\u2795 Watch Add...", "callback_data": "ask:watch_add"}, {"text": "\u2796 Watch Del...", "callback_data": "ask:watch_del"}],
    [{"text": "\U0001F4E1 Channels", "callback_data": "cmd:channels"}, {"text": "\u2753 Help", "callback_data": "cmd:help"}],
]}
PROMPT_SPECS = {
    "/apt": ("\U0001F52C <b>MITRE / MISP APT Dossier</b> — type any APT group, malware, or T-code (or <code>cancel</code>):", "e.g. APT29, LockBit, T1566.001"),
    "/scan": ("\U0001F50E <b>Live Scan</b> — type a domain, public IP, or CVE (or <code>cancel</code>):", "e.g. example-corp.com, 1.1.1.1, CVE-2024-0001"),
    "/search": ("\U0001F50D <b>Search OpenSearch</b> — type a keyword, actor, domain, or CVE:", "e.g. ransomware, CVE-2026"),
    "/watch_add": ("\U0001F3AF <b>Add to Watchlist</b> — type a domain or keyword to monitor:", "e.g. example-corp.com"),
    "/watch_del": ("\U0001F5D1\ufe0f <b>Remove from Watchlist</b> — type exact term to remove:", "exact domain or keyword"),
}

def _api(method: str) -> str:
    return f"{S}api.telegram.org/bot{TG_BOT_TOKEN}/{method}"

def md_to_html(text: str) -> str:
    esc = html.escape(str(text or ""))
    esc = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", esc)
    return re.sub(r"\*\*([^\n*]+)\*\*", r"<b>\1</b>", esc)[:4000]

def is_vault_member(user_id: int) -> bool:
    if not TG_BOT_TOKEN or not ALERT_GROUP_ID or not user_id:
        return False
    now = time.time()
    if _MEMBER_CACHE.get(user_id, 0) > now:
        return True
    try:
        r = requests.get(_api("getChatMember"), params={"chat_id": ALERT_GROUP_ID, "user_id": user_id}, timeout=10)
        if r.status_code == 200 and r.json().get("ok") and (r.json().get("result") or {}).get("status") in ("creator", "administrator", "member", "restricted"):
            _MEMBER_CACHE[user_id] = now + 600
            return True
    except Exception:
        pass
    return False

async def is_vault_member_async(tg_client, user_id: int) -> bool:
    global _PARTICIPANTS_SET, _PARTICIPANTS_EXP
    if not ALERT_GROUP_ID or not user_id:
        return False
    now = time.time()
    if user_id in _PARTICIPANTS_SET and now < _PARTICIPANTS_EXP:
        return True
    try:
        parts = await tg_client.get_participants(ALERT_GROUP_ID)
        _PARTICIPANTS_SET = {int(p.id) for p in parts if getattr(p, "id", None)}
        _PARTICIPANTS_EXP = now + 300
        if user_id in _PARTICIPANTS_SET:
            return True
    except Exception:
        pass
    return await asyncio.to_thread(is_vault_member, user_id)

def bot_send_dm(user_id: int, text: str, already_html: bool = False, reply_markup: dict | None = None) -> tuple[bool, int]:
    if not TG_BOT_TOKEN or not user_id:
        return False, 0
    payload = {"chat_id": user_id, "text": text[:4000] if already_html else md_to_html(text), "parse_mode": "HTML", "disable_web_page_preview": True}
    if reply_markup:
        payload["reply_markup"] = reply_markup
    try:
        r = _tg_post(_api("sendMessage"), json=payload, timeout=12)
        if r.status_code == 200 and r.json().get("ok"):
            return True, int(r.json()["result"]["message_id"])
    except Exception:
        pass
    return False, 0

def bot_edit_dm(user_id: int, msg_id: int, text: str) -> bool:
    try:
        r = _tg_post(_api("editMessageText"), json={"chat_id": user_id, "message_id": msg_id, "text": md_to_html(text), "parse_mode": "HTML", "disable_web_page_preview": True}, timeout=12)
        return r.status_code == 200 and r.json().get("ok")
    except Exception:
        return False

def bot_send_dm_file(user_id: int, filepath: str, caption: str) -> bool:
    if not TG_BOT_TOKEN or not os.path.isfile(filepath):
        return False
    try:
        with open(filepath, "rb") as f:
            r = _tg_post(_api("sendDocument"), data={"chat_id": user_id, "caption": md_to_html(caption)[:1000], "parse_mode": "HTML"}, files={"document": (os.path.basename(filepath), f)}, timeout=30)
        return r.status_code == 200 and r.json().get("ok")
    except Exception:
        return False

def send_dm_control_panel(user_id: int) -> bool:
    return bot_send_dm(user_id, "\U0001F39B\ufe0f <b>PRIVATE CTI CONTROL PANEL</b>\nAll scans, searches, and IOC exports run privately here so your alert topics stay clean.", already_html=True, reply_markup=DM_PANEL_KEYBOARD)[0]

def send_group_launcher_card(topic_id: int = 1) -> int | None:
    if not TG_BOT_TOKEN or not ALERT_GROUP_ID:
        return None
    payload = {"chat_id": ALERT_GROUP_ID, "text": f"\U0001F510 <b>CTI COMMAND CENTER</b>\nTap below to open your private control panel in <b>@{BOT_USERNAME}</b>.", "parse_mode": "HTML", "reply_markup": {"inline_keyboard": [[{"text": "\U0001F39B\ufe0f Open Private CTI Panel", "url": f"https://t.me/{BOT_USERNAME}?start=menu"}]]}}
    if topic_id and topic_id > 1:
        payload["message_thread_id"] = topic_id
    try:
        r = _tg_post(_api("sendMessage"), json=payload, timeout=12)
        if r.status_code == 200 and r.json().get("ok"):
            return int(r.json()["result"]["message_id"])
    except Exception:
        pass
    return None

def send_dm_force_reply(user_id: int, target_cmd: str) -> bool:
    html_text, placeholder = PROMPT_SPECS[target_cmd]
    ok, _ = bot_send_dm(user_id, html_text, already_html=True, reply_markup={"force_reply": True, "selective": True, "input_field_placeholder": placeholder[:64]})
    if ok:
        _DM_PENDING[user_id] = (target_cmd, time.time() + 180)
    return ok

def _poll_updates(offset: int) -> tuple[int, list[dict]]:
    r = requests.get(_api("getUpdates"), params={"offset": offset, "timeout": 25, "allowed_updates": '["message","callback_query"]'}, timeout=35)
    if r.status_code != 200 or not r.json().get("ok"):
        return offset, []
    upds = r.json().get("result") or []
    return (max((u["update_id"] for u in upds), default=offset - 1) + 1 if upds else offset), upds

async def bot_callback_loop(tg_client):
    if not TG_BOT_TOKEN or not ALERT_GROUP_ID:
        return
    from core.vault_commands import execute_dm_command
    offset = 0
    print(f"[*] Private DM Bot Control Center active (@{BOT_USERNAME} | members-only via {GROUP_NAME}).")
    while True:
        try:
            offset, updates = await asyncio.to_thread(_poll_updates, offset)
            for upd in updates:
                cb = upd.get("callback_query")
                if cb:
                    uid, data = int((cb.get("from") or {}).get("id") or 0), str(cb.get("data") or "")
                    if not await is_vault_member_async(tg_client, uid):
                        continue
                    await asyncio.to_thread(requests.post, _api("answerCallbackQuery"), json={"callback_query_id": cb["id"]}, timeout=6)
                    if data.startswith("ask:"):
                        await asyncio.to_thread(send_dm_force_reply, uid, "/" + data.split(":", 1)[1])
                    elif data.startswith("cmd:"):
                        await execute_dm_command(tg_client, uid, "/" + data.split(":", 1)[1], "")
                    continue
                msg = upd.get("message")
                if not msg or (msg.get("chat") or {}).get("type") != "private":
                    continue
                uid, text = int((msg.get("from") or {}).get("id") or 0), (msg.get("text") or "").strip()
                if not uid or not text:
                    continue
                if not await is_vault_member_async(tg_client, uid):
                    await asyncio.to_thread(bot_send_dm, uid, f"\u26d4 Access restricted to {GROUP_NAME} members.")
                    continue
                if not text.startswith("/"):
                    pend = _DM_PENDING.pop(uid, None)
                    if not pend or time.time() > pend[1]:
                        await asyncio.to_thread(send_dm_control_panel, uid)
                    elif text.lower() in ("cancel", "stop"):
                        await asyncio.to_thread(bot_send_dm, uid, "\u274c Cancelled.")
                    else:
                        await execute_dm_command(tg_client, uid, pend[0], text)
                else:
                    _DM_PENDING.pop(uid, None)
                    p = text.split(maxsplit=1)
                    await execute_dm_command(tg_client, uid, p[0].lower().split("@")[0], p[1].strip() if len(p) > 1 else "")
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[-] bot_callback_loop error: {_safe_err(e)}")
            await asyncio.sleep(5)