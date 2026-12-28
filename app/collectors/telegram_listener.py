import asyncio, csv, io, json, os, re, time, zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
import requests
from telethon import events
from telethon.errors import FloodWaitError

from config.keywords import detect_sector_entity, matches_primary_target
from core.db import get_state, is_duplicate, set_state
from core.enricher import OPENSEARCH_BASE, OPENSEARCH_INDEX, extract_and_index, extract_regex_iocs, filter_valid_iocs, index_document
from core.telegram_vault import ALERT_GROUP_ID, dispatch_telegram_leak, send_system_alert
from core.watchlist import match_custom_watchlist

try:
    from PIL import Image
    import pytesseract
    OCR_AVAILABLE = True
except Exception:
    OCR_AVAILABLE = False

MAX_OCR_BYTES, MAX_PEEK_BYTES = 5 * 1024 * 1024, 5 * 1024 * 1024
MAX_MSG_AGE_DAYS = 14
INCIDENT_CONTEXT_TTL = 36 * 3600
BURST_FOLLOWUP_TTL = 45 * 60
ALERT_GROUP_NAME = os.getenv("ALERT_GROUP_NAME", "CTI Alert Vault").strip().lower()
LEAK_FILE_EXTS = {".xlsx", ".xls", ".csv", ".tsv", ".sql", ".db", ".sqlite", ".mdb", ".zip", ".rar", ".7z", ".tar", ".gz", ".pdf", ".docx", ".doc", ".txt", ".json", ".xml", ".bak", ".dump", ".log"}
PEEKABLE_EXTS = {".xlsx", ".csv", ".tsv", ".txt", ".json", ".zip"}

def _excluded_chat_ids() -> set[int]:
    excluded = {ALERT_GROUP_ID} if ALERT_GROUP_ID else set()
    for item in os.getenv("TG_EXCLUDE_CHATS", "").split(","):
        item = item.strip()
        if item and item.lstrip("-").isdigit():
            excluded.add(int(item))
    return excluded

def _is_excluded_chat(chat_id: int, title: str | None) -> bool:
    return chat_id in _excluded_chat_ids() or (ALERT_GROUP_NAME and (title or "").strip().lower() == ALERT_GROUP_NAME)

def _is_too_old(message) -> bool:
    dt = getattr(message, "date", None)
    if not dt:
        return False
    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
    return dt < (datetime.now(timezone.utc) - timedelta(days=MAX_MSG_AGE_DAYS))

def _is_leak_file(filename: str) -> bool:
    return bool(filename and os.path.splitext(filename.lower().strip())[1] in LEAK_FILE_EXTS)

def _format_size(n: int) -> str:
    if not n or n <= 0:
        return ""
    return f"{n / 1048576:.1f} MB" if n >= 1048576 else (f"{n / 1024:.1f} KB" if n >= 1024 else f"{n} B")

def _peek_xlsx_bytes(raw_bytes: bytes) -> str:
    """Safely inspects .xlsx structure (sheets, row count, headers) via pure XML parsing — zero macro execution."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = set(zf.namelist())
            shared, sheets, headers, row_count = [], [], [], 0
            if "xl/sharedStrings.xml" in names:
                for si in ET.fromstring(zf.read("xl/sharedStrings.xml")).iter():
                    if si.tag.endswith("}si") or si.tag == "si":
                        shared.append(" ".join("".join(t.text or "" for t in si.iter() if t.tag.endswith("}t") or t.tag == "t").split())[:60])
            if "xl/workbook.xml" in names:
                for el in ET.fromstring(zf.read("xl/workbook.xml")).iter():
                    if (el.tag.endswith("}sheet") or el.tag == "sheet") and el.attrib.get("name"):
                        sheets.append(el.attrib["name"][:35])
            sheet_files = sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
            if sheet_files:
                for row in ET.fromstring(zf.read(sheet_files[0])).iter():
                    if not (row.tag.endswith("}row") or row.tag == "row"):
                        continue
                    row_count += 1
                    if not headers and row_count <= 3:
                        vals = []
                        for c in row:
                            if not (c.tag.endswith("}c") or c.tag == "c"):
                                continue
                            ct = c.attrib.get("t", "")
                            val = ""
                            if ct == "s":
                                for ch in c:
                                    if (ch.tag.endswith("}v") or ch.tag == "v") and ch.text and ch.text.isdigit() and int(ch.text) < len(shared):
                                        val = shared[int(ch.text)]
                            elif ct == "inlineStr":
                                val = "".join(t.text or "" for t in c.iter() if t.tag.endswith("}t") or t.tag == "t")
                            else:
                                for ch in c:
                                    if ch.tag.endswith("}v") or ch.tag == "v":
                                        val = (ch.text or "").strip()
                            val = " ".join(val.split())[:40]
                            if val:
                                vals.append(val)
                        if len(vals) >= 2:
                            headers = vals[:8]
            parts = ["Excel (.xlsx)"]
            if sheets:
                parts.append(f"Sheets: {', '.join(sheets[:3])}")
            if row_count:
                parts.append(f"~{max(row_count - 1, 0):,} data rows")
            if headers:
                parts.append(f"Columns: {', '.join(headers)}")
            return " | ".join(parts)
    except Exception:
        return ""

def _inspect_leak_file_bytes(filename: str, raw_bytes: bytes) -> str:
    if not raw_bytes or not filename:
        return ""
    ext = os.path.splitext(filename.lower().strip())[1]
    if ext == ".xlsx":
        return _peek_xlsx_bytes(raw_bytes)
    if ext in (".csv", ".tsv"):
        try:
            lines = [ln for ln in raw_bytes.decode("utf-8", errors="ignore").splitlines() if ln.strip()]
            if not lines:
                return ""
            delim = "\t" if ext == ".tsv" else (";" if lines[0].count(";") > lines[0].count(",") else ",")
            cols = [c.strip()[:35] for c in next(csv.reader([lines[0]], delimiter=delim)) if c.strip()][:8]
            return f"CSV/TSV | ~{max(len(lines) - 1, 0):,} rows" + (f" | Columns: {', '.join(cols)}" if cols else "")
        except Exception:
            return ""
    if ext == ".zip":
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                members = [os.path.basename(n) for n in zf.namelist() if not n.endswith("/")]
                return f"ZIP ({len(members)} files): {', '.join(members[:5])}" if members else ""
        except Exception:
            return ""
    return ""

async def _peek_attached_file(client, message, filename: str) -> str:
    if os.path.splitext((filename or "").lower())[1] not in PEEKABLE_EXTS:
        return ""
    size = int(getattr(getattr(message, "document", None), "size", 0) or 0)
    if not (0 < size <= MAX_PEEK_BYTES):
        return ""
    try:
        buf = io.BytesIO()
        await client.download_media(message, file=buf)
        raw = buf.getvalue()
        return await asyncio.to_thread(_inspect_leak_file_bytes, filename, raw) if 0 < len(raw) <= MAX_PEEK_BYTES else ""
    except Exception:
        return ""

def _remember_incident(chat_id: int, msg_id: int, doc: dict):
    try:
        now = time.time()
        entry = {
            "msg_id": int(msg_id), "ts": now, "iocs": [str(x).lower() for x in (doc.get("iocs") or [])[:10]],
            "threat_actor": doc.get("threat_actor") or "Unknown", "monitored_entity": doc.get("monitored_entity") or "None",
            "target_countries": doc.get("target_countries") or [], "target_sector": doc.get("target_sector") or "Unknown",
            "is_primary_target": bool(doc.get("is_primary_target")), "is_sector_hit": bool(doc.get("is_sector_hit")),
            "priority_watchlist_hit": bool(doc.get("priority_watchlist_hit")), "custom_watch_hit": doc.get("custom_watch_hit") or "",
            "summary_en": str(doc.get("summary_en") or "")[:220],
        }
        for key, cap in [(f"tg_ctx:{chat_id}", 6), ("tg_ctx:global", 25)]:
            raw = get_state(key)
            items = [x for x in (json.loads(raw) if raw else []) if (now - float(x.get("ts", 0))) <= INCIDENT_CONTEXT_TTL]
            items.append(entry)
            set_state(key, json.dumps(items[-cap:], ensure_ascii=False))
    except Exception:
        pass

def _lookup_recent_ioc_es(text: str) -> dict | None:
    iocs = [x.lower() for x in filter_valid_iocs(extract_regex_iocs(text)) if len(x) >= 4]
    if not iocs:
        return None
    try:
        r = requests.post(
            f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}/_search",
            json={"size": 1, "sort": [{"@timestamp": {"order": "desc"}}], "query": {"bool": {"filter": [{"range": {"@timestamp": {"gte": "now-7d"}}}, {"terms": {"iocs.keyword": iocs[:5]}}], "must_not": [{"term": {"source_type.keyword": "hudson_rock"}}]}}},
            timeout=5,
        )
        hits = (r.json().get("hits") or {}).get("hits") or [] if r.status_code == 200 else []
        if not hits:
            return None
        s = hits[0].get("_source") or {}
        return {k: s.get(k) for k in ("iocs", "threat_actor", "monitored_entity", "target_countries", "target_sector", "is_primary_target", "is_sector_hit", "priority_watchlist_hit", "custom_watch_hit", "summary_en")}
    except Exception:
        return None

def _match_followup_file(chat_id: int, reply_id: int | None, text: str, filename: str) -> dict | None:
    now, blob_low = time.time(), f"{text or ''} {filename or ''}".lower()
    raw = get_state(f"tg_ctx:{chat_id}")
    items = [x for x in (json.loads(raw) if raw else []) if (now - float(x.get("ts", 0))) <= INCIDENT_CONTEXT_TTL]
    if reply_id:
        for ctx in reversed(items):
            if int(ctx.get("msg_id", 0)) == int(reply_id):
                return ctx
    for key_items in (items, [x for x in (json.loads(get_state("tg_ctx:global") or "[]")) if (now - float(x.get("ts", 0))) <= INCIDENT_CONTEXT_TTL]):
        for ctx in reversed(key_items):
            if any(len(ioc) >= 4 and ioc in blob_low for ioc in (ctx.get("iocs") or [])):
                return ctx
    if items and (now - float(items[-1].get("ts", 0))) <= BURST_FOLLOWUP_TTL and len((text or "").strip()) <= 60:
        return items[-1]
    return _lookup_recent_ioc_es(f"{text or ''}\n{filename or ''}")

async def _extract_ocr(client, message, existing_text: str) -> str:
    if not OCR_AVAILABLE or len(existing_text) >= 220:
        return ""
    is_img = bool(message.photo) or (bool(message.document) and (getattr(message.document, "mime_type", "") or "").startswith("image/") and (getattr(message.document, "size", 0) or 0) <= MAX_OCR_BYTES)
    if not is_img:
        return ""
    try:
        buf = io.BytesIO()
        await client.download_media(message, file=buf)
        raw = buf.getvalue()
        if len(raw) > MAX_OCR_BYTES:
            return ""
        def _run_ocr(b):
            img = Image.open(io.BytesIO(b))
            img = img.convert("RGB") if img.mode not in ("RGB", "L") else img
            img.thumbnail((1800, 1800))
            return " ".join(pytesseract.image_to_string(img, lang="eng+ara+rus+fas", timeout=15).split())[:1500]
        return await asyncio.to_thread(_run_ocr, raw)
    except Exception:
        return ""

async def _process_message(client, message, chat, allow_ocr: bool = True):
    if not message or _is_too_old(message):
        return
    text = (message.raw_text or "").strip()
    filename = message.file.name if (message.file and message.file.name) else ""
    channel_name = getattr(chat, "username", None) or getattr(chat, "title", None) or str(getattr(chat, "id", message.chat_id))
    if not text and not filename and not message.photo and not message.document:
        return
    if is_duplicate(f"tg:{channel_name}:{message.id}"):
        return

    fwd_name = ""
    if getattr(message, "fwd_from", None):
        fwd_name = (getattr(message.fwd_from, "from_name", None) or "").strip()
        if not fwd_name and getattr(message.fwd_from, "from_id", None):
            try:
                f_ent = await client.get_entity(message.fwd_from.from_id)
                fwd_name = (getattr(f_ent, "title", None) or getattr(f_ent, "username", None) or "").strip()
            except Exception:
                pass
    if fwd_name and fwd_name.lower() not in text.lower():
        text = f"[Forwarded from: {fwd_name}]\n{text}" if text else f"[Forwarded from: {fwd_name}]"

    post_author = (getattr(message, "post_author", None) or "").strip()
    chat_title = (getattr(chat, "title", None) or "").strip()
    _generic_ch = ("news", "leak", "cyber", "intel", "cti", "vault", "alert", "breach", "forum", "dark", "channel", "group", "monitor", "test", "security", "threat")
    actor_hints = []
    if chat_title and not any(w in chat_title.lower() for w in _generic_ch) and chat_title.lower() not in text.lower():
        actor_hints.append(f"Channel: {chat_title}")
    if post_author and post_author.lower() not in text.lower():
        actor_hints.append(f"Author: {post_author}")
    if actor_hints:
        text = f"[Source {' | '.join(actor_hints)}]\n{text}" if text else f"[Source {' | '.join(actor_hints)}]"

    msg_url = f"https://t.me/{chat.username}/{message.id}" if getattr(chat, "username", None) else f"chat:{message.chat_id}/{message.id}"
    is_leak_doc = _is_leak_file(filename)
    size_str = _format_size(int(getattr(getattr(message, "document", None), "size", 0) or 0)) if filename else ""

    if is_leak_doc:
        ctx = _match_followup_file(int(message.chat_id), getattr(message, "reply_to_msg_id", None), text, filename)
        if ctx:
            doc_id = getattr(getattr(message, "document", None), "id", None)
            if doc_id and is_duplicate(f"tg_vault_doc:{doc_id}"):
                return
            peek = await _peek_attached_file(client, message, filename)
            doc = {
                "@timestamp": datetime.now(timezone.utc).isoformat(), "source_type": "telegram", "source_name": channel_name, "source_url": msg_url, "source_language": "en",
                "is_primary_target": bool(ctx.get("is_primary_target")) or matches_primary_target(f"{text} {filename}"),
                "is_sector_hit": bool(ctx.get("is_sector_hit")) or bool(detect_sector_entity(f"{text} {filename}")),
                "custom_watch_hit": ctx.get("custom_watch_hit") or match_custom_watchlist(f"{text} {filename}") or "",
                "monitored_entity": ctx.get("monitored_entity") or "None", "priority_watchlist_hit": bool(ctx.get("priority_watchlist_hit")),
                "target_countries": ctx.get("target_countries") or ["GLOBAL"], "threat_actor": ctx.get("threat_actor") or "Unknown",
                "attack_type": "Data Leak", "target_sector": ctx.get("target_sector") or "Unknown", "severity": "Critical",
                "summary_en": f"Follow-up leaked file '{filename}' ({size_str}) on @{channel_name}. {peek}"[:500],
                "iocs": filter_valid_iocs(extract_regex_iocs(f"{text}\n{filename}") + (ctx.get("iocs") or [])),
                "raw_text": f"[Follow-up Leak File: {filename} ({size_str})]\n{text}\n[File Structure: {peek}]"[:3500], "is_followup_file": True,
            }
            await asyncio.to_thread(index_document, doc)
            await dispatch_telegram_leak(client, message, chat, doc)
            return

    ocr_text = await _extract_ocr(client, message, text) if allow_ocr else ""
    peek_text = await _peek_attached_file(client, message, filename) if is_leak_doc else ""
    parts = [p for p in [text, f"[Attached File: {filename} ({size_str})]" if filename else "", f"[File Structure: {peek_text}]" if peek_text else "", f"[Screenshot OCR: {ocr_text}]" if len(ocr_text) >= 12 else ""] if p]
    if not parts:
        return

    doc = await asyncio.to_thread(extract_and_index, "\n".join(parts), "telegram", channel_name, msg_url, False, None, False, is_leak_doc)
    if doc and (doc.get("is_primary_target") or doc.get("is_sector_hit") or doc.get("custom_watch_hit")):
        _remember_incident(int(message.chat_id), int(message.id), doc)
        doc_id = getattr(getattr(message, "document", None), "id", None)
        if not (doc_id and is_duplicate(f"tg_vault_doc:{doc_id}")):
            await dispatch_telegram_leak(client, message, chat, doc)

async def list_monitored_dialogs(client) -> list:
    return [d async for d in client.iter_dialogs() if (d.is_channel or d.is_group) and not _is_excluded_chat(d.id, d.name)]

async def catch_up_missed_messages(client, limit: int = 50) -> set[int]:
    dialogs, known = await list_monitored_dialogs(client), set()
    for d in dialogs:
        known.add(d.id)
        try:
            for msg in reversed(await client.get_messages(d.entity, limit=limit)):
                await _process_message(client, msg, d.entity, allow_ocr=True)
            await asyncio.sleep(0.5)
        except FloodWaitError as e:
            await asyncio.sleep(min(e.seconds + 2, 60))
        except Exception:
            pass
    return known

async def telegram_sync_loop(client, known_ids: set[int], interval_sec: int = 300):
    while True:
        await asyncio.sleep(interval_sec)
        for d in await list_monitored_dialogs(client):
            is_new = d.id not in known_ids
            if is_new:
                known_ids.add(d.id)
                await send_system_alert(client, f"\U0001F195 **Auto-Monitoring New Channel:** `{d.name}` (Total: `{len(known_ids)}`)")
            try:
                for msg in reversed(await client.get_messages(d.entity, limit=30 if is_new else 15)):
                    await _process_message(client, msg, d.entity, allow_ocr=True)
                await asyncio.sleep(0.5)
            except FloodWaitError as e:
                await asyncio.sleep(min(e.seconds + 2, 60))
            except Exception:
                pass

def register_telegram_listener(client):
    @client.on(events.NewMessage())
    async def handler(event):
        if event.is_private or _is_excluded_chat(event.chat_id, None):
            return
        chat = await event.get_chat()
        if not _is_excluded_chat(event.chat_id, getattr(chat, "title", None)):
            await _process_message(client, event.message, chat, allow_ocr=True)