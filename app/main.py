import asyncio, os
import requests
from telethon import TelegramClient

from collectors.bgp_monitor import poll_bgp_monitor
from collectors.extra_feeds import poll_extra_feeds, poll_urlscan_feeds
from collectors.forum_leaks import poll_forum_fast_lane
from collectors.free_feeds import poll_all_free_feeds
from collectors.sector_intel import poll_cisa_kev, poll_sector_intel
from collectors.telegram_listener import catch_up_missed_messages, list_monitored_dialogs, register_telegram_listener, telegram_sync_loop
from collectors.tor_collector import get_active_onion_targets, poll_tor_targets
from config.target_loader import load_targets
from core.bot_panel import bot_callback_loop
from core.daily_digest import daily_digest_loop
from core.enricher import OPENSEARCH_BASE, OPENSEARCH_INDEX
from core.health_monitor import health_watchdog_loop
from core.telegram_vault import send_system_alert
from core.vault_commands import register_vault_commands

DATA_DIR = os.getenv("DATA_DIR", "/data")
SESSION_PATH = os.path.join(DATA_DIR, "cti_burner")
FEED_POLL = int(os.getenv("FEED_POLL_INTERVAL", "600"))
TOR_POLL = int(os.getenv("TOR_POLL_INTERVAL", "900"))
BGP_POLL = int(os.getenv("BGP_POLL_INTERVAL", "600"))


def ensure_opensearch_index():
    mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "source_type": {"type": "keyword"},
                "source_name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "is_primary_target": {"type": "boolean"},
                "is_sector_hit": {"type": "boolean"},
                "priority_watchlist_hit": {"type": "boolean"},
                "custom_watch_hit": {"type": "keyword"},
                "monitored_entity": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "target_countries": {"type": "keyword"},
                "threat_actor": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "attack_type": {"type": "keyword"},
                "target_sector": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "iocs": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "summary_en": {"type": "text"},
                "raw_text": {"type": "text"},
            }
        }
    }
    for _ in range(15):
        try:
            r = requests.put(f"{OPENSEARCH_BASE}/{OPENSEARCH_INDEX}", json=mapping, timeout=10)
            if r.status_code in (200, 201, 400):
                print(f"[*] OpenSearch index '{OPENSEARCH_INDEX}' ready.")
                return
        except Exception:
            pass
        import time
        time.sleep(3)


async def _loop(name: str, interval_sec: int, fn, *args, initial_delay: int = 10):
    await asyncio.sleep(initial_delay)
    while True:
        try:
            await fn(*args)
        except Exception as e:
            print(f"[!] {name} loop error: {e}")
        await asyncio.sleep(interval_sec)


async def main():
    cfg = load_targets()
    print(f"[*] Starting CTI Sentinel for: {cfg.get('organization_name')} (Sector: {cfg.get('sector_name')})")
    await asyncio.to_thread(ensure_opensearch_index)

    api_id, api_hash = int(os.environ["TG_API_ID"]), os.environ["TG_API_HASH"]
    client = TelegramClient(SESSION_PATH, api_id, api_hash)
    await client.start()

    register_telegram_listener(client)
    register_vault_commands(client)
    known_ids = await catch_up_missed_messages(client, limit=30)

    async def _get_counts():
        return len(await list_monitored_dialogs(client)), len(get_active_onion_targets())

    ch_cnt, onion_cnt = await _get_counts()
    await send_system_alert(
        client,
        f"\U0001F6E1\ufe0f **CTI Sentinel Online**\n"
        f"Org: `{cfg.get('organization_name')}` | Sensors: `{ch_cnt}` Telegram channels | `{onion_cnt}` Tor sites",
    )

    tasks = [
        asyncio.create_task(telegram_sync_loop(client, known_ids, 300)),
        asyncio.create_task(bot_callback_loop(client)),
        asyncio.create_task(health_watchdog_loop(client, 120)),
        asyncio.create_task(daily_digest_loop(client, _get_counts)),
        asyncio.create_task(_loop("forum_fast_lane", 300, poll_forum_fast_lane, client, initial_delay=15)),
        asyncio.create_task(_loop("bgp_monitor", BGP_POLL, poll_bgp_monitor, client, initial_delay=25)),
        asyncio.create_task(_loop("free_feeds", FEED_POLL, poll_all_free_feeds, client, initial_delay=35)),
        asyncio.create_task(_loop("extra_feeds", 900, poll_extra_feeds, client, initial_delay=50)),
        asyncio.create_task(_loop("tor_collector", TOR_POLL, poll_tor_targets, client, initial_delay=65)),
        asyncio.create_task(_loop("cisa_kev", 1800, poll_cisa_kev, client, initial_delay=80)),
        asyncio.create_task(_loop("urlscan", 3600, poll_urlscan_feeds, client, initial_delay=100)),
        asyncio.create_task(_loop("sector_intel", 10800, poll_sector_intel, client, initial_delay=120)),
    ]
    print("[*] CTI Sentinel Pro Engine running. Press Ctrl+C to stop.")
    await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())