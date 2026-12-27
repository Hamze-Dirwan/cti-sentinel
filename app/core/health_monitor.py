import asyncio, os
from datetime import datetime, timezone
import requests
from core.telegram_vault import send_system_alert

H, S = "http" + "://", "https" + "://"
TOR_PROXY = os.getenv("TOR_SOCKS_PROXY", "socks5h://tor-proxy:9050")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
OPENSEARCH_BASE = os.getenv("OPENSEARCH_BASE", H + "opensearch:9200").rstrip("/")

def _check_tor_proxy() -> tuple[bool, str]:
    proxies = {"http": TOR_PROXY, "https": TOR_PROXY}
    for url, key in [(S + "check.torproject.org/api/ip", "IP"), (S + "api.ipify.org?format=json", "ip")]:
        try:
            r = requests.get(url, proxies=proxies, timeout=25)
            if r.status_code == 200 and r.json().get(key):
                return True, f"exit={r.json()[key]}"
        except Exception as e:
            last_err = str(e)[:120]
    return False, last_err

def _check_all_components() -> dict[str, tuple[bool, str]]:
    res = {}
    try:
        r = requests.get(f"{OPENSEARCH_BASE}/_cluster/health", timeout=8)
        st = r.json().get("status", "unknown") if r.status_code == 200 else f"HTTP {r.status_code}"
        res["OpenSearch"] = (r.status_code == 200 and st in ("green", "yellow"), f"status={st}")
    except Exception as e:
        res["OpenSearch"] = (False, str(e)[:120])
    try:
        r = requests.get(H + "dashboards:5601/api/status", timeout=8)
        res["Dashboards"] = (r.status_code == 200, f"HTTP {r.status_code}")
    except Exception as e:
        res["Dashboards"] = (False, str(e)[:120])
    try:
        r = requests.get(H + "host.docker.internal:11434/api/tags", timeout=8)
        ok = r.status_code == 200 and any(OLLAMA_MODEL in m.get("name", "") for m in r.json().get("models", []))
        res["Ollama AI"] = (ok, f"model={OLLAMA_MODEL}" if ok else f"missing {OLLAMA_MODEL}")
    except Exception as e:
        res["Ollama AI"] = (False, str(e)[:120])
    res["Tor Proxy"] = _check_tor_proxy()
    return res

async def health_watchdog_loop(client, interval_sec: int = 120):
    last_state, fail_streak = {}, {}
    await asyncio.sleep(20)
    while True:
        checks = await asyncio.to_thread(_check_all_components)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        for name, (ok, detail) in checks.items():
            if ok:
                if last_state.get(name) is False:
                    await send_system_alert(client, f"\u2705 **COMPONENT RECOVERED:** `{name}` (`{detail}`) | {now}")
                last_state[name], fail_streak[name] = True, 0
            else:
                fail_streak[name] = fail_streak.get(name, 0) + 1
                if fail_streak[name] >= (3 if name == "Tor Proxy" else 1) and last_state.get(name) is not False:
                    last_state[name] = False
                    await send_system_alert(client, f"\u26a0\ufe0f **COMPONENT DOWN:** `{name}` | `{detail}` | {now}")
        await asyncio.sleep(interval_sec)