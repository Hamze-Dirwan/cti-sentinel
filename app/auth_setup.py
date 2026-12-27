import os
from telethon import TelegramClient

API_ID = int(os.environ["TG_API_ID"])
API_HASH = os.environ["TG_API_HASH"]
SESSION_PATH = os.path.join(os.getenv("DATA_DIR", "/data"), "cti_burner")

client = TelegramClient(SESSION_PATH, API_ID, API_HASH)
client.start()
print("[+] Telegram session authenticated and saved to /data/cti_burner.session")
client.disconnect()