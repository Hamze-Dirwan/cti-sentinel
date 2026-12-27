import hashlib, os, sqlite3, threading

DATA_DIR = os.getenv("DATA_DIR", "/data")
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "seen_events.db")

_lock = threading.Lock()
_conn = sqlite3.connect(DB_PATH, check_same_thread=False)
_conn.execute("CREATE TABLE IF NOT EXISTS seen (hash TEXT PRIMARY KEY, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)")
_conn.execute("CREATE TABLE IF NOT EXISTS kv_state (key TEXT PRIMARY KEY, val TEXT, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)")
_conn.execute("CREATE TABLE IF NOT EXISTS custom_watchlist (term TEXT PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'keyword', created_at DATETIME DEFAULT CURRENT_TIMESTAMP)")
_conn.commit()

def is_duplicate(unique_key: str) -> bool:
    h = hashlib.sha256(unique_key.encode("utf-8", errors="ignore")).hexdigest()
    with _lock:
        if _conn.execute("SELECT 1 FROM seen WHERE hash = ?", (h,)).fetchone():
            return True
        _conn.execute("INSERT INTO seen (hash) VALUES (?)", (h,))
        _conn.commit()
        return False

def get_state(key: str) -> str | None:
    with _lock:
        row = _conn.execute("SELECT val FROM kv_state WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

def set_state(key: str, val: str):
    with _lock:
        _conn.execute(
            "INSERT INTO kv_state (key, val, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) "
            "ON CONFLICT(key) DO UPDATE SET val=excluded.val, updated_at=CURRENT_TIMESTAMP",
            (key, val),
        )
        _conn.commit()

def add_watch_item(term: str, kind: str = "keyword") -> bool:
    with _lock:
        if _conn.execute("SELECT 1 FROM custom_watchlist WHERE lower(term) = lower(?)", (term,)).fetchone():
            return False
        _conn.execute("INSERT INTO custom_watchlist (term, kind) VALUES (?, ?)", (term, kind))
        _conn.commit()
        return True

def remove_watch_item(term: str) -> bool:
    with _lock:
        cur = _conn.execute("DELETE FROM custom_watchlist WHERE lower(term) = lower(?)", (term,))
        _conn.commit()
        return cur.rowcount > 0

def list_watch_items() -> list[tuple[str, str, str]]:
    with _lock:
        return _conn.execute("SELECT term, kind, created_at FROM custom_watchlist ORDER BY kind, lower(term)").fetchall()