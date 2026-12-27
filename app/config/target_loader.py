import json
import os
from functools import lru_cache

TARGETS_FILE = os.getenv("TARGETS_FILE", "/config/targets.json")

DEFAULT_TARGETS = {
    "organization_name": "Your Organization",
    "primary_country_codes": [],
    "region_country_codes": [],
    "primary_keywords": [],
    "primary_domains": [],
    "sector_name": "Enterprise",
    "sector_entities": {},
    "sector_keywords": [],
    "apt_primary_terms": [],
    "apt_region_terms": [],
    "infostealer_watch_domains": [],
    "brand_phishing_queries": [],
    "official_domains_allowlist": [],
    "protected_tlds": [],
    "bgp_asns": [],
    "bgp_prefixes": [],
    "bgp_domains": [],
    "ioda_countries": [],
    "rss_feeds": [],
    "otx_search_terms": [],
    "edge_vendors_kev": [
        "cisco", "fortinet", "palo alto", "juniper", "ivanti", "f5",
        "check point", "sonicwall", "mikrotik", "vmware", "citrix",
    ],
    "dark_forum_feeds": [],
    "onion_targets": [],
}


@lru_cache(maxsize=1)
def load_targets() -> dict:
    """Loads user-supplied targeting rules from TARGETS_FILE (returns safe empty defaults if absent)."""
    cfg = dict(DEFAULT_TARGETS)
    if not os.path.isfile(TARGETS_FILE):
        print(f"[!] {TARGETS_FILE} not found. Copy config/targets.example.json -> config/targets.json to define targets.")
        return cfg
    try:
        with open(TARGETS_FILE, "r", encoding="utf-8-sig") as f:
            user_cfg = json.load(f)
        if isinstance(user_cfg, dict):
            cfg.update(user_cfg)
    except Exception as e:
        print(f"[!] Failed reading {TARGETS_FILE}: {e}")
    return cfg


def reload_targets() -> dict:
    load_targets.cache_clear()
    return load_targets()