import re
from config.target_loader import load_targets

ARABIC_DIACRITICS = re.compile(r"[\u064B-\u065F\u0670\u0640]")

_REFANG_RULES = [
    (re.compile(r"\[:\/\/\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[\/\]"), "/"),
    (re.compile(r"\bh[xX*]{2}p(s?)\b", re.IGNORECASE), lambda m: "https" if m.group(1) else "http"),
    (re.compile(r"[\[\(\{]\s*\\?\.\s*[\]\)\}]"), "."),
    (re.compile(r"(?<=[A-Za-z0-9-])\s*[\[\(\{]\s*dot\s*[\]\)\}]\s*(?=[A-Za-z0-9-])", re.IGNORECASE), "."),
    (re.compile(r"[\[\(\{]\s*@\s*[\]\)\}]"), "@"),
    (re.compile(r"(?<=[A-Za-z0-9._-])\s*[\[\(\{]\s*at\s*[\]\)\}]\s*(?=[A-Za-z0-9-])", re.IGNORECASE), "@"),
]


def refang_text(text: str) -> str:
    """Converts CTI-defanged IOCs (e.g. target[.]com, hxxps://portal(.)org, 203[.]0[.]113[.]5) back to live form."""
    if not text:
        return ""
    t = text
    for pat, repl in _REFANG_RULES:
        t = pat.sub(repl, t)
    return t


def normalize_text(text: str) -> str:
    if not text:
        return ""
    t = refang_text(text)
    t = ARABIC_DIACRITICS.sub("", t)
    for src, dst in {
        "\u0623": "\u0627", "\u0625": "\u0627", "\u0622": "\u0627",
        "\u0629": "\u0647", "\u0649": "\u064a", "\u06cc": "\u064a", "\u06a9": "\u0643",
    }.items():
        t = t.replace(src, dst)
    return t


def _compile_terms(terms: list[str]) -> re.Pattern | None:
    pats = []
    for raw in terms or []:
        norm = normalize_text(str(raw or "").strip())
        if len(norm) < 2:
            continue
        esc = re.escape(norm)
        if "." in norm:
            pats.append(rf"(?<![a-z0-9-]){esc}(?![a-z0-9-])")
        elif norm.isascii() and norm.replace(" ", "").replace("-", "").isalnum():
            pats.append(rf"\b{esc}\b")
        else:
            pats.append(esc)
    return re.compile("|".join(pats), re.IGNORECASE) if pats else None


def _build_dynamic_matchers():
    cfg = load_targets()
    primary_terms = list(cfg.get("primary_keywords") or []) + list(cfg.get("primary_domains") or [])
    primary_rx = _compile_terms(primary_terms)

    entity_rxs = {}
    for name, terms in (cfg.get("sector_entities") or {}).items():
        rx = _compile_terms(terms if isinstance(terms, list) else [str(terms)])
        if rx:
            entity_rxs[name] = rx

    sector_ctx_rx = _compile_terms(cfg.get("sector_keywords") or [])
    region_codes = [str(c).upper() for c in (cfg.get("region_country_codes") or []) if len(str(c)) == 2]
    primary_codes = [str(c).upper() for c in (cfg.get("primary_country_codes") or []) if len(str(c)) == 2]
    all_codes = list(dict.fromkeys(primary_codes + region_codes))
    tld_rx = re.compile(r"\.(?:" + "|".join(c.lower() for c in all_codes) + r")\b", re.IGNORECASE) if all_codes else None
    primary_tld_rx = re.compile(r"\.(?:" + "|".join(c.lower() for c in primary_codes) + r")\b", re.IGNORECASE) if primary_codes else None
    return primary_rx, entity_rxs, sector_ctx_rx, primary_codes, all_codes, primary_tld_rx, tld_rx
CYBER_CONTEXT_PATTERNS = [
    r"\b(cyberattack|cyber[\s-]?attack|ransomware|data\s+leak|database\s+leak|leaked\s+data|"
    r"leaked\s+database|leaked\s+documents|leaked\s+files|data\s+breach|breached|hacked|"
    r"hacker|hacktivist|ddos|defacement|defaced|sql\s+dump|db\s+dump|database\s+dump|"
    r"stealer|infostealer|redline|lumma|credentials|combolist|cve-\d{4}-\d+|malware|"
    r"backdoor|trojan|c2|exploit|phishing|zero-?day|espionage|wiper|botnet|exfiltrat\w+|"
    r"apt\d+|initial\s+access|attached\s+file:.*\.(zip|rar|7z|tar|gz|sql|csv|tsv|xlsx|xls|docx|doc|pdf|txt|json|db|sqlite|bak|dump))\b",
]
CYBER_SOURCE_SHORT_REGEX = re.compile(
    r"\b(leak|leaks|leaked|breach|hack|hacked|dump|database|db|combo|logs|attack|target|targets|"
    r"vuln|cve|exploit|ransom|stealer|ddos|deface|access|sale|selling|admin|panel|pwned|down|"
    r"sql|rar|zip|7z|csv|tsv|xlsx|xls|docx|pdf|bak)\b",
    re.IGNORECASE,
)
NON_CYBER_NOISE_PATTERNS = [
    r"\b(oil\s+refinery|fuel\s+leak|gas\s+leak|water\s+leak|flammable\s+material|pipeline\s+explosion|"
    r"airstrike|air\s+strike|border\s+clash|diplomatic\s+shakeup|weapons?\s+smuggling|"
    r"hosts?\s+an?\s+academic|cybersecurity\s+conference|european\s+legislation)\b",
]
TEASER_OR_PANEL_PATTERNS = [
    r"\b(going\s+to\s+(attack|hack|hit|strike|leak|dump|wipe|destroy|target|take\s+down|ddos|breach)|"
    r"(we\s+)?(will|about\s+to|plan(?:ning)?\s+to|ready\s+to|preparing\s+to)\s+(attack|hack|hit|strike|leak|release|publish|dump|expose|wipe|destroy|take\s+down|target|ddos|breach)|"
    r"next\s+(target|victim|leak|dump|drop|hit|company|telecom|bank|ministry)|"
    r"target\s+(list|locked|acquired|selected|confirmed)|you\s+are\s+next|who\s+is\s+next|"
    r"coming\s+soon|stay\s+tuned|countdown|(24|48|72)\s*(h|hr|hrs|hours)|final\s+warning|ultimatum|deadline|"
    r"initial\s+access|selling\s+(access|db|database|data|logs|rdp|vpn|shell)|network\s+access|for\s+sale|"
    r"whmcs|cpanel|phpmyadmin|webmin|wp-admin|mikrotik|fortigate|admin\s+panel|control\s+panel)\b",
]

CYBER_REGEX = re.compile("|".join(CYBER_CONTEXT_PATTERNS), re.IGNORECASE)
NOISE_REGEX = re.compile("|".join(NON_CYBER_NOISE_PATTERNS), re.IGNORECASE)
TEASER_OR_PANEL_REGEX = re.compile("|".join(TEASER_OR_PANEL_PATTERNS), re.IGNORECASE)
PRIORITY_EMOJI_TEASER_REGEX = re.compile("\U0001F3AF|\u23f3|\u231b|\U0001F4A3|\u2620|\U0001F480|\U0001F51C|\u2694")


def matches_primary_target(text: str) -> bool:
    primary_rx, _, _, _, _, primary_tld_rx, _ = _build_dynamic_matchers()
    norm = normalize_text(text)
    return bool((primary_rx and primary_rx.search(norm)) or (primary_tld_rx and primary_tld_rx.search(norm)))


def detect_sector_entity(text: str, allow_generic: bool = True) -> str | None:
    _, entity_rxs, sector_ctx_rx, _, _, _, tld_rx = _build_dynamic_matchers()
    norm = normalize_text(text)
    for name, rx in entity_rxs.items():
        if rx.search(norm):
            return name
    if allow_generic and sector_ctx_rx and sector_ctx_rx.search(norm):
        if not tld_rx or tld_rx.search(norm) or matches_primary_target(norm):
            return load_targets().get("sector_name", "Sector")
    return None


def detect_target_countries(text: str) -> list[str]:
    _, _, _, primary_codes, all_codes, _, _ = _build_dynamic_matchers()
    norm = normalize_text(text)
    found = [c for c in primary_codes] if matches_primary_target(norm) else []
    for code in all_codes:
        if code not in found and re.search(rf"\.{code.lower()}\b", norm, re.IGNORECASE):
            found.append(code)
    return found


def matches_scope_cyber(text: str) -> bool:
    norm = normalize_text(text)
    if NOISE_REGEX.search(norm):
        return False
    in_scope = matches_primary_target(norm) or bool(detect_sector_entity(norm)) or bool(detect_target_countries(norm))
    return bool(in_scope and CYBER_REGEX.search(norm))


def matches_cyber_source(text: str) -> bool:
    norm = normalize_text(text)
    if matches_primary_target(norm):
        return True
    in_scope = bool(detect_sector_entity(norm)) or bool(detect_target_countries(norm))
    return bool(in_scope and (CYBER_REGEX.search(norm) or CYBER_SOURCE_SHORT_REGEX.search(norm) or TEASER_OR_PANEL_REGEX.search(norm)))


def build_ollama_prompt(raw_text: str) -> str:
    cfg = load_targets()
    org = cfg.get("organization_name") or "the monitored organization"
    countries = ", ".join(cfg.get("region_country_codes") or cfg.get("primary_country_codes") or ["any configured region"])
    return f"""You are a strict Cyber Threat Intelligence (CTI) classifier protecting {org} (region codes: {countries}).
Set "is_actual_cyber_incident" to TRUE for cyberattacks, data leaks, leaked files/dumps, ransomware, DDoS, defacement, APTs, or pre-attack threats ("Threat/Planned Attack").
Set it to FALSE ONLY for non-cyber topics (physical leaks, military strikes, politics, conferences).
Return ONLY a single valid JSON object:
{{
  "is_actual_cyber_incident": true or false,
  "relevant_to_scope": true or false,
  "is_primary_target": true or false,
  "source_language": "en" or "ar" or "ru" or "fa" or "other",
  "target_countries": [],
  "threat_actor": "Group/APT name or Unknown",
  "attack_type": "Threat/Planned Attack" | "Data Leak" | "Ransomware" | "DDoS" | "Defacement" | "APT/Espionage" | "Credentials/Stealer" | "Vulnerability/Exploit" | "Other",
  "target_sector": "Telecom" | "Government" | "Banking" | "Energy" | "ISP" | "Healthcare" | "Enterprise" | "Unknown",
  "summary_en": "1-2 concise English sentences.",
  "iocs": []
}}

Text:
{raw_text[:2800]}
"""