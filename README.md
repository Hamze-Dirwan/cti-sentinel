# CTI Sentinel — Automated Multi-Source Threat Intelligence Platform

A self-hosted, Dockerized **Cyber Threat Intelligence (CTI)** engine that monitors Telegram channels, dark-web `.onion` leak sites, ransomware trackers, Certificate Transparency logs, BGP/RPKI routing tables, and OSINT feeds—using **local LLMs (Ollama)** for triage, **OpenSearch** for indexing, and a **private Telegram BotOps control plane** for SOC workflows.

> **Bring-Your-Own-Targets Design:** Zero hardcoded organizations, channels, `.onion` links, or credentials are included in this repository. All targeting rules, ASNs, domains, and feeds are supplied by the operator in a gitignored `config/targets.json`.

---

## Architecture

```mermaid
flowchart LR
    subgraph Collectors["Multi-Lane Collectors"]
        TG["Telegram Listener<br/>(Real-time + 4-Lang OCR +<br/>Safe XLSX/CSV/ZIP Peek)"]
        DF["Dark Web & Forums<br/>(Tor SOCKS5 Parallel +<br/>Dead-Host Cooldown)"]
        BGP["RIPEstat BGP / RPKI<br/>(ASN, Prefix Hijack,<br/>DNS-to-ASN Shifts)"]
        OSINT["OSINT & Phishing<br/>(Ransomware, CISA KEV,<br/>crt.sh, urlscan, Hudson Rock,<br/>OpenPhish, OTX, IODA)"]
    end

    subgraph Engine["Triage & Enrichment Pipeline"]
        NORM["CTI Refang & Normalizer<br/>([.] / hxxp / Unicode)"]
        LLM["Local Ollama LLM<br/>(Structured JSON Triage +<br/>Deterministic Guardrails)"]
        DEDUPE["SQLite Dedupe &<br/>36h Incident Memory"]
    end

    subgraph Storage["Storage & Delivery"]
        OS["OpenSearch +<br/>Dashboards"]
        VAULT["Telegram Alert Topics<br/>(Primary / Sector / IOCs)"]
        BOT["Private DM Bot Panel<br/>(/scan, /search, /watch,<br/>/brief, /iocs)"]
        SIEM["Daily SIEM Pack<br/>(CSV, Blocklists & CDB ZIP)"]
    end

    TG --> NORM
    DF --> NORM
    BGP --> OS
    OSINT --> NORM
    NORM --> DEDUPE --> LLM --> OS
    OS --> VAULT
    OS --> BOT
    OS --> SIEM
```

---

## Key Engineering Highlights

* **Multi-Lane Async Scheduling (`asyncio` + `ThreadPoolExecutor`):** Separates real-time Telegram ingestion, 5-minute dark-forum fast lanes, 10-minute BGP/RPKI checks, and parallel Tor scraping (with automatic 2-hour dead-host cooldowns) so slow external feeds never block urgent alerts.
* **Zero-Macro In-Memory Leak Inspection (`telegram_listener.py`):** Safely inspects attached `.xlsx`, `.csv`, `.tsv`, and `.zip` leak dumps in memory via pure XML/archive parsing (`zipfile` + `xml.etree.ElementTree`)—extracting sheet names, row counts, and column headers without writing to disk or executing macros.
* **36-Hour Cross-Channel Incident Memory:** Links follow-up dump files dropped hours after an initial breach announcement (even with minimal captions) back to the active incident using SQLite context and OpenSearch IOC lookups.
* **CTI Defang/Refang Normalization (`keywords.py`):** Automatically refangs obfuscated indicators (`target[.]com`, `hxxps://...`, `203(.)0(.)113(.)5`, `user[@]domain[dot]com`) before matching watchlists and extracting SIEM-ready IOCs.
* **BGP Hijack & RPKI Route Monitoring (`bgp_monitor.py`):** Polls RIPEstat every 10 minutes for ASN prefix withdrawals, RIS visibility drops, unauthorized origin ASNs, RPKI `invalid` states, and live DNS-to-ASN shifts.
* **Hallucination-Proof Briefings (`brief_generator.py`):** Uses deterministic templates for numeric telemetry (BGP/RPKI and Hudson Rock infostealer deltas) and strictly grounded local LLM prompts for unstructured breach posts.
* **Automated SIEM & Firewall Exports (`ioc_exporter.py`):** Generates daily ZIP packs containing analyst review CSVs, plain IP/domain/hash blocklists, CVE watchlists, and Wazuh/OSSEC-ready CDB `key:value` lists—while automatically excluding victim domains and shared cloud infrastructure.
* **Live MITRE ATT&CK STIX 2.1 + MISP Galaxy Enrichment (pt_ttps.py):** Dynamically downloads and caches official Enterprise, Mobile, and ICS MITRE ATT&CK STIX 2.1 bundles cross-linked with MISP Threat Actor Galaxy (zero hardcoded APT tables)—automatically enriching alerts with kill-chain-balanced TTPs and powering on-demand /apt kill-chain dossiers.
* **Private BotOps Control Plane (`bot_panel.py` / `vault_commands.py`):** Members-only private DM panel supporting `/scan` (concurrent live lookup across OpenSearch, Hudson Rock, `crt.sh`, `urlscan.io`, Shodan InternetDB/CVEDB, and ThreatFox), `/search`, `/watch_add`, `/brief`, and `/iocs` while keeping group alert topics noise-free.

---

## Quick Start

### Prerequisites
* Docker & Docker Compose
* Local [Ollama](https://ollama.com/) instance (`ollama pull qwen2.5:3b` and optionally `ollama pull aya-expanse:8b`)
* A Telegram account (`TG_API_ID` / `TG_API_HASH` from `my.telegram.org`) and a Bot token from `@BotFather`

### 1. Configure Environment & Targets
```bash
git clone https://github.com/Hamze-Dirwan/cti-sentinel.git
cd cti-sentinel

cp .env.example .env
cp config/targets.example.json config/targets.json
```
Edit `.env` with your Telegram credentials and optional API keys, and populate `config/targets.json` with your organization's domains, keywords, ASNs/prefixes, and RSS feeds.

### 2. Authenticate Telegram Session (One-Time)
```bash
docker compose run --rm cti-engine python auth_setup.py
```

### 3. Launch the Stack
```bash
docker compose up -d --build
```
* **OpenSearch API:** `http://127.0.0.1:9200`
* **OpenSearch Dashboards:** `http://127.0.0.1:5601`
* **Telegram Control Panel:** Message your bot privately and send `/menu` (or type `/panel` in your alert group).

---

## Private Bot Commands

| Command | Description |
| :--- | :--- |
| `/menu` | Opens the interactive inline-button control panel |
| `/status` | Live health check of OpenSearch, Ollama, Tor proxy & active sensors |
| `/brief` | 24-hour executive summary separating confirmed attacks from infostealer telemetry |
| `/alerts` / `/sector` | Latest primary-target or sector-wide attacks and leaks |
| `/scan <domain\|ip\|cve>` | Concurrent live enrichment (OpenSearch, Shodan, Hudson Rock, crt.sh, urlscan, ThreatFox) |
| `/search <term>` | Full-text and IOC wildcard search across OpenSearch |
| `/watch_add` / `/watch_del` | Dynamically add or remove monitored domains & keywords |
| `/iocs [days]` | Builds and delivers the CSV + SIEM CDB blocklist ZIP |

---

## Security & OPSEC Design

* **Read-Only Quarantine:** Downloaded dark-web text artifacts are written to a `noexec,nosuid,nodev` `tmpfs` mount (`/tmp/quarantine`) with magic-byte filtering and binary/archive blocking.
* **Non-Root Container:** `cti-engine` runs as an unprivileged `ctiuser` account.
* **Local-Only AI:** Threat data is processed on your own Ollama instance—no raw breach text is sent to third-party cloud LLM APIs.
* **Disclaimer:** This project is built strictly for **defensive threat intelligence, brand protection, and SOC monitoring**. Users are responsible for complying with applicable laws and platform terms of service.

## License
MIT License — see [LICENSE](LICENSE).