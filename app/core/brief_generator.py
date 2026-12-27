import os, re, requests

H = "http" + "://"
OLLAMA_URL = os.getenv("OLLAMA_URL", H + "host.docker.internal:11434/api/generate")
BRIEF_MODEL = os.getenv("BRIEF_MODEL", "aya-expanse:8b")
FALLBACK_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")
BRIEF_LANGUAGE = os.getenv("BRIEF_LANGUAGE", "en").strip().lower()


def _build_hudson_rock_brief(doc: dict) -> str:
    summary = str(doc.get("summary_en") or "")
    entity = str(doc.get("monitored_entity") or "Monitored Domain")
    iocs = doc.get("iocs") or []
    dom_m = re.search(r"for\s+([A-Za-z0-9.-]+\.[A-Za-z]{2,15})", summary)
    domain = dom_m.group(1) if dom_m else (iocs[0] if iocs else entity)
    d_emp = re.search(r"\+(\d+)\s+employees?", summary, re.IGNORECASE)
    d_usr = re.search(r"\+(\d+)\s+users?", summary, re.IGNORECASE)
    tot_m = re.search(r"total\s+(\d+)\s+emp\s*/\s*(\d+)\s+usr", summary, re.IGNORECASE)
    deltas = ([f"+{d_emp.group(1)} employee(s)"] if d_emp else []) + ([f"+{d_usr.group(1)} user(s)"] if d_usr else [])
    tot_txt = f" (historical total: {tot_m.group(1)} emp / {tot_m.group(2)} usr)" if tot_m else ""
    return (
        "\U0001F4CB **Analyst Quick Brief (Infostealer Telemetry):**\n"
        f"\u2022 **What happened:** Hudson Rock (intelligence source, not threat actor) reported new stealer logs for `{domain}` ({entity}): **{' & '.join(deltas) or 'telemetry update'}**{tot_txt}.\n"
        f"\u2022 **Impact:** Compromised credentials/cookies from infected endpoints — not necessarily a direct server breach.\n"
        f"\u2022 **Action:** Review suspicious logins for `{domain}`, enforce MFA, and rotate affected employee credentials."
    )

def _build_bgp_brief(doc: dict) -> str:
    iocs = ", ".join((doc.get("iocs") or [])[:6]) or "N/A"
    return (
        "\U0001F4CB **Analyst Quick Brief (BGP / RPKI):**\n"
        f"\u2022 **What happened:** RIPEstat detected a `{doc.get('attack_type', 'BGP')}` routing anomaly on **{doc.get('monitored_entity', 'Monitored ASN')}**: {doc.get('summary_en', '')}\n"
        f"\u2022 **Affected Resources:** `{iocs}`\n"
        f"\u2022 **Action:** Confirm immediately with NOC/Core Routing whether this is planned maintenance or an unauthorized hijack/withdrawal."
    )

def generate_incident_brief(doc: dict, artifact_name: str = "") -> str:
    if not doc:
        return ""
    if doc.get("_exec_brief") and not artifact_name:
        return doc["_exec_brief"]
    if doc.get("source_type") == "ripestat_bgp":
        doc["_exec_brief"] = _build_bgp_brief(doc)
        return doc["_exec_brief"]
    if doc.get("source_type") == "hudson_rock":
        doc["_exec_brief"] = _build_hudson_rock_brief(doc)
        return doc["_exec_brief"]

    iocs = ", ".join((doc.get("iocs") or [])[:8]) or "None"
    lang_label = "Arabic" if BRIEF_LANGUAGE == "ar" else "English"
    file_hint = f"\nAttached Filename: {artifact_name}" if artifact_name else ""
    prompt = (
        f"You are a senior SOC analyst writing a concise executive brief in clear {lang_label}.\n"
        "RULES: Only cite facts explicitly present below; never invent leaked fields. Output exactly 3 short bullets (What happened, Data/Artifact details, Immediate SOC check).\n\n"
        f"Type: {doc.get('attack_type')} | Severity: {doc.get('severity')} | Entity: {doc.get('monitored_entity')}\n"
        f"Actor: {doc.get('threat_actor')} | Source: {doc.get('source_name')} | IOCs: {iocs}{file_hint}\n"
        f"Summary: {doc.get('summary_en', '')}\nContext: {' '.join(str(doc.get('raw_text') or '').split())[:1400]}\n"
    )
    text = ""
    for model in (BRIEF_MODEL, FALLBACK_MODEL):
        try:
            r = requests.post(OLLAMA_URL, json={"model": model, "prompt": prompt, "stream": False, "keep_alive": "10m", "options": {"temperature": 0.1, "num_ctx": 4096, "num_predict": 260}}, timeout=45)
            if r.status_code == 200 and len((r.json().get("response") or "").strip()) >= 30:
                text = r.json()["response"].strip()
                break
        except Exception as e:
            print(f"[-] Brief generation failed on {model}: {e}")
    if not text:
        text = f"\u2022 **What happened:** `{doc.get('severity')}` `{doc.get('attack_type')}` alert targeting `{doc.get('monitored_entity')}`.\n\u2022 **Details:** {str(doc.get('summary_en') or '')[:260]}\n\u2022 **Action:** Review IOCs (`{iocs[:120]}`)."
    formatted = f"\U0001F4CB **Analyst Quick Brief:**\n{text}"[:3500]
    if not artifact_name:
        doc["_exec_brief"] = formatted
    return formatted