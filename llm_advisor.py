import json
import os
import re
import urllib.error
import urllib.request
from typing import Iterable

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
WIN_USER_PATH_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\\s\"'<>|]+)", re.IGNORECASE)
USER_FIELD_RE = re.compile(r"((?:User|Account Name|Kullanıcı)\s*:\s*)(\S+)", re.IGNORECASE)


def sanitize_text(text: str, known_hosts: Iterable[str] = ()) -> str:
    """Scrub hostnames, IPv4 addresses, MAC addresses, emails, and Windows usernames."""
    cleaned = text or ""
    cleaned = EMAIL_RE.sub("[EMAIL]", cleaned)
    cleaned = IPV4_RE.sub("[IP]", cleaned)
    cleaned = MAC_RE.sub("[MAC]", cleaned)
    cleaned = WIN_USER_PATH_RE.sub(r"\1[USER]", cleaned)
    cleaned = USER_FIELD_RE.sub(r"\1[USER]", cleaned)

    hosts = sorted({h.strip() for h in known_hosts if h and h.strip()}, key=len, reverse=True)
    for host in hosts:
        cleaned = re.sub(re.escape(host), "[HOST]", cleaned, flags=re.IGNORECASE)
    return cleaned


def build_masked_incident_payload(
    alert: dict,
    recent_events: list[dict],
    known_hosts: Iterable[str] = (),
    lang: str = "en",
) -> str:
    """Build a PII-scrubbed incident bundle safe to inspect before external LLM calls."""
    hosts = list(known_hosts)
    if alert.get("host"):
        hosts.append(str(alert["host"]))

    is_tr = lang == "tr"
    if is_tr:
        lines = [
            f"Kural: {alert.get('rule_key', 'unknown')} | Seviye: {alert.get('severity', 'unknown')} | Sunucu: [HOST]",
            f"Özet: {sanitize_text(str(alert.get('summary', '')), hosts)}",
            f"Kural Önerisi: {sanitize_text(str(alert.get('remediation_hint', '')), hosts)}",
            "Son İlişkili Olaylar (Maks 5):",
        ]
    else:
        lines = [
            f"Rule: {alert.get('rule_key', 'unknown')} | Severity: {alert.get('severity', 'unknown')} | Host: [HOST]",
            f"Summary: {sanitize_text(str(alert.get('summary', '')), hosts)}",
            f"Rule Hint: {sanitize_text(str(alert.get('remediation_hint', '')), hosts)}",
            "Recent Related Events (Max 5):",
        ]

    if not recent_events:
        lines.append("- Olay kaydı yok." if is_tr else "- No related events.")
    else:
        src_lbl = "Kaynak" if is_tr else "Source"
        for ev in recent_events[:5]:
            msg = sanitize_text(str(ev.get("message_summary", "")), hosts)
            lines.append(
                f"- [{ev.get('level', '')}] EventID={ev.get('event_id', '')} | "
                f"{src_lbl}={ev.get('provider', '')} | {msg}"
            )
    return "\n".join(lines)


def _post_json(url: str, payload: dict, headers: dict[str, str], timeout: int) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def summarize_incident(masked_payload: str, timeout: int = 15, lang: str = "en") -> tuple[bool, str]:
    """Summarize a pre-masked incident via opt-in Gemini or OpenAI REST API."""
    is_tr = lang == "tr"
    if is_tr:
        prompt = (
            "Sen kıdemli bir Windows ve veri merkezi sistem mühendisisin. "
            "Aşağıdaki maskelenmiş olay özetine göre olası kök nedeni ve ilk 3 somut müdahale adımını "
            "Türkçe olarak en fazla 6 kısa satırda yaz:\n\n"
            f"{masked_payload}"
        )
    else:
        prompt = (
            "You are a senior Windows and datacenter systems engineer. "
            "Based on the masked incident summary below, state the likely root cause and top 3 actionable "
            "remediation steps in at most 6 concise lines:\n\n"
            f"{masked_payload}"
        )

    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if gemini_key:
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
        body = {"contents": [{"parts": [{"text": prompt}]}]}
        try:
            data = _post_json(url, body, {}, timeout)
            text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            return True, text
        except urllib.error.HTTPError as exc:
            return False, f"Gemini API HTTP hatası: {exc.code}" if is_tr else f"Gemini API HTTP error: {exc.code}"
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, json.JSONDecodeError) as exc:
            return False, f"Gemini API çağrısı başarısız: {type(exc).__name__}" if is_tr else f"Gemini API call failed: {type(exc).__name__}"

    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if openai_key:
        url = "https://api.openai.com/v1/chat/completions"
        body = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": prompt}], "temperature": 0.2}
        try:
            data = _post_json(url, body, {"Authorization": f"Bearer {openai_key}"}, timeout)
            text = data["choices"][0]["message"]["content"].strip()
            return True, text
        except urllib.error.HTTPError as exc:
            return False, f"OpenAI API HTTP hatası: {exc.code}" if is_tr else f"OpenAI API HTTP error: {exc.code}"
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError, json.JSONDecodeError) as exc:
            return False, f"OpenAI API çağrısı başarısız: {type(exc).__name__}" if is_tr else f"OpenAI API call failed: {type(exc).__name__}"

    if is_tr:
        return False, "API anahtarı tanımlı değil (GEMINI_API_KEY veya OPENAI_API_KEY). Deterministik kural sözlüğü çevrimdışı çalışmaya devam eder."
    return False, "API key not set (GEMINI_API_KEY or OPENAI_API_KEY). Deterministic rules continue to run offline."
