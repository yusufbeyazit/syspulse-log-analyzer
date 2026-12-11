import argparse
import json
import os
import sqlite3
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

from collector import DB_PATH, SCHEMA_SQL


def format_alert_text(alert: dict) -> str:
    """Format a pending alert row into a concise operational message."""
    sev = str(alert["severity"]).upper()
    return (
        f"[{sev}] {alert['host']} | {alert['rule_key']}\n"
        f"Özet: {alert['summary']}\n"
        f"İlk Müdahale: {alert['remediation_hint']}\n"
        f"Zaman (UTC): {alert['created_at']}"
    )


def _post_json(url: str, payload: dict, timeout: int = 10) -> tuple[bool, str]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                return True, f"HTTP {resp.status}"
            return False, f"HTTP {resp.status}"
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as exc:
        return False, str(exc)


def send_telegram(token: str, chat_id: str, text: str, timeout: int = 10) -> tuple[bool, str]:
    """Send an alert message via Telegram Bot API."""
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    return _post_json(url, {"chat_id": chat_id, "text": text}, timeout=timeout)


def send_webhook(url: str, alert: dict, text: str, timeout: int = 10) -> tuple[bool, str]:
    """Send an alert payload to a generic HTTP webhook endpoint."""
    payload = {
        "text": text,
        "host": alert["host"],
        "rule_key": alert["rule_key"],
        "severity": alert["severity"],
        "summary": alert["summary"],
        "remediation_hint": alert["remediation_hint"],
        "created_at": alert["created_at"],
    }
    return _post_json(url, payload, timeout=timeout)


def dispatch_alerts(db_path: Path = DB_PATH, dry_run: bool = False, timeout: int = 10) -> dict[str, object]:
    """Deliver unnotified alerts to configured channels and mark notified=1 only on 2xx success."""
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    webhook_url = os.environ.get("SYSPULSE_WEBHOOK_URL", "").strip()
    has_telegram = bool(token and chat_id)
    has_webhook = bool(webhook_url)

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.row_factory = sqlite3.Row
            conn.executescript(SCHEMA_SQL)
            rows = conn.execute(
                "SELECT id, created_at, host, rule_key, severity, summary, remediation_hint FROM alerts WHERE notified = 0 ORDER BY id ASC"
            ).fetchall()
            alerts = [dict(r) for r in rows]

            if dry_run or (not has_telegram and not has_webhook):
                mode = "dry_run" if dry_run else "unconfigured"
                for item in alerts:
                    print(f"--- [{mode.upper()}] Alert #{item['id']} ---")
                    print(format_alert_text(item))
                return {"pending": len(alerts), "sent": 0, "failed": 0, "mode": mode}

            sent = failed = 0
            for item in alerts:
                text = format_alert_text(item)
                outcomes: list[bool] = []
                if has_telegram:
                    ok, _ = send_telegram(token, chat_id, text, timeout=timeout)
                    outcomes.append(ok)
                if has_webhook:
                    ok, _ = send_webhook(webhook_url, item, text, timeout=timeout)
                    outcomes.append(ok)

                if outcomes and all(outcomes):
                    conn.execute("UPDATE alerts SET notified = 1 WHERE id = ?", (item["id"],))
                    sent += 1
                else:
                    failed += 1
            return {"pending": len(alerts), "sent": sent, "failed": failed, "mode": "live"}


def main() -> None:
    parser = argparse.ArgumentParser(description="Dispatch pending SysPulse alerts to Telegram or Webhook.")
    parser.add_argument("--db", type=Path, default=DB_PATH, help="SQLite database path.")
    parser.add_argument("--dry-run", action="store_true", help="Preview pending alerts without modifying notified status.")
    args = parser.parse_args()

    res = dispatch_alerts(db_path=args.db, dry_run=args.dry_run)
    print(f"Mode={res['mode']} | Pending={res['pending']} | Sent={res['sent']} | Failed={res['failed']}")


if __name__ == "__main__":
    main()
