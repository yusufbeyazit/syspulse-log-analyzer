import json, os, socket, sqlite3, subprocess
from datetime import datetime, timezone
from pathlib import Path
import psutil

DB_PATH = Path(__file__).parent / "data" / "syspulse.db"
CRITICAL_SERVICES = ("EventLog", "Dnscache", "Winmgmt", "Spooler")
LEVEL_MAP = {1: "Critical", 2: "Error", 3: "Warning"}

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS system_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collected_at TEXT NOT NULL,
    host TEXT NOT NULL,
    cpu_pct REAL NOT NULL,
    ram_pct REAL NOT NULL,
    disk_pct REAL NOT NULL,
    critical_services_down TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_metrics_host_time ON system_metrics(host, collected_at);
CREATE TABLE IF NOT EXISTS event_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_record_id INTEGER NOT NULL,
    occurred_at TEXT NOT NULL,
    host TEXT NOT NULL,
    log_name TEXT NOT NULL,
    provider TEXT NOT NULL,
    event_id INTEGER NOT NULL,
    level TEXT NOT NULL,
    message_summary TEXT NOT NULL,
    is_synthetic INTEGER NOT NULL DEFAULT 0,
    UNIQUE(host, log_name, event_record_id)
);
CREATE INDEX IF NOT EXISTS idx_events_host_time ON event_logs(host, occurred_at);
CREATE INDEX IF NOT EXISTS idx_events_code ON event_logs(event_id, occurred_at);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    host TEXT NOT NULL,
    rule_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    remediation_hint TEXT NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint_time ON alerts(fingerprint, created_at);
"""

PS_QUERY = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    "$e=Get-WinEvent -FilterHashtable @{LogName='System','Application';Level=1,2,3;"
    "StartTime=(Get-Date).AddHours(-24)} -ErrorAction SilentlyContinue |"
    "Select-Object RecordId,LogName,ProviderName,Id,Level,Message,"
    "@{n='OccurredAt';e={$_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}};"
    "ConvertTo-Json -InputObject @($e) -Depth 2 -Compress"
)

def check_down_services() -> str:
    down = []
    for name in CRITICAL_SERVICES:
        try:
            if psutil.win_service_get(name).status() != "running":
                down.append(name)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            down.append(f"{name}:unavailable")
    return ",".join(down)

def fetch_win_events() -> list[dict]:
    res = subprocess.run(["powershell.exe", "-NoProfile", "-Command", PS_QUERY], capture_output=True, text=True, encoding="utf-8", errors="replace", check=True)
    raw = res.stdout.strip()
    if not raw or raw == "null":
        return []
    data = json.loads(raw)
    return [data] if isinstance(data, dict) else [r for r in data if r]

def main() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    host = socket.gethostname()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    drive = os.environ.get("SystemDrive", "C:") + "\\"
    with sqlite3.connect(DB_PATH) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.execute(
            "INSERT INTO system_metrics (collected_at,host,cpu_pct,ram_pct,disk_pct,critical_services_down) VALUES (?,?,?,?,?,?)",
            (now, host, psutil.cpu_percent(interval=0.5), psutil.virtual_memory().percent, psutil.disk_usage(drive).percent, check_down_services()),
        )
        rows = [(e["RecordId"], e["OccurredAt"], host, e["LogName"], e.get("ProviderName") or "Unknown", e["Id"], LEVEL_MAP.get(e.get("Level"), str(e.get("Level"))), " ".join((e.get("Message") or "").split())[:300], 0) for e in fetch_win_events() if e.get("RecordId") is not None]
        before = conn.total_changes
        conn.executemany("INSERT OR IGNORE INTO event_logs (event_record_id,occurred_at,host,log_name,provider,event_id,level,message_summary,is_synthetic) VALUES (?,?,?,?,?,?,?,?,?)", rows)
        inserted = conn.total_changes - before
    print(f"Host={host} | Metrics=+1 | Events scanned={len(rows)}, inserted={inserted} | DB={DB_PATH}")

if __name__ == "__main__":
    main()
