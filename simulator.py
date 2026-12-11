import argparse
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from collector import DB_PATH, SCHEMA_SQL

SYNTHETIC_HOST_PREFIX = "NDC-"


def _ts(now_dt: datetime, minutes_ago: int) -> str:
    return (now_dt - timedelta(minutes=minutes_ago)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def reset_synthetic(conn: sqlite3.Connection) -> dict[str, int]:
    """Delete only synthetic NDC-* rows and synthetic event logs, preserving real host records."""
    m_del = conn.execute("DELETE FROM system_metrics WHERE host LIKE ?", (f"{SYNTHETIC_HOST_PREFIX}%",)).rowcount
    e_del = conn.execute(
        "DELETE FROM event_logs WHERE is_synthetic = 1 OR host LIKE ?",
        (f"{SYNTHETIC_HOST_PREFIX}%",),
    ).rowcount
    a_del = conn.execute("DELETE FROM alerts WHERE host LIKE ?", (f"{SYNTHETIC_HOST_PREFIX}%",)).rowcount
    return {"metrics_deleted": m_del, "events_deleted": e_del, "alerts_deleted": a_del}


def seed_scenarios(conn: sqlite3.Connection, now_dt: datetime | None = None) -> dict[str, int]:
    """Seed three realistic NDC server fault scenarios into SQLite without touching real hosts."""
    now = (now_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    conn.execute("DELETE FROM system_metrics WHERE host LIKE ?", (f"{SYNTHETIC_HOST_PREFIX}%",))
    conn.execute("DELETE FROM event_logs WHERE is_synthetic = 1 OR host LIKE ?", (f"{SYNTHETIC_HOST_PREFIX}%",))

    metrics_rows: list[tuple] = []
    # NDC-DISK-01: Disk exhaustion + Disk I/O bad block / paging errors (Event ID 7, 51)
    for idx, mins in enumerate(range(240, 29, -30)):
        metrics_rows.append((_ts(now, mins), "NDC-DISK-01", 21.0 + (idx % 4) * 1.4, 45.0 + (idx % 3), 61.0 + idx * 0.7, ""))
    metrics_rows.append((_ts(now, 1), "NDC-DISK-01", 28.4, 49.2, 93.4, ""))

    # NDC-APP-02: CPU statistical spike + crashed critical services + Event ID 7031 loop
    app_cpu_baseline = [15.2, 17.8, 16.4, 19.1, 18.0, 16.9, 17.5, 18.6]
    for idx, mins in enumerate(range(240, 29, -30)):
        metrics_rows.append((_ts(now, mins), "NDC-APP-02", app_cpu_baseline[idx], 51.0 + (idx % 4), 48.0, ""))
    metrics_rows.append((_ts(now, 1), "NDC-APP-02", 89.5, 58.3, 48.2, "Spooler,Winmgmt"))

    # NDC-SQL-03: RAM critical + unexpected shutdown/reboot (Event ID 41, 6008)
    for idx, mins in enumerate(range(240, 29, -30)):
        metrics_rows.append((_ts(now, mins), "NDC-SQL-03", 31.0 + (idx % 3) * 1.8, 63.0 + (idx % 4) * 1.2, 70.0, ""))
    metrics_rows.append((_ts(now, 1), "NDC-SQL-03", 41.2, 94.2, 70.5, ""))

    conn.executemany(
        "INSERT INTO system_metrics (collected_at, host, cpu_pct, ram_pct, disk_pct, critical_services_down) VALUES (?, ?, ?, ?, ?, ?)",
        metrics_rows,
    )

    event_rows = [
        (900001001, _ts(now, 45), "NDC-DISK-01", "System", "disk", 7, "Error", "The device, \\Device\\Harddisk0\\DR0, has a bad block.", 1),
        (900001002, _ts(now, 32), "NDC-DISK-01", "System", "disk", 7, "Error", "The device, \\Device\\Harddisk0\\DR0, has a bad block.", 1),
        (900001003, _ts(now, 18), "NDC-DISK-01", "System", "disk", 7, "Error", "The device, \\Device\\Harddisk0\\DR0, has a bad block.", 1),
        (900001004, _ts(now, 12), "NDC-DISK-01", "System", "disk", 51, "Warning", "An error was detected on device \\Device\\Harddisk0\\DR0 during a paging operation.", 1),
        (900001005, _ts(now, 5), "NDC-DISK-01", "System", "disk", 51, "Warning", "An error was detected on device \\Device\\Harddisk0\\DR0 during a paging operation.", 1),
        (900002001, _ts(now, 25), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Print Spooler service terminated unexpectedly. It has done this 1 time(s).", 1),
        (900002002, _ts(now, 20), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Print Spooler service terminated unexpectedly. It has done this 2 time(s).", 1),
        (900002003, _ts(now, 14), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Windows Management Instrumentation service terminated unexpectedly.", 1),
        (900002004, _ts(now, 6), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Windows Management Instrumentation service terminated unexpectedly.", 1),
        (900003001, _ts(now, 15), "NDC-SQL-03", "System", "Microsoft-Windows-Kernel-Power", 41, "Critical", "The system has rebooted without cleanly shutting down first.", 1),
        (900003002, _ts(now, 14), "NDC-SQL-03", "System", "EventLog", 6008, "Error", "The previous system shutdown at 02:14:09 on synthetic host was unexpected.", 1),
    ]
    conn.executemany(
        "INSERT OR IGNORE INTO event_logs (event_record_id, occurred_at, host, log_name, provider, event_id, level, message_summary, is_synthetic) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        event_rows,
    )
    return {"hosts": 3, "metrics_inserted": len(metrics_rows), "events_inserted": len(event_rows)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed or reset synthetic multi-server fault scenarios in SysPulse SQLite.")
    parser.add_argument("--db", type=Path, default=DB_PATH, help="SQLite database path.")
    parser.add_argument("--reset", action="store_true", help="Remove only synthetic NDC-* records and keep real host data.")
    args = parser.parse_args()

    args.db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(args.db)) as conn:
        with conn:
            conn.executescript(SCHEMA_SQL)
            if args.reset:
                res = reset_synthetic(conn)
                print(f"Synthetic reset complete | metrics=-{res['metrics_deleted']} | events=-{res['events_deleted']} | alerts=-{res['alerts_deleted']}")
            else:
                res = seed_scenarios(conn)
                print(f"Synthetic scenarios seeded | hosts={res['hosts']} | metrics=+{res['metrics_inserted']} | events=+{res['events_inserted']} | DB={args.db}")


if __name__ == "__main__":
    main()
