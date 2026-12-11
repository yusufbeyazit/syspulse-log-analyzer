import argparse
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from collector import DB_PATH, SCHEMA_SQL

SYNTHETIC_HOST_PREFIX = "NDC-"

HEALTHY_HOSTS = (
    ("NDC-AD-01", 18.0, 48.0, 52.0),
    ("NDC-AD-02", 16.5, 46.0, 51.0),
    ("NDC-SCCM-01", 29.0, 61.0, 66.0),
    ("NDC-IPC-01", 12.0, 38.0, 44.0),
    ("NDC-IPC-02", 14.0, 41.0, 46.0),
    ("NDC-NGINX-01", 24.0, 44.0, 49.0),
    ("NDC-FILE-01", 21.0, 52.0, 68.0),
    ("NDC-ERP-01", 34.0, 64.0, 61.0),
    ("NDC-BACKUP-01", 27.0, 55.0, 71.0),
)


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
    """Seed a 14-host 24h synthetic enterprise fleet (3 critical, 2 warning, 9 healthy)."""
    now = (now_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    conn.execute("DELETE FROM system_metrics WHERE host LIKE ?", (f"{SYNTHETIC_HOST_PREFIX}%",))
    conn.execute("DELETE FROM event_logs WHERE is_synthetic = 1 OR host LIKE ?", (f"{SYNTHETIC_HOST_PREFIX}%",))

    offsets = list(range(1440, 0, -120)) + [1]  # 13 points across 24 hours
    metrics_rows: list[tuple] = []

    for idx, mins in enumerate(offsets):
        is_latest = idx == len(offsets) - 1

        # 1. CRITICAL: NDC-DISK-01 (Disk climbs to 93.4% + bad block I/O)
        disk_val = 93.4 if is_latest else round(74.0 + idx * 0.9, 1)
        metrics_rows.append((_ts(now, mins), "NDC-DISK-01", 22.0 + (idx % 4) * 1.4, 46.0 + (idx % 3), disk_val, ""))

        # 2. CRITICAL: NDC-APP-02 (CPU z-score spike to 89.5% + Spooler,Winmgmt down)
        app_cpu = 89.5 if is_latest else round(15.2 + ((idx * 7) % 5) * 0.9, 1)
        down = "Spooler,Winmgmt" if is_latest else ""
        metrics_rows.append((_ts(now, mins), "NDC-APP-02", app_cpu, 52.0 + (idx % 4), 48.2, down))

        # 3. CRITICAL: NDC-SQL-03 (RAM critical z-score spike to 94.2% + Event 41/6008)
        sql_ram = 94.2 if is_latest else round(63.0 + (idx % 4) * 1.2, 1)
        metrics_rows.append((_ts(now, mins), "NDC-SQL-03", 32.0 + (idx % 3) * 1.8, sql_ram, 70.5, ""))

        # 4. WARNING: NDC-FILE-02 (Disk high 86.4%)
        file2_disk = 86.4 if is_latest else round(76.0 + idx * 0.8, 1)
        metrics_rows.append((_ts(now, mins), "NDC-FILE-02", 19.5 + (idx % 3), 51.0 + (idx % 3), file2_disk, ""))

        # 5. WARNING: NDC-ERP-02 (Normal resources, repeated Event ID 1000 app fault)
        metrics_rows.append((_ts(now, mins), "NDC-ERP-02", 26.0 + (idx % 4) * 1.5, 58.0 + (idx % 4), 62.0, ""))

        # 6-14. HEALTHY: 9 stable servers
        for h_idx, (host, base_cpu, base_ram, base_disk) in enumerate(HEALTHY_HOSTS):
            cpu = round(base_cpu + ((idx + h_idx) % 5) * 1.1, 1)
            ram = round(base_ram + ((idx + h_idx) % 4) * 0.8, 1)
            disk = round(base_disk + (idx % 3) * 0.2, 1)
            metrics_rows.append((_ts(now, mins), host, cpu, ram, disk, ""))

    conn.executemany(
        "INSERT INTO system_metrics (collected_at, host, cpu_pct, ram_pct, disk_pct, critical_services_down) VALUES (?, ?, ?, ?, ?, ?)",
        metrics_rows,
    )

    event_rows = [
        # Critical incident events
        (900001001, _ts(now, 85), "NDC-DISK-01", "System", "disk", 7, "Error", "The device, \\Device\\Harddisk0\\DR0, has a bad block.", 1),
        (900001006, _ts(now, 78), "NDC-DISK-01", "System", "disk", 7, "Critical", "Unrecoverable bad block failure detected on \\Device\\Harddisk0\\DR0.", 1),
        (900001002, _ts(now, 45), "NDC-DISK-01", "System", "disk", 7, "Error", "The device, \\Device\\Harddisk0\\DR0, has a bad block.", 1),
        (900001003, _ts(now, 18), "NDC-DISK-01", "System", "disk", 7, "Error", "The device, \\Device\\Harddisk0\\DR0, has a bad block.", 1),
        (900001004, _ts(now, 12), "NDC-DISK-01", "System", "disk", 51, "Warning", "An error was detected on device \\Device\\Harddisk0\\DR0 during a paging operation.", 1),
        (900001005, _ts(now, 5), "NDC-DISK-01", "System", "disk", 51, "Warning", "An error was detected on device \\Device\\Harddisk0\\DR0 during a paging operation.", 1),
        (900002005, _ts(now, 140), "NDC-APP-02", "System", "Service Control Manager", 7031, "Critical", "Critical failure loop on Print Spooler and WMI host services.", 1),
        (900002001, _ts(now, 25), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Print Spooler service terminated unexpectedly. It has done this 1 time(s).", 1),
        (900002002, _ts(now, 20), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Print Spooler service terminated unexpectedly. It has done this 2 time(s).", 1),
        (900002003, _ts(now, 14), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Windows Management Instrumentation service terminated unexpectedly.", 1),
        (900002004, _ts(now, 6), "NDC-APP-02", "System", "Service Control Manager", 7031, "Error", "The Windows Management Instrumentation service terminated unexpectedly.", 1),
        (900003001, _ts(now, 15), "NDC-SQL-03", "System", "Microsoft-Windows-Kernel-Power", 41, "Critical", "The system has rebooted without cleanly shutting down first.", 1),
        (900003002, _ts(now, 14), "NDC-SQL-03", "System", "EventLog", 6008, "Error", "The previous system shutdown at 02:14:09 UTC was unexpected.", 1),
        (900003003, _ts(now, 12), "NDC-SQL-03", "System", "Microsoft-Windows-Kernel-Power", 41, "Critical", "The system rebooted unexpectedly after a hardware watchdog reset.", 1),
        # Warning incident events (NDC-ERP-02)
        (900004001, _ts(now, 95), "NDC-ERP-02", "Application", "Application Error", 1000, "Error", "Faulting application name: erp_sync_agent.exe, faulting module: ntdll.dll", 1),
        (900004002, _ts(now, 40), "NDC-ERP-02", "Application", "Application Error", 1000, "Error", "Faulting application name: erp_sync_agent.exe, faulting module: ntdll.dll", 1),
        (900004003, _ts(now, 10), "NDC-ERP-02", "Application", "Application Error", 1000, "Error", "Faulting application name: erp_sync_agent.exe, faulting module: ntdll.dll", 1),
    ]

    # Benign background warnings across 24h on healthy hosts (non-rule Event IDs -> zero false alerts)
    benign_schedule = [
        (900010001, 1340, "NDC-AD-01", "System", "Microsoft-Windows-DNS-Client", 1014, "Name resolution timed out briefly on secondary resolver."),
        (900010002, 1210, "NDC-SCCM-01", "System", "Microsoft-Windows-DistributedCOM", 10016, "Local Activation permission notice for COM Server."),
        (900010003, 1090, "NDC-IPC-01", "System", "Microsoft-Windows-Time-Service", 129, "NtpClient time synchronization retry succeeded."),
        (900010004, 980, "NDC-NGINX-01", "Application", "DockerEngine", 100, "Container healthcheck latency exceeded 500ms once."),
        (900010005, 860, "NDC-FILE-01", "System", "Microsoft-Windows-DNS-Client", 1014, "Transient DNS query retry resolved via primary."),
        (900010006, 740, "NDC-AD-02", "System", "Microsoft-Windows-DistributedCOM", 10016, "Local Activation permission notice for COM Server."),
        (900010007, 620, "NDC-IPC-02", "System", "Microsoft-Windows-Time-Service", 129, "NtpClient periodic sync completed after retry."),
        (900010008, 500, "NDC-ERP-01", "Application", "MSSQLSERVER", 17892, "Single logon trigger warning resolved automatically."),
        (900010009, 390, "NDC-BACKUP-01", "Application", "VSS", 8229, "Volume Shadow Copy snapshot completed after retry."),
        (900010010, 270, "NDC-SCCM-01", "System", "Microsoft-Windows-DNS-Client", 1014, "Transient DNS client timeout during distribution check."),
        (900010011, 160, "NDC-AD-01", "System", "Microsoft-Windows-DistributedCOM", 10016, "Local Activation permission notice for COM Server."),
    ]
    for rec_id, mins, host, log_name, provider, eid, msg in benign_schedule:
        event_rows.append((rec_id, _ts(now, mins), host, log_name, provider, eid, "Warning", msg, 1))

    conn.executemany(
        "INSERT OR IGNORE INTO event_logs (event_record_id, occurred_at, host, log_name, provider, event_id, level, message_summary, is_synthetic) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        event_rows,
    )
    return {"hosts": 14, "metrics_inserted": len(metrics_rows), "events_inserted": len(event_rows)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed or reset a 14-host synthetic fleet in SysPulse SQLite (opt-in demo/test harness).")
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
                print(f"Synthetic fleet seeded | hosts={res['hosts']} | metrics=+{res['metrics_inserted']} | events=+{res['events_inserted']} | DB={args.db}")


if __name__ == "__main__":
    main()
