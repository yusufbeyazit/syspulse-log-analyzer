import argparse
import sqlite3
import statistics
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from collector import DB_PATH, SCHEMA_SQL

EVENT_RULES = {
    41: ("unexpected_shutdown_41", "critical", 1, "Kernel-Power beklenmedik kapanma", "UPS/güç kaynağını, sıcaklık loglarını ve C:\\Windows\\Minidump dosyalarını kontrol et."),
    6008: ("unexpected_reboot_6008", "critical", 1, "Beklenmedik önceki sistem kapanması", "Event ID 41, son Windows güncellemeleri ve donanım olaylarıyla korelasyon kur."),
    7031: ("service_crash_7031", "critical", 2, "Kritik Windows servisi çökme döngüsü", "Servis kurtarma ayarlarını, bağımlı servisleri ve Application Event ID 1000 kayıtlarını incele."),
    7034: ("service_crash_7034", "critical", 2, "Servis beklenmedik biçimde sonlandı", "Servis loglarını, olay saatindeki dağıtımları ve hesap yetkilerini doğrula."),
    7: ("disk_bad_block_7", "critical", 3, "Disk bozuk blok / I/O hatası", "SMART/RAID disk sağlığını kontrol et, yedekleri doğrula ve disk değişimi planla."),
    11: ("disk_controller_11", "critical", 3, "Disk denetleyici hatası", "HBA/SATA kablo, sürücü ve depolama kontrolcü loglarını incele."),
    51: ("disk_paging_51", "critical", 3, "Disk sayfalama I/O hatası", "Depolama gecikmesini, SMART verilerini ve olay günlüğündeki disk uyarılarını incele."),
    153: ("disk_io_retry_153", "critical", 3, "Disk I/O yeniden deneme uyarısı", "Depolama kuyruk uzunluğunu ve fiziksel disk/SAN bağlantısını kontrol et."),
    1000: ("app_fault_1000", "warning", 3, "Tekrarlayan uygulama çökmesi", "Hata veren modül (DLL) sürümünü ve son uygulama güncellemesini kontrol et."),
    2004: ("memory_exhaustion_2004", "warning", 1, "Sanal bellek tükenme uyarısı", "En çok bellek tüketen süreçleri ve disk belleği (pagefile) sınırlarını incele."),
}

DISK_WARN, DISK_CRIT = 85.0, 90.0
RAM_WARN, RAM_CRIT = 85.0, 92.0
CPU_CRIT = 95.0
ZSCORE_THRESHOLD = 3.0
ZSCORE_MIN_SAMPLES = 5
ZSCORE_MIN_ABS = 70.0


def utc_now_str(dt: datetime | None = None) -> str:
    """Format a UTC datetime as ISO-8601 string."""
    target = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return target.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_in_cooldown(conn: sqlite3.Connection, fingerprint: str, cooldown_minutes: int, now_dt: datetime) -> bool:
    """Return True if an alert with the same fingerprint exists inside the cooldown window."""
    cutoff = utc_now_str(now_dt - timedelta(minutes=cooldown_minutes))
    row = conn.execute(
        "SELECT 1 FROM alerts WHERE fingerprint = ? AND created_at >= ? LIMIT 1",
        (fingerprint, cutoff),
    ).fetchone()
    return row is not None


def record_alert(
    conn: sqlite3.Connection,
    host: str,
    rule_key: str,
    severity: str,
    summary: str,
    remediation_hint: str,
    cooldown_minutes: int,
    now_dt: datetime,
) -> bool:
    """Insert an alert unless suppressed by cooldown; return True if created."""
    fingerprint = f"{host}:{rule_key}"
    if is_in_cooldown(conn, fingerprint, cooldown_minutes, now_dt):
        return False
    conn.execute(
        "INSERT INTO alerts (created_at, host, rule_key, fingerprint, severity, summary, remediation_hint, notified) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
        (utc_now_str(now_dt), host, rule_key, fingerprint, severity, summary, remediation_hint),
    )
    return True


def _check_zscore_spike(
    conn: sqlite3.Connection,
    host: str,
    rows: list[sqlite3.Row],
    field: str,
    label: str,
    cooldown_minutes: int,
    now_dt: datetime,
) -> tuple[int, int]:
    """Detect statistical z-score spikes against prior baseline samples."""
    prior = [float(r[field]) for r in rows[:-1]]
    latest = float(rows[-1][field])
    if len(prior) < ZSCORE_MIN_SAMPLES or latest < ZSCORE_MIN_ABS:
        return 0, 0
    mean = statistics.mean(prior)
    stdev = statistics.stdev(prior)
    if stdev <= 0:
        return 0, 0
    zscore = (latest - mean) / stdev
    if zscore < ZSCORE_THRESHOLD:
        return 0, 0
    rule_key = f"{label.lower()}_spike_zscore"
    summary = f"{label} istatistiksel sıçrama: %{latest:.1f} (baz ort: %{mean:.1f}, ss: {stdev:.1f}, z={zscore:.2f})."
    hint = f"Son {label} artışını tetikleyen süreçleri (Task Manager / Get-Process) ve zamanlanmış görevleri kontrol et."
    created = record_alert(conn, host, rule_key, "warning", summary, hint, cooldown_minutes, now_dt)
    return (1, 0) if created else (0, 1)


def analyze_metrics(conn: sqlite3.Connection, window_hours: int, cooldown_minutes: int, now_dt: datetime) -> tuple[set[str], int, int]:
    """Analyze system metrics for service outages, thresholds, and z-score spikes."""
    cutoff = utc_now_str(now_dt - timedelta(hours=window_hours))
    rows = conn.execute(
        "SELECT collected_at, host, cpu_pct, ram_pct, disk_pct, critical_services_down "
        "FROM system_metrics WHERE collected_at >= ? ORDER BY host ASC, collected_at ASC, id ASC",
        (cutoff,),
    ).fetchall()
    by_host: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for row in rows:
        by_host[row["host"]].append(row)

    created_count = suppressed_count = 0
    for host, host_rows in by_host.items():
        latest = host_rows[-1]
        candidates: list[tuple[str, str, str, str]] = []
        if latest["critical_services_down"]:
            candidates.append((
                "service_down",
                "critical",
                f"Kritik servis(ler) çalışmıyor: {latest['critical_services_down']}.",
                "Windows Services (services.msc) üzerinden duran servisi başlat ve Event ID 7031/7034 kayıtlarını kontrol et.",
            ))
        disk = float(latest["disk_pct"])
        if disk >= DISK_CRIT:
            candidates.append(("disk_critical", "critical", f"Disk doluluğu kritik seviyede: %{disk:.1f}.", "Büyük log/temp dosyalarını temizle ve disk genişletme planla."))
        elif disk >= DISK_WARN:
            candidates.append(("disk_high", "warning", f"Disk doluluğu yüksek: %{disk:.1f}.", "Disk büyüme trendini ve Windows.old / IIS / uygulama loglarını kontrol et."))
        ram = float(latest["ram_pct"])
        if ram >= RAM_CRIT:
            candidates.append(("ram_critical", "critical", f"RAM kullanımı kritik seviyede: %{ram:.1f}.", "En yüksek bellek tüketen süreçleri incele ve bellek sızıntısı kontrolü yap."))
        elif ram >= RAM_WARN:
            candidates.append(("ram_high", "warning", f"RAM kullanımı yüksek: %{ram:.1f}.", "Bellek tüketim trendini ve servis havuzlarını gözden geçir."))
        cpu = float(latest["cpu_pct"])
        if cpu >= CPU_CRIT:
            candidates.append(("cpu_critical", "critical", f"CPU kullanımı kritik seviyede: %{cpu:.1f}.", "Yüksek CPU tüketen süreçleri ve kilitlenen iş parçacıklarını kontrol et."))

        for rule_key, severity, summary, hint in candidates:
            if record_alert(conn, host, rule_key, severity, summary, hint, cooldown_minutes, now_dt):
                created_count += 1
            else:
                suppressed_count += 1

        for field, label in (("cpu_pct", "CPU"), ("ram_pct", "RAM")):
            c_inc, s_inc = _check_zscore_spike(conn, host, host_rows, field, label, cooldown_minutes, now_dt)
            created_count += c_inc
            suppressed_count += s_inc

    return set(by_host.keys()), created_count, suppressed_count


def analyze_events(conn: sqlite3.Connection, window_hours: int, cooldown_minutes: int, now_dt: datetime) -> tuple[set[str], int, int]:
    """Analyze Windows Event Viewer logs using deterministic Event ID rules and hourly bursts."""
    cutoff = utc_now_str(now_dt - timedelta(hours=window_hours))
    one_hour_cutoff = utc_now_str(now_dt - timedelta(hours=1))
    rows = conn.execute(
        "SELECT occurred_at, host, provider, event_id, level FROM event_logs WHERE occurred_at >= ? ORDER BY host ASC, occurred_at ASC",
        (cutoff,),
    ).fetchall()
    by_host: dict[str, list[sqlite3.Row]] = defaultdict(list)
    for row in rows:
        by_host[row["host"]].append(row)

    created_count = suppressed_count = 0
    for host, host_rows in by_host.items():
        code_counts: Counter[int] = Counter()
        providers_by_code: dict[int, Counter[str]] = defaultdict(Counter)
        err_timestamps: list[str] = []
        for row in host_rows:
            eid = int(row["event_id"])
            code_counts[eid] += 1
            providers_by_code[eid][row["provider"]] += 1
            if row["level"] in ("Critical", "Error"):
                err_timestamps.append(row["occurred_at"])

        for eid, count in code_counts.items():
            if eid not in EVENT_RULES:
                continue
            rule_key, severity, threshold, title, hint = EVENT_RULES[eid]
            if count < threshold:
                continue
            if eid == 1000 and count >= 5:
                severity = "critical"
            top_provider = providers_by_code[eid].most_common(1)[0][0]
            summary = f"{title} (Event ID {eid}, {count} kez, kaynak: {top_provider}, son {window_hours}s)."
            if record_alert(conn, host, rule_key, severity, summary, hint, cooldown_minutes, now_dt):
                created_count += 1
            else:
                suppressed_count += 1

        last_1h = sum(1 for ts in err_timestamps if ts >= one_hour_cutoff)
        prior_hours = max(1, window_hours - 1)
        baseline_avg = (len(err_timestamps) - last_1h) / prior_hours
        if last_1h >= max(10, 3 * baseline_avg):
            summary = f"Son 1 saatte hata patlaması: {last_1h} Critical/Error olayı (önceki saatlik ort: {baseline_avg:.1f})."
            hint = "Son 1 saatte başlayan yeni dağıtım, servis yeniden başlatma veya disk/ağ kesintilerini incele."
            if record_alert(conn, host, "error_rate_spike", "warning", summary, hint, cooldown_minutes, now_dt):
                created_count += 1
            else:
                suppressed_count += 1

    return set(by_host.keys()), created_count, suppressed_count


def run_analysis(
    db_path: Path = DB_PATH,
    window_hours: int = 24,
    cooldown_minutes: int = 30,
    now_dt: datetime | None = None,
) -> dict[str, int]:
    """Run metric and event anomaly analysis against SQLite and return summary counts."""
    now = (now_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        with conn:
            conn.row_factory = sqlite3.Row
            conn.executescript(SCHEMA_SQL)
            m_hosts, m_created, m_suppressed = analyze_metrics(conn, window_hours, cooldown_minutes, now)
            e_hosts, e_created, e_suppressed = analyze_events(conn, window_hours, cooldown_minutes, now)
            pending = conn.execute("SELECT COUNT(*) FROM alerts WHERE notified = 0").fetchone()[0]
    return {
        "hosts": len(m_hosts | e_hosts),
        "created": m_created + e_created,
        "suppressed": m_suppressed + e_suppressed,
        "pending_notifications": int(pending),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze SysPulse SQLite metrics and Windows events for anomalies.")
    parser.add_argument("--db", type=Path, default=DB_PATH, help="SQLite database path.")
    parser.add_argument("--window-hours", type=int, default=24, help="Lookback window in hours.")
    parser.add_argument("--cooldown-minutes", type=int, default=30, help="Cooldown minutes per host and rule.")
    parser.add_argument("--notify", action="store_true", help="Dispatch pending alerts via Telegram/Webhook.")
    parser.add_argument("--dry-run-notify", action="store_true", help="Preview pending notifications without sending.")
    args = parser.parse_args()

    stats = run_analysis(db_path=args.db, window_hours=args.window_hours, cooldown_minutes=args.cooldown_minutes)
    print(
        f"Hosts analyzed={stats['hosts']} | Alerts created={stats['created']} | "
        f"Alerts suppressed(cooldown)={stats['suppressed']} | Pending notifications={stats['pending_notifications']}"
    )
    if args.notify or args.dry_run_notify:
        import notifier
        disp = notifier.dispatch_alerts(db_path=args.db, dry_run=args.dry_run_notify)
        print(f"Dispatch mode={disp['mode']} | pending={disp['pending']} | sent={disp['sent']} | failed={disp['failed']}")


if __name__ == "__main__":
    main()
