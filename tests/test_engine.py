import os
import sqlite3
import tempfile
import unittest
import urllib.error
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import analyzer
import notifier
import simulator
from collector import SCHEMA_SQL


class _FakeHTTPResponse:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class SysPulseEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_syspulse.db"
        self.now = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.executescript(SCHEMA_SQL)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_simulator_isolation_and_reset(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO system_metrics (collected_at, host, cpu_pct, ram_pct, disk_pct, critical_services_down) VALUES (?, ?, ?, ?, ?, ?)",
                    ("2026-12-11T11:50:00Z", "REAL-PC", 8.5, 44.0, 52.0, ""),
                )
                conn.execute(
                    "INSERT INTO event_logs (event_record_id, occurred_at, host, log_name, provider, event_id, level, message_summary, is_synthetic) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
                    (101, "2026-12-11T11:45:00Z", "REAL-PC", "System", "DnsClient", 1014, "Warning", "Real host DNS timeout"),
                )
                seeded = simulator.seed_scenarios(conn, now_dt=self.now)
                self.assertEqual(seeded["hosts"], 14)

                res = simulator.reset_synthetic(conn)
                self.assertGreater(res["metrics_deleted"], 0)
                self.assertGreater(res["events_deleted"], 0)

                real_metrics = conn.execute("SELECT COUNT(*) FROM system_metrics WHERE host = 'REAL-PC'").fetchone()[0]
                real_events = conn.execute("SELECT COUNT(*) FROM event_logs WHERE host = 'REAL-PC'").fetchone()[0]
                ndc_metrics = conn.execute("SELECT COUNT(*) FROM system_metrics WHERE host LIKE 'NDC-%'").fetchone()[0]
                ndc_events = conn.execute("SELECT COUNT(*) FROM event_logs WHERE host LIKE 'NDC-%' OR is_synthetic = 1").fetchone()[0]

                self.assertEqual(real_metrics, 1)
                self.assertEqual(real_events, 1)
                self.assertEqual(ndc_metrics, 0)
                self.assertEqual(ndc_events, 0)

    def test_analyzer_rules_zscore_and_cooldown(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                simulator.seed_scenarios(conn, now_dt=self.now)

        pass1 = analyzer.run_analysis(db_path=self.db_path, window_hours=24, cooldown_minutes=30, now_dt=self.now, lang="en")
        self.assertEqual(pass1["hosts"], 14)
        self.assertGreater(pass1["created"], 0)
        self.assertEqual(pass1["suppressed"], 0)

        with closing(sqlite3.connect(self.db_path)) as conn:
            rows = conn.execute("SELECT host, rule_key FROM alerts").fetchall()
        rules = {r[1] for r in rows}
        alerted_hosts = {r[0] for r in rows}

        expected_rules = {
            "disk_critical",
            "disk_high",
            "disk_bad_block_7",
            "service_down",
            "cpu_spike_zscore",
            "service_crash_7031",
            "ram_critical",
            "unexpected_shutdown_41",
            "unexpected_reboot_6008",
            "app_fault_1000",
        }
        self.assertTrue(expected_rules.issubset(rules), f"Missing expected rules: {expected_rules - rules}")
        self.assertEqual(alerted_hosts, {"NDC-DISK-01", "NDC-APP-02", "NDC-SQL-03", "NDC-FILE-02", "NDC-ERP-02"})

        pass2 = analyzer.run_analysis(db_path=self.db_path, window_hours=24, cooldown_minutes=30, now_dt=self.now + timedelta(minutes=5), lang="en")
        self.assertEqual(pass2["created"], 0)
        self.assertEqual(pass2["suppressed"], pass1["created"])

    def test_null_control_quiet_host_no_false_alerts(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                for idx, cpu in enumerate([5.0, 6.2, 7.5, 5.8, 8.1, 6.9, 7.2, 9.5]):
                    ts = (self.now - timedelta(minutes=30 * (8 - idx))).strftime("%Y-%m-%dT%H:%M:%SZ")
                    conn.execute(
                        "INSERT INTO system_metrics (collected_at, host, cpu_pct, ram_pct, disk_pct, critical_services_down) VALUES (?, ?, ?, ?, ?, ?)",
                        (ts, "QUIET-HOST", cpu, 46.0 + idx * 0.2, 55.0, ""),
                    )
                conn.execute(
                    "INSERT INTO event_logs (event_record_id, occurred_at, host, log_name, provider, event_id, level, message_summary, is_synthetic) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
                    (555, (self.now - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"), "QUIET-HOST", "Application", "CustomApp", 1000, "Warning", "Single transient warning"),
                )

        res = analyzer.run_analysis(db_path=self.db_path, window_hours=24, cooldown_minutes=30, now_dt=self.now, lang="en")
        self.assertEqual(res["hosts"], 1)
        self.assertEqual(res["created"], 0)
        self.assertEqual(res["pending_notifications"], 0)

    def test_notifier_marks_sent_only_on_2xx(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.execute(
                    "INSERT INTO alerts (created_at, host, rule_key, fingerprint, severity, summary, remediation_hint, notified) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                    ("2026-12-11T12:00:00Z", "NDC-DISK-01", "disk_critical", "NDC-DISK-01:disk_critical", "critical", "Disk 93.4%", "Clean logs"),
                )

        with patch.dict(os.environ, {"SYSPULSE_WEBHOOK_URL": "https://example.invalid/hook"}, clear=False):
            with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
                fail_res = notifier.dispatch_alerts(db_path=self.db_path)
                self.assertEqual(fail_res["sent"], 0)
                self.assertEqual(fail_res["failed"], 1)

            with closing(sqlite3.connect(self.db_path)) as conn:
                self.assertEqual(conn.execute("SELECT notified FROM alerts").fetchone()[0], 0)

            with patch("urllib.request.urlopen", return_value=_FakeHTTPResponse(200)):
                ok_res = notifier.dispatch_alerts(db_path=self.db_path)
                self.assertEqual(ok_res["sent"], 1)
                self.assertEqual(ok_res["failed"], 0)

            with closing(sqlite3.connect(self.db_path)) as conn:
                self.assertEqual(conn.execute("SELECT notified FROM alerts").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
