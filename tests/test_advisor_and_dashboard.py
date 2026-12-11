import json
import os
import sqlite3
import tempfile
import unittest
import urllib.error
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import analyzer
import dashboard
import llm_advisor
import simulator
from collector import SCHEMA_SQL


class _FakeGeminiHTTPResponse:
    def __init__(self, text: str) -> None:
        self._body = json.dumps({
            "candidates": [{"content": {"parts": [{"text": text}]}}]
        }).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None


class AdvisorAndDashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_dashboard.db"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_sanitize_text_strips_hosts_ips_users_emails_macs(self) -> None:
        raw = (
            "Host yusuf and NDC-SQL-03 failed at 10.20.30.40 "
            "reading C:\\Users\\yusuf\\AppData\\Local\\app.log "
            "User: yusufbeyazit contact ops@kordsa.com MAC AA:BB:CC:DD:EE:FF"
        )
        scrubbed = llm_advisor.sanitize_text(raw, known_hosts=["yusuf", "NDC-SQL-03"])

        for secret in ("yusuf", "NDC-SQL-03", "10.20.30.40", "yusufbeyazit", "ops@kordsa.com", "AA:BB:CC:DD:EE:FF"):
            self.assertNotIn(secret, scrubbed)

        self.assertIn("[HOST]", scrubbed)
        self.assertIn("[IP]", scrubbed)
        self.assertIn("C:\\Users\\[USER]", scrubbed)
        self.assertIn("User: [USER]", scrubbed)
        self.assertIn("[EMAIL]", scrubbed)
        self.assertIn("[MAC]", scrubbed)

    def test_summarize_incident_offline_without_keys_en_and_tr(self) -> None:
        clean_env = {k: v for k, v in os.environ.items() if k not in ("GEMINI_API_KEY", "OPENAI_API_KEY")}
        with patch.dict(os.environ, clean_env, clear=True):
            ok_en, msg_en = llm_advisor.summarize_incident("Rule: disk_critical", lang="en")
            ok_tr, msg_tr = llm_advisor.summarize_incident("Kural: disk_critical", lang="tr")
        self.assertFalse(ok_en)
        self.assertIn("API key not set", msg_en)
        self.assertFalse(ok_tr)
        self.assertIn("API anahtarı tanımlı değil", msg_tr)

    def test_summarize_incident_mocked_gemini_and_error(self) -> None:
        with patch.dict(os.environ, {"GEMINI_API_KEY": "secret-test-key"}, clear=False):
            with patch("urllib.request.urlopen", return_value=_FakeGeminiHTTPResponse("Root cause: disk full.")):
                ok, text = llm_advisor.summarize_incident("Rule: disk_critical", lang="en")
                self.assertTrue(ok)
                self.assertEqual(text, "Root cause: disk full.")

            with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("timeout")):
                ok_err, err_msg = llm_advisor.summarize_incident("Rule: disk_critical", lang="en")
                self.assertFalse(ok_err)
                self.assertNotIn("secret-test-key", err_msg)

    def test_load_dashboard_data_empty_and_seeded_sorted(self) -> None:
        empty = dashboard.load_dashboard_data(self.db_path, window_hours=24)
        self.assertTrue(empty["metrics_df"].empty)
        self.assertTrue(empty["events_df"].empty)
        self.assertTrue(empty["alerts_df"].empty)
        self.assertEqual(list(empty["fleet_df"].columns), dashboard.FLEET_COLS)

        now = datetime.now(timezone.utc)
        with closing(sqlite3.connect(self.db_path)) as conn:
            with conn:
                conn.executescript(SCHEMA_SQL)
                simulator.seed_scenarios(conn, now_dt=now)
        analyzer.run_analysis(db_path=self.db_path, window_hours=24, cooldown_minutes=30, now_dt=now, lang="en")

        populated = dashboard.load_dashboard_data(self.db_path, window_hours=24)
        fleet_df = populated["fleet_df"]
        self.assertEqual(len(fleet_df), 14)
        statuses = fleet_df["durum"].tolist()
        self.assertEqual(statuses[:3], ["CRITICAL", "CRITICAL", "CRITICAL"])
        self.assertEqual(statuses[3:5], ["WARNING", "WARNING"])
        self.assertEqual(statuses[5:], ["HEALTHY"] * 9)
        self.assertGreater(len(populated["alerts_df"]), 0)
        self.assertFalse(populated["hourly_errors_df"].empty)


if __name__ == "__main__":
    unittest.main()
