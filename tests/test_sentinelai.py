"""Unit tests for Tasks 1-5 of SentinelAI & ML-Enhanced Mini SIEM."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from task1_ml_anomaly import AnomalyDetector, extract_features, generate_normal_events, shannon_entropy
from task2_purple_team import generate_adaptive_campaign, run_purple_team_cycle
from task3_blue_team import analyze_alert
from task4_nl2sql import run_safe_query, setup_database
from task5_honeypots import create_app


class TestTask1MLAnomaly(unittest.TestCase):
    def test_feature_extraction_dimensions(self):
        events = generate_normal_events(count=50, seed=7)
        X = extract_features(events)
        self.assertEqual(X.shape, (50, 7))
        self.assertGreater(shannon_entropy("abcdef123456"), 0.0)

    def test_isolation_forest_scoring_range(self):
        detector = AnomalyDetector().fit(generate_normal_events(count=800, seed=42))
        campaign = generate_adaptive_campaign()
        scored = detector.score_events(campaign)
        self.assertEqual(len(scored), 20)
        for item in scored:
            self.assertGreaterEqual(item.ai_risk_score, 0.0)
            self.assertLessEqual(item.ai_risk_score, 100.0)
        # ML detector should flag the majority of the adaptive campaign
        detected = sum(1 for item in scored if item.is_anomaly)
        self.assertGreaterEqual(detected, 10)


class TestTask2PurpleTeam(unittest.TestCase):
    def test_purple_team_achieves_100_percent_coverage(self):
        report = run_purple_team_cycle(use_llm=False)
        self.assertEqual(report.total_attacks, 20)
        self.assertEqual(report.final_detected, 20)
        self.assertEqual(report.final_coverage_pct, 100.0)
        self.assertGreater(report.ml_detected, report.static_detected)


class TestTask3BlueTeam(unittest.TestCase):
    def test_analyze_alert_high_risk_blocks_ip(self):
        res = analyze_alert(
            {
                "source_ip": "203.0.113.45",
                "username": "admin",
                "port": 22,
                "strategy": "password_spraying",
                "ai_risk_score": 88.5,
                "payload": "spray attempt from 203.0.113.45",
            }
        )
        self.assertEqual(res["containment"]["action"], "BLOCK_IP")
        self.assertEqual(res["containment"]["target_ip"], "203.0.113.45")
        self.assertEqual(res["mitre_attack"]["id"], "T1110.003")
        self.assertIn("203.0.113.45", res["iocs"]["ips"])


class TestTask4NL2SQLSafeDB(unittest.TestCase):
    def test_read_only_authorizer_blocks_writes(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "siem.db"
            setup_database(db, normal_count=20, attack_count=5, seed=1)
            ok_res = run_safe_query("SELECT COUNT(*) FROM events", db_path=db)
            self.assertTrue(ok_res["ok"])
            self.assertEqual(ok_res["rows"][0][0], 25)

            for bad_sql in ("DELETE FROM events", "DROP TABLE events", "INSERT INTO events (src_ip) VALUES ('1.1.1.1')"):
                blocked = run_safe_query(bad_sql, db_path=db)
                self.assertFalse(blocked["ok"])


class TestTask5Honeypots(unittest.TestCase):
    def test_honeypot_decoys_log_critical_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "honeypot.db"
            app = create_app(db_path=db)
            client = app.test_client()

            health = client.get("/health").get_json()
            self.assertEqual(health["status"], "running")
            self.assertEqual(health["honeypots"], 3)

            self.assertEqual(client.get("/decoy/database").status_code, 200)
            self.assertEqual(client.get("/decoy/admin").status_code, 200)
            self.assertEqual(client.get("/decoy/config").status_code, 200)

            alerts = client.get("/alerts").get_json()
            self.assertEqual(len(alerts), 3)
            self.assertTrue(all(a["severity"] == "CRITICAL" and a["confidence"] == 100 for a in alerts))


if __name__ == "__main__":
    unittest.main()
