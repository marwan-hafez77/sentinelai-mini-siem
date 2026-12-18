"""Unit tests for Tasks 1-5 of SentinelAI & ML-Enhanced Mini SIEM."""

from __future__ import annotations

import random
import sys
import tempfile
import unittest
from pathlib import Path

from task1_ml_anomaly import (
    AnomalyDetector,
    extract_features,
    generate_normal_events,
    shannon_entropy,
    static_rule_detect,
)
from task2_purple_team import (
    RegexRule,
    generate_adaptive_campaign,
    load_rules,
    run_purple_team_cycle,
    validate_regex_pattern,
)
from task3_blue_team import analyze_alert
from task4_nl2sql import run_safe_query, setup_database
from task4_nl2sql.threat_hunter import clean_sql, parse_args
from task5_honeypots import create_app


class TestTask1MLAnomaly(unittest.TestCase):
    def test_feature_extraction_dimensions_and_order_invariance(self):
        events = generate_normal_events(count=50, seed=7)
        X = extract_features(events)
        self.assertEqual(X.shape, (50, 7))
        self.assertGreater(shannon_entropy("abcdef123456"), 0.0)

        shuffled = list(events)
        random.Random(9).shuffle(shuffled)
        X_shuffled = extract_features(shuffled)
        by_id_orig = {events[i]["id"]: X[i].tolist() for i in range(len(events))}
        by_id_shuf = {shuffled[i]["id"]: X_shuffled[i].tolist() for i in range(len(shuffled))}
        self.assertEqual(by_id_orig, by_id_shuf)

    def test_isolation_forest_scoring_range(self):
        detector = AnomalyDetector().fit(generate_normal_events(count=800, seed=42))
        campaign = generate_adaptive_campaign()
        scored = detector.score_events(campaign)
        self.assertEqual(len(scored), 20)
        for item in scored:
            self.assertGreaterEqual(item.ai_risk_score, 0.0)
            self.assertLessEqual(item.ai_risk_score, 100.0)
        detected = sum(1 for item in scored if item.is_anomaly)
        self.assertGreaterEqual(detected, 10)

    def test_static_rule_detect_applies_deployed_rules(self):
        campaign = generate_adaptive_campaign()
        rule = RegexRule(
            name="TEST_LEGACY_SYNC",
            pattern=r"LegacyAuthSync/\d+",
            description="Test deployed rule",
            target_strategy="low_and_slow",
        )
        baseline_hits = sum(static_rule_detect(campaign))
        deployed_hits = sum(static_rule_detect(campaign, extra_rules=[rule]))
        self.assertGreater(deployed_hits, baseline_hits)


class TestTask2PurpleTeam(unittest.TestCase):
    def test_no_label_leakage_in_campaign_or_matcher(self):
        campaign = generate_adaptive_campaign()
        self.assertTrue(all("strategy" not in ev for ev in campaign))

        rule = RegexRule(
            name="CHECK_NO_STRATEGY_LEAK",
            pattern=r"password_spraying",
            description="Should never match hidden strategy metadata",
            target_strategy="password_spraying",
        )
        self.assertFalse(
            rule.matches(
                {
                    "src_ip": "198.51.100.1",
                    "username": "alice",
                    "event_type": "login",
                    "status": "failed",
                    "port": 443,
                    "strategy": "password_spraying",
                    "payload": "POST /auth/login status=401",
                }
            )
        )

    def test_regex_validation_blocks_redos_and_false_positives(self):
        benign = generate_normal_events(count=50, seed=11)
        targets = generate_adaptive_campaign()

        ok_redos, _, _, _ = validate_regex_pattern(r"(a+)+", targets, benign)
        self.assertFalse(ok_redos)

        ok_look, _, _, _ = validate_regex_pattern(r"(?=failed)failed", targets, benign)
        self.assertFalse(ok_look)

        ok_fp, _, fps, _ = validate_regex_pattern(r"HTTP/1\.1", targets, benign)
        self.assertFalse(ok_fp)
        self.assertGreater(fps, 0)

    def test_purple_team_achieves_100_percent_coverage_with_zero_fps_and_holdout(self):
        with tempfile.TemporaryDirectory() as d:
            rules_file = Path(d) / "rules.json"
            report = run_purple_team_cycle(use_llm=False, rules_path=rules_file)
            self.assertEqual(report.total_attacks, 20)
            self.assertGreater(report.missed_before_healing, 0)
            self.assertGreater(len(report.synthesized_rules), 0)
            self.assertEqual(report.final_detected, 20)
            self.assertEqual(report.final_coverage_pct, 100.0)
            self.assertEqual(report.false_positives, 0)
            self.assertEqual(report.holdout_coverage_pct, 100.0)
            self.assertGreater(report.ml_detected, report.static_detected)
            self.assertTrue(rules_file.exists())
            self.assertEqual(len(load_rules(rules_file)), len(report.synthesized_rules))


class TestTask3BlueTeam(unittest.TestCase):
    def test_analyze_alert_high_risk_blocks_external_ip(self):
        res = analyze_alert(
            {
                "source_ip": "203.0.113.45",
                "username": "admin",
                "port": 22,
                "strategy": "password_spraying",
                "ai_risk_score": 88.5,
                "payload": "spray attempt from 203.0.113.45 and invalid 999.999.999.999",
            }
        )
        self.assertEqual(res["containment"]["action"], "BLOCK_IP")
        self.assertEqual(res["containment"]["target_ip"], "203.0.113.45")
        self.assertEqual(res["mitre_attack"]["id"], "T1110.003")
        self.assertIn("203.0.113.45", res["iocs"]["ips"])
        self.assertNotIn("999.999.999.999", res["iocs"]["ips"])

    def test_analyze_alert_isolates_internal_ip_and_infers_mitre_from_evidence(self):
        res = analyze_alert(
            {
                "src_ip": "10.0.0.15",
                "username": "alice",
                "port": 443,
                "status": "success",
                "endpoint": "/oauth2/token",
                "ai_risk_score": 82.0,
                "payload": "POST /oauth2/token grant_type=password user=alice",
            }
        )
        self.assertEqual(res["containment"]["action"], "ISOLATE_HOST")
        self.assertIn("REVOKE_SESSIONS", res["containment"]["secondary_actions"])
        self.assertEqual(res["mitre_attack"]["id"], "T1110.003")


class TestTask4NL2SQLSafeDB(unittest.TestCase):
    def test_read_only_authorizer_blocks_writes_and_dangerous_functions(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "siem.db"
            setup_database(db, normal_count=20, attack_count=5, seed=1)
            ok_res = run_safe_query("SELECT COUNT(*) FROM events", db_path=db)
            self.assertTrue(ok_res["ok"])
            self.assertEqual(ok_res["rows"][0][0], 25)

            for bad_sql in (
                "DELETE FROM events",
                "DROP TABLE events",
                "INSERT INTO events (src_ip) VALUES ('1.1.1.1')",
                "SELECT randomblob(1000000) FROM events",
            ):
                blocked = run_safe_query(bad_sql, db_path=db)
                self.assertFalse(blocked["ok"])

    def test_threat_hunter_helpers(self):
        self.assertEqual(clean_sql("```sql\nSELECT 1;\n```"), "SELECT 1;")
        old_argv = sys.argv
        try:
            sys.argv = ["threat_hunter.py", "-q", "How many events?"]
            args = parse_args()
            self.assertEqual(args.question, "How many events?")
        finally:
            sys.argv = old_argv


class TestTask5Honeypots(unittest.TestCase):
    def test_honeypot_decoys_do_not_expose_trap_and_log_forensics(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "honeypot.db"
            app = create_app(db_path=db)
            client = app.test_client()

            health = client.get("/health").get_json()
            self.assertEqual(health["status"], "running")
            self.assertEqual(health["honeypots"], 3)

            r1 = client.get("/decoy/database", headers={"User-Agent": "sqlmap/1.8"})
            r2 = client.post("/decoy/admin", json={"username": "root"})
            r3 = client.get("/decoy/config")
            for resp in (r1, r2, r3):
                self.assertEqual(resp.status_code, 200)
                body = resp.get_data(as_text=True).lower()
                self.assertNotIn("decoy", body)

            alerts = client.get("/alerts").get_json()
            self.assertEqual(len(alerts), 3)
            self.assertTrue(all(a["severity"] == "CRITICAL" and a["confidence"] == 100 for a in alerts))
            self.assertTrue(all(a["src_ip"] and a["path"] for a in alerts))
            admin_alert = next(a for a in alerts if a["path"] == "/decoy/admin")
            self.assertEqual(admin_alert["method"], "POST")
            self.assertIn("attempted_user=root", admin_alert["payload_preview"])


if __name__ == "__main__":
    unittest.main()
