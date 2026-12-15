"""Unit tests for Task 6 Correlation Engine."""

from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from task4_nl2sql.setup_db import setup_database
from task6_correlation.correlator import Event, correlate, inject_demo_scenarios, load_events

T0 = datetime(2026, 12, 9, 10, 0, 0)


def ev(i, sec, ip, user, etype, status):
    return Event(i, T0 + timedelta(seconds=sec), ip, user, etype, status)


class CorrelationTests(unittest.TestCase):
    def test_bruteforce_then_success_alerts(self):
        events = [ev(i, i * 10, "1.1.1.1", "admin", "login", "failed") for i in range(6)]
        events.append(ev(99, 70, "1.1.1.1", "admin", "login", "success"))
        alerts = correlate(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].rule, "BRUTE_FORCE_THEN_SUCCESS")
        self.assertEqual(alerts[0].severity, "CRITICAL")
        self.assertIn("BLOCK_IP", [a["action"] for a in alerts[0].recommended_actions])

    def test_failures_without_success_do_not_alert(self):
        events = [ev(i, i * 10, "1.1.1.1", "admin", "login", "failed") for i in range(30)]
        self.assertEqual(correlate(events), [])

    def test_few_failures_then_success_is_benign(self):
        events = [
            ev(1, 0, "10.0.0.8", "ola", "login", "failed"),
            ev(2, 20, "10.0.0.8", "ola", "login", "failed"),
            ev(3, 40, "10.0.0.8", "ola", "login", "success"),
        ]
        self.assertEqual(correlate(events), [])

    def test_slow_failures_outside_window_do_not_chain(self):
        events = [ev(i, i * 300, "2.2.2.2", "root", "login", "failed") for i in range(8)]
        events.append(ev(99, 8 * 300, "2.2.2.2", "root", "login", "success"))
        self.assertEqual(correlate(events), [])

    def test_spray_then_success(self):
        users = ["root", "ola", "guest", "admin"]
        events = [ev(i, i * 20, "3.3.3.3", u, "login", "failed") for i, u in enumerate(users)]
        events.append(ev(50, 100, "3.3.3.3", "ola", "login", "success"))
        alerts = correlate(events)
        self.assertEqual([a.rule for a in alerts], ["SPRAY_THEN_SUCCESS"])
        self.assertTrue(any("T1110.003" in m for m in alerts[0].mitre))

    def test_post_compromise_activity_extends_chain(self):
        events = [ev(i, i * 10, "1.1.1.1", "admin", "login", "failed") for i in range(5)]
        events.append(ev(90, 60, "1.1.1.1", "admin", "login", "success"))
        events.append(ev(91, 120, "1.1.1.1", "admin", "file_access", "success"))
        a = correlate(events)[0]
        self.assertIn(91, a.event_ids)
        self.assertTrue(any("T1005" in m for m in a.mitre))
        self.assertEqual(a.confidence, 100)

    def test_different_ips_do_not_mix(self):
        events = [ev(i, i * 10, "1.1.1.1", "admin", "login", "failed") for i in range(6)]
        events.append(ev(99, 70, "9.9.9.9", "admin", "login", "success"))
        self.assertEqual(correlate(events), [])


class DatabaseTests(unittest.TestCase):
    def test_demo_scenarios_on_real_schema(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "t.db"
            setup_database(db, normal_count=0, attack_count=0, seed=1)
            self.assertEqual(correlate(load_events(db)), [])
            inject_demo_scenarios(db)
            alerts = correlate(load_events(db))
            self.assertEqual(
                sorted(a.rule for a in alerts),
                ["BRUTE_FORCE_THEN_SUCCESS", "SPRAY_THEN_SUCCESS"],
            )
            self.assertNotIn("10.0.0.8", [a.src_ip for a in alerts])


if __name__ == "__main__":
    unittest.main()
