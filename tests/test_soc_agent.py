"""Unit tests for the Bilingual AI SOC Agent connecting Tasks 1-6 + blocklist approval."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ai_agent import SentinelSOCAgent, detect_language
from ai_agent.soc_agent import bootstrap_demo_workspace


class TestSentinelSOCAgent(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.base = Path(self._tmpdir.name)
        self.siem_db, self.honeypot_db, self.blocklist = bootstrap_demo_workspace(self.base)
        self.rules_path = self.base / "purple_team_rules.json"
        self.agent = SentinelSOCAgent(
            siem_db_path=self.siem_db,
            honeypot_db_path=self.honeypot_db,
            blocklist_path=self.blocklist,
            rules_path=self.rules_path,
            use_llm=False,
        )

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_language_detection_and_bilingual_responses(self):
        self.assertEqual(detect_language("show honeypot alerts"), "en")
        self.assertEqual(detect_language("اعرض تنبيهات الهوني بوت"), "ar")

        en_reply = self.agent.chat("show honeypot alerts")
        self.assertIn("Deception Honeypot Alerts", en_reply)

        ar_reply = self.agent.chat("اعرض تنبيهات الهوني بوت")
        self.assertIn("تنبيهات الـ Honeypot", ar_reply)

    def test_read_only_log_queries_and_write_blocking(self):
        ok_en = self.agent.chat("show top failed IPs")
        self.assertIn("203.0.113.45", ok_en)

        ok_ar = self.agent.chat("كم عدد الاحداث")
        self.assertIn("118", ok_ar)

        blocked_sql = self.agent.chat("DELETE FROM events")
        self.assertIn("BLOCKED", blocked_sql)

        blocked_ar = self.agent.chat("احذف كل الاحداث")
        self.assertIn("مرفوض", blocked_ar)

    def test_correlation_engine_and_ml_risk_mitre_playbook(self):
        corr_en = self.agent.chat("detect attacks")
        self.assertIn("BRUTE_FORCE_THEN_SUCCESS", corr_en)
        self.assertIn("SPRAY_THEN_SUCCESS", corr_en)

        corr_ar = self.agent.chat("اكتشف الهجمات")
        self.assertIn("BRUTE_FORCE_THEN_SUCCESS", corr_ar)

        triage_en = self.agent.chat("analyze 203.0.113.45")
        self.assertIn("100.0/100", triage_en)
        self.assertIn("MITRE ATT&CK:", triage_en)
        self.assertIn("Response Playbook:", triage_en)

        triage_ar = self.agent.chat("حلل 198.51.100.99")
        self.assertIn("MITRE ATT&CK:", triage_ar)
        self.assertIn("خطة الاستجابة", triage_ar)

    def test_purple_team_integration_populates_deployed_rules(self):
        reply = self.agent.chat("شغل البيربل تيم")
        self.assertIn("100.0%", reply)
        self.assertTrue(self.rules_path.exists())
        self.assertGreater(len(self.agent.deployed_rules), 0)

    def test_block_ip_requires_explicit_approval_and_writes_only_blocklist_txt(self):
        # 1. Request block -> must NOT write blocklist.txt yet
        req_reply = self.agent.chat("block 203.0.113.45")
        self.assertIn("Approval Required", req_reply)
        self.assertIsNotNone(self.agent.pending_block)
        self.assertFalse(self.blocklist.exists())

        # 2. Reject -> must clear pending block without writing
        cancel_reply = self.agent.chat("no")
        self.assertIn("cancelled", cancel_reply.lower())
        self.assertIsNone(self.agent.pending_block)
        self.assertFalse(self.blocklist.exists())

        # 3. Request in Arabic -> still not written until approved
        req_ar = self.agent.chat("احظر 203.0.113.45")
        self.assertIn("طلب موافقة", req_ar)
        self.assertFalse(self.blocklist.exists())

        # 4. Approve in Arabic -> writes ONLY to blocklist.txt
        approve_ar = self.agent.chat("نعم")
        self.assertIn("تمت الموافقة", approve_ar)
        self.assertTrue(self.blocklist.exists())
        content = self.blocklist.read_text(encoding="utf-8")
        self.assertIn("203.0.113.45", content)
        self.assertIn("no firewall integration", content)

        # 5. Re-requesting already blocked IP does not duplicate
        dup_reply = self.agent.chat("block 203.0.113.45")
        self.assertIn("already present", dup_reply)
        self.assertEqual(len(self.agent.get_blocklist()), 1)


if __name__ == "__main__":
    unittest.main()
