"""Unified Bilingual (Arabic / English) AI SOC Agent.

Connects all six SentinelAI modules into one interactive assistant:
  - Task 1: ML Isolation Forest IP Risk Scoring
  - Task 2: Autonomous Purple Team rule synthesis & active regex rules
  - Task 3: AI Blue Team Analyst (MITRE ATT&CK mapping & playbooks)
  - Task 4: Read-only SIEM log querying via safe_db C-level authorizer
  - Task 5: Deception Honeypots alert monitoring (read-only SQLite)
  - Task 6: Multi-stage Kill-Chain Event Correlation Engine
  - Human-in-the-loop IP blocking: writes strictly to blocklist.txt ONLY after
    explicit user approval (no OS firewall integration).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")

from task1_ml_anomaly import (
    AnomalyDetector,
    generate_normal_events,
    static_rule_detect,
)
from task2_purple_team import (
    RegexRule,
    load_rules,
    run_purple_team_cycle,
)
from task3_blue_team import analyze_alert
from task4_nl2sql import format_results_table, run_safe_query, setup_database
from task4_nl2sql.safe_db import DEFAULT_DB_PATH as DEFAULT_SIEM_DB
from task4_nl2sql.threat_hunter import MODEL as DEFAULT_GEMINI_MODEL
from task4_nl2sql.threat_hunter import question_to_sql
from task5_honeypots import DEFAULT_HONEYPOT_DB, init_db, load_honeypot_alerts, log_event
from task6_correlation import correlate, inject_demo_scenarios, load_events

ARABIC_RE = re.compile(r"[\u0600-\u06FF]")
IP_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SQL_START_RE = re.compile(
    r"^\s*(?:SELECT|WITH|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|PRAGMA|ATTACH|REPLACE)\b",
    re.IGNORECASE,
)

APPROVE_TOKENS = frozenset(
    {
        "yes",
        "y",
        "approve",
        "approved",
        "confirm",
        "confirmed",
        "ok",
        "okay",
        "block",
        "proceed",
        "نعم",
        "ايوه",
        "أيوة",
        "اه",
        "آه",
        "موافق",
        "تأكيد",
        "تاكيد",
        "نفذ",
        "احظر",
        "تمام",
    }
)

REJECT_TOKENS = frozenset(
    {
        "no",
        "n",
        "cancel",
        "cancelled",
        "reject",
        "rejected",
        "deny",
        "abort",
        "stop",
        "لا",
        "لأ",
        "رفض",
        "ارفض",
        "الغاء",
        "إلغاء",
        "الغي",
        "ألغي",
        "تراجع",
    }
)


def detect_language(text: str) -> str:
    """Detect Arabic ('ar') vs English ('en') from user input."""
    return "ar" if ARABIC_RE.search(text or "") else "en"


def _validate_ip(raw_ip: str) -> str | None:
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


def _extract_valid_ip(text: str) -> str | None:
    for candidate in IP_EXTRACT_RE.findall(text or ""):
        valid = _validate_ip(candidate)
        if valid is not None:
            return valid
    return None


@dataclass
class PendingBlock:
    """IP block action waiting for explicit analyst approval."""

    ip_address: str
    reason: str
    risk_score: float
    severity: str
    mitre_id: str
    mitre_name: str
    is_internal: bool
    requested_at: str


class SentinelSOCAgent:
    """Bilingual (Arabic/English) AI SOC Agent integrating all 6 SentinelAI modules."""

    def __init__(
        self,
        siem_db_path: str | Path = DEFAULT_SIEM_DB,
        honeypot_db_path: str | Path = DEFAULT_HONEYPOT_DB,
        blocklist_path: str | Path = Path("blocklist.txt"),
        rules_path: str | Path | None = None,
        use_llm: bool = False,
        language: str = "auto",
        model: str = DEFAULT_GEMINI_MODEL,
    ) -> None:
        self.siem_db_path = Path(siem_db_path)
        self.honeypot_db_path = Path(honeypot_db_path)
        self.blocklist_path = Path(blocklist_path)
        self.rules_path = Path(rules_path) if rules_path is not None else None
        self.use_llm = use_llm
        self.language = language if language in {"auto", "ar", "en"} else "auto"
        self.model = model

        self._detector: AnomalyDetector | None = None
        self._baseline_events: list[dict[str, Any]] | None = None
        self.deployed_rules: list[RegexRule] = []
        if self.rules_path is not None and self.rules_path.exists():
            try:
                self.deployed_rules = load_rules(self.rules_path)
            except Exception:
                self.deployed_rules = []

        self.pending_block: PendingBlock | None = None
        self._last_lang: str = "en"
        self._history: list[dict[str, str]] = []

    def _resolve_lang(self, text: str) -> str:
        if self.language in {"ar", "en"}:
            return self.language
        if text.strip():
            self._last_lang = detect_language(text)
        return self._last_lang

    def _ensure_detector(self) -> AnomalyDetector:
        if self._detector is None:
            self._baseline_events = generate_normal_events(count=800, seed=42)
            self._detector = AnomalyDetector().fit(self._baseline_events)
        return self._detector

    # ------------------------------------------------------------------
    # Connected Module Tools (Tasks 1 - 6 + Blocklist)
    # ------------------------------------------------------------------

    def _nl_to_sql(self, question: str) -> str:
        """Bilingual deterministic NL2SQL fallback covering common SOC hunting queries."""
        q = question.lower().strip()
        ip = _extract_valid_ip(question)

        # Intentionally translate destructive intent so Task 4 safe_db proves C-level enforcement.
        if any(tok in q for tok in ("delete ", "drop ", "truncate ", "insert ", "update ", "احذف", "امسح", "اسقط", "حذف")):
            if "drop" in q or "اسقط" in q:
                return "DROP TABLE events"
            return "DELETE FROM events"

        if ip and any(tok in q for tok in ("user", "username", "target", "مستخدم", "حساب")):
            return (
                "SELECT username, COUNT(*) AS attempts, status "
                f"FROM events WHERE src_ip = '{ip}' "
                "GROUP BY username, status ORDER BY attempts DESC"
            )

        if ip:
            return (
                "SELECT id, timestamp, src_ip, username, event_type, status, port, endpoint "
                f"FROM events WHERE src_ip = '{ip}' ORDER BY timestamp DESC LIMIT 20"
            )

        if any(tok in q for tok in ("top", "most", "أكثر", "اكثر", "اعلى", "أعلى")) and any(
            tok in q for tok in ("ip", "اي بي", "أي بي", "ايبيهات", "عنوان")
        ):
            return (
                "SELECT src_ip, COUNT(*) AS failed_logins "
                "FROM events WHERE event_type = 'login' AND status = 'failed' "
                "GROUP BY src_ip ORDER BY failed_logins DESC LIMIT 10"
            )

        if any(tok in q for tok in ("how many", "count", "total", "كم", "عدد", "اجمالي", "إجمالي")):
            if any(tok in q for tok in ("fail", "فاشل", "فشل")):
                return "SELECT COUNT(*) AS failed_events FROM events WHERE status = 'failed'"
            return "SELECT COUNT(*) AS total_events FROM events"

        if any(tok in q for tok in ("fail", "failed", "فاشل", "فشل")):
            return (
                "SELECT id, timestamp, src_ip, username, port, endpoint "
                "FROM events WHERE event_type = 'login' AND status = 'failed' "
                "ORDER BY timestamp DESC LIMIT 20"
            )

        return (
            "SELECT id, timestamp, src_ip, username, event_type, status, port "
            "FROM events ORDER BY timestamp DESC LIMIT 20"
        )

    def query_logs(self, question_or_sql: str, max_rows: int = 20) -> dict[str, Any]:
        """Task 4: Query SIEM logs strictly via safe_db read-only C-level authorizer."""
        raw = (question_or_sql or "").strip()
        if not raw:
            return {"ok": False, "sql": "", "error": "Query must not be empty."}

        if SQL_START_RE.match(raw):
            sql = raw
            source = "direct_sql"
        elif self.use_llm and os.environ.get("GEMINI_API_KEY"):
            try:
                sql = question_to_sql(raw, model=self.model)
                source = "gemini_nl2sql"
            except Exception:
                sql = self._nl_to_sql(raw)
                source = "deterministic_nl2sql"
        else:
            sql = self._nl_to_sql(raw)
            source = "deterministic_nl2sql"

        res = run_safe_query(sql, db_path=self.siem_db_path, max_rows=max_rows)
        table = (
            format_results_table(res["columns"], res["rows"], limit=max_rows)
            if res.get("ok")
            else ""
        )
        return {"source": source, "sql": sql, "table": table, **res}

    def detect_correlated_attacks(
        self,
        window_minutes: int = 10,
        fail_threshold: int = 5,
        spray_users: int = 3,
    ) -> dict[str, Any]:
        """Task 6 (+ Task 2 rules): Run kill-chain correlation on read-only SIEM logs."""
        try:
            events = load_events(self.siem_db_path)
        except Exception as exc:
            return {"ok": False, "error": str(exc), "total_events": 0, "alerts": []}

        alerts = correlate(
            events,
            window=timedelta(minutes=window_minutes),
            fail_threshold=fail_threshold,
            spray_users=spray_users,
        )
        formatted_alerts = [
            {
                "rule": a.rule,
                "severity": a.severity,
                "src_ip": a.src_ip,
                "username": a.username,
                "confidence": a.confidence,
                "mitre": a.mitre,
                "summary": a.summary,
                "first_seen": a.first_seen,
                "last_seen": a.last_seen,
                "chain": a.chain,
                "recommended_actions": a.recommended_actions,
            }
            for a in alerts
        ]
        return {
            "ok": True,
            "total_events": len(events),
            "alert_count": len(formatted_alerts),
            "alerts": formatted_alerts,
        }

    def _fetch_ip_events(self, ip: str) -> list[dict[str, Any]]:
        """Load rich events for one validated IP via read-only safe_db."""
        res = run_safe_query(
            "SELECT id, timestamp, src_ip, username, event_type, status, port, endpoint, user_agent, payload "
            f"FROM events WHERE src_ip = '{ip}' ORDER BY timestamp, id",
            db_path=self.siem_db_path,
            max_rows=500,
        )
        if not res.get("ok"):
            # Fallback for legacy 6-column DB schema if needed
            res = run_safe_query(
                "SELECT id, timestamp, src_ip, username, event_type, status "
                f"FROM events WHERE src_ip = '{ip}' ORDER BY timestamp, id",
                db_path=self.siem_db_path,
                max_rows=500,
            )
        if not res.get("ok"):
            return []

        cols = res["columns"]
        return [dict(zip(cols, row)) for row in res["rows"]]

    def score_ip_risk(self, ip_address: str) -> dict[str, Any]:
        """Task 1 (+ Task 2 & Task 5): Calculate ML + rule + honeypot risk score for any IP."""
        ip = _validate_ip(ip_address)
        if ip is None:
            return {"ok": False, "error": f"Invalid IP address: {ip_address}"}

        detector = self._ensure_detector()
        ip_events = self._fetch_ip_events(ip)
        honeypot_hits = [
            h for h in load_honeypot_alerts(self.honeypot_db_path) if h.get("src_ip") == ip
        ]

        if not ip_events and not honeypot_hits:
            return {
                "ok": True,
                "ip_address": ip,
                "event_count": 0,
                "honeypot_hits": 0,
                "max_risk_score": 0.0,
                "mean_risk_score": 0.0,
                "anomaly_count": 0,
                "static_rule_hits": 0,
                "severity": "LOW",
                "top_features": {},
                "events": [],
            }

        scored = detector.score_events(ip_events, context_events=self._baseline_events) if ip_events else []
        static_hits = (
            static_rule_detect(ip_events, extra_rules=self.deployed_rules)
            if ip_events
            else []
        )
        max_ml = max((s.ai_risk_score for s in scored), default=0.0)
        mean_ml = round(sum(s.ai_risk_score for s in scored) / len(scored), 2) if scored else 0.0
        anomaly_count = sum(1 for s in scored if s.is_anomaly)
        static_count = sum(1 for hit in static_hits if hit)

        effective_risk = 100.0 if honeypot_hits else max_ml
        severity = (
            "CRITICAL"
            if effective_risk >= 80.0
            else "HIGH"
            if effective_risk >= 60.0
            else "MEDIUM"
            if effective_risk >= 40.0
            else "LOW"
        )
        top_scored = max(scored, key=lambda s: s.ai_risk_score) if scored else None

        return {
            "ok": True,
            "ip_address": ip,
            "event_count": len(ip_events),
            "honeypot_hits": len(honeypot_hits),
            "max_risk_score": effective_risk,
            "ml_max_score": max_ml,
            "mean_risk_score": mean_ml,
            "anomaly_count": anomaly_count,
            "static_rule_hits": static_count,
            "severity": severity,
            "top_features": top_scored.features if top_scored else {},
            "sample_event": top_scored.event if top_scored else (honeypot_hits[0] if honeypot_hits else {}),
        }

    def map_mitre_and_playbook(self, ip_address: str) -> dict[str, Any]:
        """Task 3 (+ Tasks 1, 5, 6): Map MITRE ATT&CK and response playbook for an IP."""
        ip = _validate_ip(ip_address)
        if ip is None:
            return {"ok": False, "error": f"Invalid IP address: {ip_address}"}

        risk_info = self.score_ip_risk(ip)
        corr = self.detect_correlated_attacks()
        corr_for_ip = [a for a in corr.get("alerts", []) if a.get("src_ip") == ip]
        hp_for_ip = [h for h in load_honeypot_alerts(self.honeypot_db_path) if h.get("src_ip") == ip]

        sample = dict(risk_info.get("sample_event") or {})
        sample["source_ip"] = ip
        sample["ai_risk_score"] = risk_info["max_risk_score"]
        sample["severity"] = risk_info["severity"]

        if hp_for_ip and not sample.get("alert_type"):
            sample["alert_type"] = "honeypot"
            sample.setdefault("resource", hp_for_ip[0].get("resource", ""))
            sample.setdefault("path", hp_for_ip[0].get("path", ""))
        elif corr_for_ip and not sample.get("rule"):
            sample["rule"] = corr_for_ip[0]["rule"]
            sample.setdefault("username", corr_for_ip[0]["username"])

        triage = analyze_alert(sample, use_llm=self.use_llm)
        return {
            "ok": True,
            "ip_address": ip,
            "risk": risk_info,
            "correlated_alerts": corr_for_ip,
            "honeypot_alerts": hp_for_ip,
            "triage": triage,
        }

    def get_honeypot_alerts(self, limit: int = 20) -> dict[str, Any]:
        """Task 5: Read and return deception honeypot alerts (read-only)."""
        alerts = load_honeypot_alerts(db_path=self.honeypot_db_path, limit=limit)
        return {"ok": True, "count": len(alerts), "alerts": alerts}

    def run_purple_team_audit(self) -> dict[str, Any]:
        """Task 2: Run Purple Team self-healing loop and activate synthesized rules."""
        detector = self._ensure_detector()
        report = run_purple_team_cycle(
            detector=detector,
            use_llm=self.use_llm,
            benign_events=self._baseline_events,
            rules_path=self.rules_path,
        )
        self.deployed_rules = list(report.synthesized_rules)
        return {
            "ok": True,
            "total_attacks": report.total_attacks,
            "static_detected": report.static_detected,
            "ml_detected": report.ml_detected,
            "missed_before_healing": report.missed_before_healing,
            "synthesized_rules": [r.to_dict() for r in report.synthesized_rules],
            "false_positives": report.false_positives,
            "final_coverage_pct": report.final_coverage_pct,
            "holdout_coverage_pct": report.holdout_coverage_pct,
        }

    def get_blocklist(self) -> list[str]:
        """Read current entries from blocklist.txt."""
        if not self.blocklist_path.exists():
            return []
        return [
            line.strip()
            for line in self.blocklist_path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

    def _is_ip_blocked(self, ip: str) -> bool:
        for entry in self.get_blocklist():
            token = entry.split()[0].strip()
            if token == ip:
                return True
        return False

    def request_block_ip(self, ip_address: str, reason: str = "") -> dict[str, Any]:
        """Stage an IP block request awaiting explicit human approval (no write yet)."""
        ip = _validate_ip(ip_address)
        if ip is None:
            return {"ok": False, "status": "invalid_ip", "error": f"Invalid IP: {ip_address}"}

        if self._is_ip_blocked(ip):
            return {
                "ok": True,
                "status": "already_blocked",
                "ip_address": ip,
                "blocklist_path": str(self.blocklist_path),
            }

        analysis = self.map_mitre_and_playbook(ip)
        triage = analysis["triage"]
        risk = analysis["risk"]
        is_internal = bool(triage["iocs"].get("internal_ips")) and not triage["iocs"].get("external_ips")
        mitre = triage["mitre_attack"]
        final_reason = reason.strip() or triage["root_cause"]

        self.pending_block = PendingBlock(
            ip_address=ip,
            reason=final_reason,
            risk_score=float(risk["max_risk_score"]),
            severity=str(risk["severity"]),
            mitre_id=str(mitre["id"]),
            mitre_name=str(mitre["name"]),
            is_internal=is_internal,
            requested_at=datetime.now().isoformat(timespec="seconds"),
        )
        return {
            "ok": True,
            "status": "pending_approval",
            "ip_address": ip,
            "risk_score": self.pending_block.risk_score,
            "severity": self.pending_block.severity,
            "mitre_id": self.pending_block.mitre_id,
            "mitre_name": self.pending_block.mitre_name,
            "is_internal": is_internal,
            "blocklist_path": str(self.blocklist_path),
            "note": "No OS firewall rule will be changed; awaiting approval to write to blocklist.txt.",
        }

    def resolve_pending_block(self, approve: bool) -> dict[str, Any]:
        """Execute or cancel a pending IP block after explicit user confirmation."""
        if self.pending_block is None:
            return {"ok": False, "status": "no_pending_block"}

        pending = self.pending_block
        self.pending_block = None

        if not approve:
            return {
                "ok": True,
                "status": "cancelled",
                "ip_address": pending.ip_address,
            }

        self.blocklist_path.parent.mkdir(parents=True, exist_ok=True)
        if not self._is_ip_blocked(pending.ip_address):
            safe_reason = re.sub(r"[\r\n]+", " ", pending.reason)[:140]
            line = (
                f"{pending.ip_address}  "
                f"# blocked_at={datetime.now().isoformat(timespec='seconds')} "
                f"severity={pending.severity} risk={pending.risk_score} "
                f"mitre={pending.mitre_id} reason={safe_reason}\n"
            )
            if not self.blocklist_path.exists():
                header = (
                    "# SentinelAI Approved IP Blocklist (file-based only; no firewall integration)\n"
                )
                self.blocklist_path.write_text(header + line, encoding="utf-8")
            else:
                with self.blocklist_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)

        return {
            "ok": True,
            "status": "blocked",
            "ip_address": pending.ip_address,
            "blocklist_path": str(self.blocklist_path),
        }

    # ------------------------------------------------------------------
    # Bilingual Response Formatters (Arabic & English)
    # ------------------------------------------------------------------

    def _fmt_help(self, lang: str) -> str:
        if lang == "ar":
            return (
                "أهلاً بك! أنا مساعد الـ SOC الذكي (SentinelAI). أقدر أساعدك بالعربي أو الإنجليزي في:\n"
                "1) استعلام السجلات (قراءة فقط عبر safe_db): مثال «أكثر IPs فشلاً» أو «SELECT COUNT(*) FROM events»\n"
                "2) كشف الهجمات بالارتباط (Correlation): مثال «اكتشف الهجمات»\n"
                "3) حساب درجة خطورة أي IP بالـ ML وخريطة MITRE وPlaybook: مثال «حلل 203.0.113.45»\n"
                "4) عرض تنبيهات الـ Honeypot: مثال «اعرض تنبيهات الهوني بوت»\n"
                "5) فحص البيربل تيم (Purple Team): مثال «شغل البيربل تيم»\n"
                "6) حظر IP بعد موافقتك (يكتب في blocklist.txt فقط): مثال «احظر 203.0.113.45»"
            )
        return (
            "Hello! I am the SentinelAI SOC Agent. I communicate in English and Arabic across all 6 modules:\n"
            "1) Read-only log queries (via safe_db): e.g. 'show top failed IPs' or 'SELECT COUNT(*) FROM events'\n"
            "2) Kill-chain attack correlation: e.g. 'detect attacks'\n"
            "3) ML IP risk score + MITRE ATT&CK + playbook: e.g. 'analyze 203.0.113.45'\n"
            "4) Deception honeypot alerts: e.g. 'show honeypot alerts'\n"
            "5) Purple Team self-healing audit: e.g. 'run purple team'\n"
            "6) Approval-gated IP blocking (writes to blocklist.txt only): e.g. 'block 203.0.113.45'"
        )

    def _fmt_query_result(self, res: dict[str, Any], lang: str) -> str:
        if not res.get("ok"):
            if lang == "ar":
                return (
                    f"[مرفوض - حماية القراءة فقط safe_db]\n"
                    f"الاستعلام: {res.get('sql')}\n"
                    f"السبب: {res.get('error')}"
                )
            return (
                f"[BLOCKED by safe_db Read-Only Guard]\n"
                f"SQL: {res.get('sql')}\n"
                f"Reason: {res.get('error')}"
            )
        header = (
            f"[نتيجة استعلام السجلات (قراءة فقط)]\nSQL: {res['sql']}\n"
            if lang == "ar"
            else f"[Read-Only Log Query Result]\nSQL: {res['sql']}\n"
        )
        return header + res["table"]

    def _fmt_correlation(self, res: dict[str, Any], lang: str) -> str:
        if not res.get("ok"):
            return (f"خطأ في محرك الارتباط: {res.get('error')}" if lang == "ar" else f"Correlation error: {res.get('error')}")

        alerts = res["alerts"]
        if not alerts:
            return (
                f"تم تحليل {res['total_events']} حدث — لم يتم رصد سلاسل هجوم مرتبطة."
                if lang == "ar"
                else f"Analysed {res['total_events']} events — no correlated kill-chain attacks found."
            )

        lines = [
            (
                f"تم تحليل {res['total_events']} حدث ورصد {len(alerts)} سلسلة هجوم:"
                if lang == "ar"
                else f"Analysed {res['total_events']} events and detected {len(alerts)} correlated attack(s):"
            )
        ]
        for a in alerts:
            mitre_str = "; ".join(a["mitre"])
            if lang == "ar":
                lines.append(
                    f"- [{a['severity']} | ثقة {a['confidence']}%] {a['rule']} | IP: {a['src_ip']} | مستخدم: {a['username']}\n"
                    f"  MITRE: {mitre_str}\n"
                    f"  الفترة: {a['first_seen']} -> {a['last_seen']}"
                )
            else:
                lines.append(
                    f"- [{a['severity']} | {a['confidence']}% confidence] {a['rule']} | IP: {a['src_ip']} | User: {a['username']}\n"
                    f"  MITRE: {mitre_str}\n"
                    f"  Window: {a['first_seen']} -> {a['last_seen']}"
                )
        return "\n".join(lines)

    def _fmt_ip_assessment(self, data: dict[str, Any], lang: str) -> str:
        if not data.get("ok"):
            return str(data.get("error", "Invalid IP"))

        risk = data["risk"]
        triage = data["triage"]
        mitre = triage["mitre_attack"]
        cont = triage["containment"]
        ip = data["ip_address"]
        playbook_lines = "\n".join(f"  {i + 1}. {step}" for i, step in enumerate(triage["playbook"]))

        if lang == "ar":
            return (
                f"[تقييم الخطورة والـ MITRE والـ Playbook للعنوان {ip}]\n"
                f"- درجة الخطورة (ML/SIEM): {risk['max_risk_score']}/100 ({risk['severity']}) | "
                f"أحداث: {risk['event_count']} | شاذة: {risk['anomaly_count']} | "
                f"قواعد ثابتة: {risk['static_rule_hits']} | تنبيهات Honeypot: {risk['honeypot_hits']}\n"
                f"- هجمات مرتبطة (Correlation): {len(data['correlated_alerts'])}\n"
                f"- MITRE ATT&CK: {mitre['id']} - {mitre['name']} ({mitre['tactic']})\n"
                f"- الاحتواء المقترح: {cont['action']} ({cont['scope']})\n"
                f"- السبب الجذري: {triage['root_cause']}\n"
                f"- خطة الاستجابة (Playbook):\n{playbook_lines}\n"
                f"(لإضافته إلى {self.blocklist_path.name} بعد موافقتك اكتب: احظر {ip})"
            )

        return (
            f"[ML Risk, MITRE ATT&CK & Playbook for {ip}]\n"
            f"- Risk Score (ML/SIEM): {risk['max_risk_score']}/100 ({risk['severity']}) | "
            f"Events: {risk['event_count']} | Anomalies: {risk['anomaly_count']} | "
            f"Static/Rule Hits: {risk['static_rule_hits']} | Honeypot Hits: {risk['honeypot_hits']}\n"
            f"- Correlated Kill-Chain Alerts: {len(data['correlated_alerts'])}\n"
            f"- MITRE ATT&CK: {mitre['id']} - {mitre['name']} ({mitre['tactic']})\n"
            f"- Recommended Containment: {cont['action']} ({cont['scope']})\n"
            f"- Root Cause: {triage['root_cause']}\n"
            f"- Response Playbook:\n{playbook_lines}\n"
            f"(To stage blocking {ip} in {self.blocklist_path.name} pending your approval, say: block {ip})"
        )

    def _fmt_honeypots(self, data: dict[str, Any], lang: str) -> str:
        alerts = data.get("alerts", [])
        if not alerts:
            return (
                "لا توجد تنبيهات Honeypot مسجلة حالياً."
                if lang == "ar"
                else "No honeypot alerts recorded yet."
            )
        lines = [
            (
                f"[تنبيهات الـ Honeypot ({len(alerts)} تنبيه)]:"
                if lang == "ar"
                else f"[Deception Honeypot Alerts ({len(alerts)})]:"
            )
        ]
        for a in alerts:
            lines.append(
                f"- [{a.get('severity')} {a.get('confidence')}%] {a.get('method', 'GET')} {a.get('path', '')} "
                f"from {a.get('src_ip', 'unknown')} -> {a.get('resource')}: {a.get('event_type')} ({a.get('timestamp')})"
            )
        return "\n".join(lines)

    def _fmt_purple_team(self, data: dict[str, Any], lang: str) -> str:
        rules_desc = ", ".join(r["name"] for r in data["synthesized_rules"]) or ("لا يوجد" if lang == "ar" else "none")
        if lang == "ar":
            return (
                "[تقرير البيربل تيم (Self-Healing)]\n"
                f"- القواعد الثابتة: {data['static_detected']}/{data['total_attacks']} | ML: {data['ml_detected']}/{data['total_attacks']}\n"
                f"- الفجوات المكتشفة: {data['missed_before_healing']} | القواعد المولّدة: {rules_desc}\n"
                f"- False Positives: {data['false_positives']} | التغطية النهائية: {data['final_coverage_pct']}% | Holdout: {data['holdout_coverage_pct']}%"
            )
        return (
            "[Purple Team Self-Healing Report]\n"
            f"- Static: {data['static_detected']}/{data['total_attacks']} | ML: {data['ml_detected']}/{data['total_attacks']}\n"
            f"- Gaps Found: {data['missed_before_healing']} | Synthesized Rules: {rules_desc}\n"
            f"- False Positives: {data['false_positives']} | Final Coverage: {data['final_coverage_pct']}% | Holdout: {data['holdout_coverage_pct']}%"
        )

    def _fmt_block_request(self, res: dict[str, Any], lang: str) -> str:
        status = res.get("status")
        ip = res.get("ip_address", "")
        if status == "invalid_ip":
            return (
                f"عنوان IP غير صالح: {res.get('error')}"
                if lang == "ar"
                else f"Invalid IP address: {res.get('error')}"
            )
        if status == "already_blocked":
            return (
                f"العنوان {ip} موجود بالفعل في {res['blocklist_path']}."
                if lang == "ar"
                else f"IP {ip} is already present in {res['blocklist_path']}."
            )

        warn_ar = "\n⚠️ تحذير: هذا العنوان يبدو ضمن شبكة داخلية (Internal IP)." if res.get("is_internal") else ""
        warn_en = "\n⚠️ Warning: This IP appears to be an internal network address." if res.get("is_internal") else ""
        if lang == "ar":
            return (
                f"[طلب موافقة على الحظر]\n"
                f"هل توافق على إضافة العنوان {ip} إلى {res['blocklist_path']}؟{warn_ar}\n"
                f"- الخطورة: {res['risk_score']}/100 ({res['severity']}) | MITRE: {res['mitre_id']} ({res['mitre_name']})\n"
                f"- ملاحظة: لن يتم تعديل أي Firewall فعلي؛ الكتابة في الملف فقط.\n"
                f"رد بـ (نعم / موافق) للتنفيذ أو (لا / إلغاء) للرفض."
            )
        return (
            f"[Approval Required to Block IP]\n"
            f"Do you approve adding {ip} to {res['blocklist_path']}?{warn_en}\n"
            f"- Risk: {res['risk_score']}/100 ({res['severity']}) | MITRE: {res['mitre_id']} ({res['mitre_name']})\n"
            f"- Note: This writes only to {self.blocklist_path.name} with no OS firewall integration.\n"
            f"Reply with 'yes' / 'approve' to confirm, or 'no' / 'cancel' to abort."
        )

    def _fmt_block_resolution(self, res: dict[str, Any], lang: str) -> str:
        status = res.get("status")
        ip = res.get("ip_address", "")
        if status == "cancelled":
            return (
                f"تم إلغاء حظر {ip}. لم يتم تعديل {self.blocklist_path.name}."
                if lang == "ar"
                else f"Block cancelled for {ip}. {self.blocklist_path.name} was not modified."
            )
        if status == "blocked":
            return (
                f"تمت الموافقة: تمت إضافة {ip} إلى {res['blocklist_path']} (حظر عبر الملف فقط بدون ربط Firewall)."
                if lang == "ar"
                else f"Approved: wrote {ip} to {res['blocklist_path']} (file-only blocklist; no firewall changes)."
            )
        return "لا يوجد طلب حظر معلق." if lang == "ar" else "No pending IP block request."

    def _fmt_blocklist(self, lang: str) -> str:
        entries = self.get_blocklist()
        if not entries:
            return (
                f"ملف {self.blocklist_path.name} فارغ أو غير موجود بعد."
                if lang == "ar"
                else f"{self.blocklist_path.name} is empty or does not exist yet."
            )
        body = "\n".join(f"- {line}" for line in entries)
        return (
            f"[قائمة الحظر الحالية ({self.blocklist_path.name})]:\n{body}"
            if lang == "ar"
            else f"[Current Blocklist ({self.blocklist_path.name})]:\n{body}"
        )

    # ------------------------------------------------------------------
    # Intent Routing & Optional Gemini Tool-Calling Loop
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_approval(text: str) -> bool | None:
        cleaned = re.sub(r"[^\w\u0600-\u06FF\s]", " ", (text or "").lower()).strip()
        tokens = set(cleaned.split())
        if not tokens:
            return None
        if tokens & APPROVE_TOKENS and not (tokens & REJECT_TOKENS):
            return True
        if tokens & REJECT_TOKENS and not (tokens & APPROVE_TOKENS):
            return False
        return None

    def _handle_deterministic(self, user_message: str, lang: str) -> str:
        msg = user_message.strip()
        lower = msg.lower()
        ip = _extract_valid_ip(msg)

        if any(tok in lower for tok in ("help", "commands", "what can you do", "مساعدة", "اوامر", "أوامر", "تقدر تعمل")):
            return self._fmt_help(lang)

        if any(tok in lower for tok in ("blocklist", "قائمة الحظر", "المحظورين")):
            return self._fmt_blocklist(lang)

        if any(tok in lower for tok in ("block", "ban", "احظر", "حظر", "بلوك")) and not any(
            tok in lower for tok in ("select ", "from ", "unblock")
        ):
            if not ip:
                return (
                    "من فضلك حدد عنوان IP صحيح المراد حظره (مثال: احظر 203.0.113.45)."
                    if lang == "ar"
                    else "Please specify a valid IP address to block (e.g., 'block 203.0.113.45')."
                )
            return self._fmt_block_request(self.request_block_ip(ip), lang)

        if any(tok in lower for tok in ("honeypot", "canary", "decoy", "هوني بوت", "هونيبوت", "مصيدة", "فخ")):
            return self._fmt_honeypots(self.get_honeypot_alerts(), lang)

        if any(tok in lower for tok in ("purple team", "self-heal", "self heal", "بيربل تيم", "الفجوات")):
            return self._fmt_purple_team(self.run_purple_team_audit(), lang)

        if any(
            tok in lower
            for tok in (
                "correlat",
                "kill chain",
                "kill-chain",
                "detect attack",
                "find attack",
                "ارتباط",
                "الارتباط",
                "اكتشف الهجمات",
                "كشف الهجمات",
                "حلل الهجمات",
            )
        ):
            return self._fmt_correlation(self.detect_correlated_attacks(), lang)

        if ip and any(
            tok in lower
            for tok in (
                "risk",
                "score",
                "mitre",
                "playbook",
                "analy",
                "triage",
                "investigat",
                "check ip",
                "خطور",
                "تقييم",
                "احسب",
                "تحليل",
                "حلل",
                "افحص",
                "ميتري",
                "بلايبوك",
            )
        ):
            return self._fmt_ip_assessment(self.map_mitre_and_playbook(ip), lang)

        if SQL_START_RE.match(msg) or any(
            tok in lower
            for tok in (
                "query",
                "sql",
                "log",
                "event",
                "failed",
                "top",
                "how many",
                "delete",
                "drop",
                "insert",
                "update",
                "استعلام",
                "سجل",
                "احداث",
                "أحداث",
                "اكتر",
                "أكثر",
                "فشل",
                "كم",
                "احذف",
                "امسح",
            )
        ):
            return self._fmt_query_result(self.query_logs(msg), lang)

        if ip:
            return self._fmt_ip_assessment(self.map_mitre_and_playbook(ip), lang)

        return self._fmt_help(lang)

    def _run_gemini_agent(self, user_message: str, lang: str) -> str | None:
        """Run Gemini function-calling across all 6 SentinelAI modules."""
        api_key = os.environ.get("GEMINI_API_KEY")
        if not api_key:
            return None

        try:
            from google import genai
            from google.genai import types

            client = genai.Client(api_key=api_key)

            def tool_query_logs(question_or_sql: str) -> dict[str, Any]:
                """Query SIEM logs strictly in read-only mode via safe_db (accepts SQL or natural language)."""
                return self.query_logs(question_or_sql)

            def tool_detect_attacks() -> dict[str, Any]:
                """Run the kill-chain Event Correlation Engine over SIEM events."""
                return self.detect_correlated_attacks()

            def tool_score_ip_risk(ip_address: str) -> dict[str, Any]:
                """Calculate ML Isolation Forest risk score and rule/honeypot hits for an IP."""
                return self.score_ip_risk(ip_address)

            def tool_map_mitre_and_playbook(ip_address: str) -> dict[str, Any]:
                """Map MITRE ATT&CK technique, IOCs, containment, and response playbook for an IP."""
                return self.map_mitre_and_playbook(ip_address)

            def tool_get_honeypot_alerts(limit: int = 20) -> dict[str, Any]:
                """Fetch recent canary deception honeypot alerts (read-only)."""
                return self.get_honeypot_alerts(limit=limit)

            def tool_run_purple_team() -> dict[str, Any]:
                """Run the Autonomous Purple Team self-healing cycle and activate synthesized regex rules."""
                return self.run_purple_team_audit()

            def tool_request_block_ip(ip_address: str, reason: str = "") -> dict[str, Any]:
                """Stage an IP block request pending explicit human approval (writes to blocklist.txt only after approval)."""
                return self.request_block_ip(ip_address, reason=reason)

            def tool_get_blocklist() -> list[str]:
                """List currently approved IPs in blocklist.txt."""
                return self.get_blocklist()

            tools = [
                tool_query_logs,
                tool_detect_attacks,
                tool_score_ip_risk,
                tool_map_mitre_and_playbook,
                tool_get_honeypot_alerts,
                tool_run_purple_team,
                tool_request_block_ip,
                tool_get_blocklist,
            ]
            tool_map = {fn.__name__: fn for fn in tools}

            system_instruction = (
                "You are SentinelAI, a professional bilingual (Arabic and English) SOC AI Agent.\n"
                f"Reply in {'Arabic' if lang == 'ar' else 'English'} matching the user's language.\n"
                "Use the provided tools for all log queries (safe_db read-only), correlation, ML risk scoring, "
                "MITRE & playbook mapping, honeypot alerts, Purple Team audits, and IP block requests.\n"
                "CRITICAL SAFETY RULE: Never claim an IP is blocked until the user explicitly approves a pending "
                "block request. Blocking only writes to blocklist.txt (no OS firewall integration)."
            )

            contents: list[Any] = [
                types.Content(role="user", parts=[types.Part.from_text(text=user_message)])
            ]
            config = types.GenerateContentConfig(
                system_instruction=system_instruction,
                tools=tools,
            )

            for _ in range(5):
                resp = client.models.generate_content(
                    model=self.model,
                    contents=contents,
                    config=config,
                )
                calls = getattr(resp, "function_calls", None) or []
                if not calls:
                    text = (resp.text or "").strip()
                    return text or None

                if resp.candidates and resp.candidates[0].content:
                    contents.append(resp.candidates[0].content)

                fn_parts: list[Any] = []
                for call in calls:
                    fn = tool_map.get(call.name)
                    if fn is None:
                        result: Any = {"error": f"Unknown tool: {call.name}"}
                    else:
                        args = dict(call.args or {})
                        result = fn(**args)
                    fn_parts.append(
                        types.Part.from_function_response(
                            name=call.name,
                            response={"result": json.loads(json.dumps(result, default=str))},
                        )
                    )
                contents.append(types.Content(role="user", parts=fn_parts))

            return None
        except Exception:
            return None

    def chat(self, user_message: str) -> str:
        """Process one user message in Arabic or English and return the agent's reply."""
        msg = (user_message or "").strip()
        lang = self._resolve_lang(msg)

        if not msg:
            return self._fmt_help(lang)

        # Always enforce human-in-the-loop approval deterministically before anything else.
        if self.pending_block is not None:
            decision = self._parse_approval(msg)
            if decision is not None:
                res = self.resolve_pending_block(approve=decision)
                reply = self._fmt_block_resolution(res, lang)
                self._history.append({"user": msg, "assistant": reply})
                return reply

        if self.use_llm and os.environ.get("GEMINI_API_KEY"):
            llm_reply = self._run_gemini_agent(msg, lang)
            if llm_reply:
                self._history.append({"user": msg, "assistant": llm_reply})
                return llm_reply

        reply = self._handle_deterministic(msg, lang)
        if self.pending_block is not None and "block" not in msg.lower() and "احظر" not in msg and "حظر" not in msg:
            reminder = (
                f"\n\n[ملاحظة: ما زال هناك طلب حظر معلق للعنوان {self.pending_block.ip_address} — رد بـ 'نعم' للتأكيد أو 'لا' للإلغاء.]"
                if lang == "ar"
                else f"\n\n[Note: Pending block for {self.pending_block.ip_address} is still awaiting 'yes' or 'no'.]"
            )
            reply += reminder

        self._history.append({"user": msg, "assistant": reply})
        return reply

    def interactive_cli(self) -> None:
        """Run an interactive bilingual CLI chat session."""
        print("=" * 72)
        print("  SentinelAI Bilingual SOC Agent (Arabic / English)")
        print("  Type 'help' or 'مساعدة' for commands, 'exit' or 'خروج' to quit.")
        print("=" * 72)
        while True:
            try:
                user_input = input("\nsoc-agent> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not user_input:
                continue
            if user_input.lower() in {"exit", "quit", "خروج"}:
                break
            print()
            print(self.chat(user_input))


def bootstrap_demo_workspace(base_dir: Path) -> tuple[Path, Path, Path]:
    """Initialize realistic demo SIEM DB, Honeypot DB, and blocklist path in ``base_dir``."""
    siem_db = base_dir / "siem.db"
    honeypot_db = base_dir / "honeypot.db"
    blocklist = base_dir / "blocklist.txt"

    setup_database(siem_db, normal_count=100, attack_count=0, seed=42)
    inject_demo_scenarios(siem_db)

    init_db(honeypot_db)
    log_event(
        "Fake Database",
        "Database access attempt",
        db_path=honeypot_db,
        src_ip="203.0.113.45",
        method="GET",
        path="/decoy/database",
        user_agent="sqlmap/1.8",
    )
    log_event(
        "Fake Admin",
        "Admin account interaction",
        db_path=honeypot_db,
        src_ip="198.51.100.99",
        method="POST",
        path="/decoy/admin",
        user_agent="python-requests/2.31.0",
        payload_preview="attempted_user=admin",
    )
    log_event(
        "Fake .env",
        "Configuration file access",
        db_path=honeypot_db,
        src_ip="45.33.32.156",
        method="GET",
        path="/decoy/config",
        user_agent="curl/8.7.1",
        payload_preview="canary_token=CANARY-ENV-98421",
    )

    return siem_db, honeypot_db, blocklist


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="SentinelAI Bilingual AI SOC Agent")
    parser.add_argument("--siem-db", type=Path, default=None, help="Path to siem.db")
    parser.add_argument("--honeypot-db", type=Path, default=None, help="Path to honeypot.db")
    parser.add_argument("--blocklist", type=Path, default=Path("blocklist.txt"), help="Path to blocklist.txt")
    parser.add_argument("--rules", type=Path, default=None, help="Optional Purple Team rules JSON path")
    parser.add_argument("--use-llm", action="store_true", help="Enable Gemini tool-calling (requires GEMINI_API_KEY)")
    parser.add_argument("--lang", choices=("auto", "ar", "en"), default="auto", help="Force agent reply language")
    parser.add_argument("-q", "--query", help="Run a single query instead of interactive chat")
    parser.add_argument("--demo-db", action="store_true", help="Spin up a temporary populated demo workspace")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    if args.demo_db or (args.siem_db is None and not DEFAULT_SIEM_DB.exists()):
        with tempfile.TemporaryDirectory(prefix="sentinelai_agent_") as tmpdir:
            tmp = Path(tmpdir)
            siem_db, honeypot_db, _ = bootstrap_demo_workspace(tmp)
            agent = SentinelSOCAgent(
                siem_db_path=args.siem_db or siem_db,
                honeypot_db_path=args.honeypot_db or honeypot_db,
                blocklist_path=args.blocklist,
                rules_path=args.rules,
                use_llm=args.use_llm,
                language=args.lang,
            )
            if args.query:
                print(agent.chat(args.query))
            else:
                agent.interactive_cli()
        return

    agent = SentinelSOCAgent(
        siem_db_path=args.siem_db or DEFAULT_SIEM_DB,
        honeypot_db_path=args.honeypot_db or DEFAULT_HONEYPOT_DB,
        blocklist_path=args.blocklist,
        rules_path=args.rules,
        use_llm=args.use_llm,
        language=args.lang,
    )
    if args.query:
        print(agent.chat(args.query))
    else:
        agent.interactive_cli()


if __name__ == "__main__":
    main()
