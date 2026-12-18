"""SentinelAI & ML-Enhanced Mini SIEM — Unified Pipeline Entrypoint.

Integrates all six modules:
  Task 1: Machine Learning (Isolation Forest) Anomaly Detection Core
  Task 2: Autonomous Purple Team (Self-Healing Regex Synthesis)
  Task 3: AI Blue Team Analyst (Root Cause, IOCs, MITRE ATT&CK, Playbook)
  Task 4: NL2SQL Threat Hunter (Hardened C-Level Read-Only SQLite)
  Task 5: Deception Honeypots (Canary Decoys -> 100% CRITICAL Alerts)
  Task 6: Event Correlation Engine (Multi-Stage Kill-Chain Detection)
"""

from __future__ import annotations

import argparse
import os
import tempfile
from pathlib import Path

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")

from ai_agent import SentinelSOCAgent
from ai_agent.soc_agent import main as run_agent_cli
from task1_ml_anomaly import AnomalyDetector, generate_normal_events
from task2_purple_team import generate_adaptive_campaign, run_purple_team_cycle
from task3_blue_team import analyze_alert
from task4_nl2sql import run_safe_query, setup_database
from task5_honeypots import create_app
from task6_correlation import correlate, format_alert, inject_demo_scenarios, load_events


def run_full_demo(use_llm: bool = False) -> None:
    """Execute an end-to-end demonstration of all 6 SentinelAI modules + SOC Agent."""
    print("=" * 72)
    print("  SentinelAI & ML-Enhanced Mini SIEM — Full Unified SOC Pipeline")
    print("=" * 72)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        rules_file = tmp_path / "purple_team_rules.json"
        siem_db = tmp_path / "siem.db"
        honeypot_db = tmp_path / "honeypot.db"
        blocklist_file = tmp_path / "blocklist.txt"

        # --- Task 1: ML Anomaly Detection Core ---
        print("\n[Task 1] Machine Learning (Anomaly Detection) Core")
        normal_events = generate_normal_events(count=800, seed=42)
        detector = AnomalyDetector().fit(normal_events)
        campaign = generate_adaptive_campaign()
        scored = detector.score_events(campaign)
        ml_anomalies = [s for s in scored if s.is_anomaly]
        mean_risk = sum(s.ai_risk_score for s in scored) / len(scored)
        print(f"  Trained Isolation Forest on {len(normal_events)} synthetic normal events.")
        print(f"  Scored {len(campaign)} adaptive attacks -> {len(ml_anomalies)}/{len(campaign)} detected (Mean Risk: {mean_risk:.1f}/100)")

        # --- Task 2: Autonomous Purple Team (Self-Healing) ---
        print("\n[Task 2] Autonomous Purple Team (Self-Healing)")
        pt_report = run_purple_team_cycle(
            detector=detector,
            use_llm=use_llm,
            benign_events=normal_events,
            rules_path=rules_file,
        )
        print(f"  Static Rules Detected : {pt_report.static_detected}/{pt_report.total_attacks}")
        print(f"  ML Detector Detected  : {pt_report.ml_detected}/{pt_report.total_attacks} (Mean Risk: {pt_report.mean_risk_score}/100)")
        print(f"  Gaps Found            : {pt_report.missed_before_healing}")
        print(f"  Synthesized Rules     : {len(pt_report.synthesized_rules)}")
        for rule in pt_report.synthesized_rules:
            print(f"    - {rule.name} [{rule.source}]: /{rule.pattern}/ ({rule.target_strategy})")
        print(f"  False Positives (Base): {pt_report.false_positives}/{len(normal_events)}")
        print(f"  Final Coverage        : {pt_report.final_detected}/{pt_report.total_attacks} ({pt_report.final_coverage_pct}%)")
        if pt_report.holdout_coverage_pct is not None:
            print(f"  Unseen Holdout Cov.   : {pt_report.holdout_coverage_pct}%")
        if use_llm and pt_report.llm_error:
            print(f"  LLM Notice            : {pt_report.llm_error}")

        # --- Task 3: AI Blue Team Analyst ---
        print("\n[Task 3] AI Blue Team Analyst")
        top_scored = max(scored, key=lambda s: s.ai_risk_score)
        blue_event = {
            **top_scored.event,
            "source_ip": top_scored.event.get("src_ip"),
            "ai_risk_score": top_scored.ai_risk_score,
        }
        triage = analyze_alert(blue_event, use_llm=use_llm)
        print(f"  Source     : {triage['analysis_source']} | Severity: {triage['severity']}")
        print(f"  Root Cause : {triage['root_cause']}")
        print(f"  MITRE      : {triage['mitre_attack']['id']} - {triage['mitre_attack']['name']} ({triage['mitre_attack']['tactic']})")
        print(f"  Containment: {triage['containment']['action']} ({triage['containment']['scope']}) -> {triage['containment']['target_ip']}")

        # --- Task 4 & Task 6: NL2SQL Read-Only Guard + Event Correlation Engine ---
        setup_database(siem_db, normal_count=100, attack_count=0, seed=42)
        inject_demo_scenarios(siem_db)

        print("\n[Task 4] NL2SQL Threat Hunter (Hardened Read-Only Authorizer)")
        ok_res = run_safe_query("SELECT COUNT(*) AS total_events FROM events", db_path=siem_db)
        blocked_res = run_safe_query("DELETE FROM events", db_path=siem_db)
        print(f"  Read Query  : ok={ok_res['ok']} rows={ok_res.get('rows')}")
        print(f"  Write Guard : ok={blocked_res['ok']} error={blocked_res.get('error')}")

        # --- Task 5: Deception Honeypots ---
        print("\n[Task 5] Deception Honeypots")
        app = create_app(db_path=honeypot_db)
        client = app.test_client()
        client.get("/decoy/database", headers={"User-Agent": "sqlmap/1.8", "X-Forwarded-For": "203.0.113.45"})
        client.post(
            "/decoy/admin",
            json={"username": "admin"},
            headers={"User-Agent": "python-requests/2.31.0", "X-Forwarded-For": "198.51.100.99"},
        )
        client.get("/decoy/config", headers={"User-Agent": "curl/8.7.1", "X-Forwarded-For": "45.33.32.156"})
        honeypot_alerts = client.get("/alerts").get_json()
        print(f"  Triggered 3 canary decoys -> {len(honeypot_alerts)} CRITICAL (100% confidence) alerts logged.")
        for ha in honeypot_alerts:
            print(
                f"    - [{ha['severity']} {ha['confidence']}%] {ha['method']} {ha['path']} "
                f"from {ha['src_ip']} -> {ha['resource']}: {ha['event_type']}"
            )

        # --- Task 6: Event Correlation Engine ---
        print("\n[Task 6] Event Correlation Engine")
        events = load_events(siem_db)
        correlated_alerts = correlate(events)
        print(f"  Analysed {len(events)} events -> {len(correlated_alerts)} correlated kill-chain alert(s)")
        for alert in correlated_alerts:
            print(format_alert(alert, max_chain=4))

        # --- Unified Bilingual AI SOC Agent ---
        print("\n[AI SOC Agent] Connected Bilingual Assistant (Tasks 1-6 + Approval Blocklist)")
        agent = SentinelSOCAgent(
            siem_db_path=siem_db,
            honeypot_db_path=honeypot_db,
            blocklist_path=blocklist_file,
            rules_path=rules_file,
            use_llm=use_llm,
        )
        print("  > Query (EN) :", agent.chat("analyze 203.0.113.45").splitlines()[0])
        print("  > Block Flow :", agent.chat("احظر 203.0.113.45").splitlines()[1])
        print("  > Approval   :", agent.chat("نعم"))

    print("\n" + "=" * 72)
    print("  Pipeline completed successfully.")
    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelAI & ML-Enhanced Mini SIEM")
    parser.add_argument(
        "--agent",
        action="store_true",
        help="Launch the interactive bilingual (Arabic/English) AI SOC Agent.",
    )
    parser.add_argument(
        "--use-llm",
        action="store_true",
        help="Use Gemini API for Task 2, Task 3, Task 4, and SOC Agent tool-calling (requires GEMINI_API_KEY).",
    )
    parser.add_argument("--siem-db", type=Path, default=None, help="Path to siem.db for --agent mode.")
    parser.add_argument("--honeypot-db", type=Path, default=None, help="Path to honeypot.db for --agent mode.")
    parser.add_argument("--blocklist", type=Path, default=Path("blocklist.txt"), help="Path to blocklist.txt.")
    parser.add_argument("--rules", type=Path, default=None, help="Optional Purple Team rules JSON path.")
    parser.add_argument("--lang", choices=("auto", "ar", "en"), default="auto", help="Agent language mode.")
    parser.add_argument("-q", "--query", help="Run a single query against --agent and exit.")
    parser.add_argument("--demo-db", action="store_true", help="Populate temporary demo DBs for --agent.")
    args = parser.parse_args()

    if args.agent or args.query:
        agent_argv: list[str] = ["--blocklist", str(args.blocklist), "--lang", args.lang]
        if args.siem_db:
            agent_argv += ["--siem-db", str(args.siem_db)]
        if args.honeypot_db:
            agent_argv += ["--honeypot-db", str(args.honeypot_db)]
        if args.rules:
            agent_argv += ["--rules", str(args.rules)]
        if args.use_llm:
            agent_argv.append("--use-llm")
        if args.demo_db:
            agent_argv.append("--demo-db")
        if args.query:
            agent_argv += ["-q", args.query]
        run_agent_cli(agent_argv)
        return

    run_full_demo(use_llm=args.use_llm)


if __name__ == "__main__":
    main()
