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
import tempfile
from pathlib import Path

from task1_ml_anomaly import AnomalyDetector, generate_normal_events
from task2_purple_team import generate_adaptive_campaign, run_purple_team_cycle
from task3_blue_team import analyze_alert
from task4_nl2sql import run_safe_query, setup_database
from task5_honeypots import create_app
from task6_correlation import correlate, format_alert, inject_demo_scenarios, load_events


def run_full_demo(use_llm: bool = False) -> None:
    """Execute an end-to-end demonstration of all 6 SentinelAI modules."""
    print("=" * 72)
    print("  SentinelAI & ML-Enhanced Mini SIEM — Full 6-Task SOC Pipeline")
    print("=" * 72)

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
    pt_report = run_purple_team_cycle(detector=detector, events=campaign, use_llm=use_llm)
    print(f"  Static Rules Detected : {pt_report.static_detected}/{pt_report.total_attacks}")
    print(f"  ML Detector Detected  : {pt_report.ml_detected}/{pt_report.total_attacks} (Mean Risk: {pt_report.mean_risk_score}/100)")
    print(f"  Gaps Found            : {pt_report.missed_before_healing}")
    print(f"  Synthesized Rules     : {len(pt_report.synthesized_rules)}")
    for rule in pt_report.synthesized_rules:
        print(f"    - {rule.name}: /{rule.pattern}/ ({rule.target_strategy})")
    print(f"  Final Coverage        : {pt_report.final_detected}/{pt_report.total_attacks} ({pt_report.final_coverage_pct}%)")

    # --- Task 3: AI Blue Team Analyst ---
    print("\n[Task 3] AI Blue Team Analyst")
    top_scored = max(scored, key=lambda s: s.ai_risk_score)
    blue_event = {
        **top_scored.event,
        "source_ip": top_scored.event.get("src_ip"),
        "ai_risk_score": top_scored.ai_risk_score,
    }
    triage = analyze_alert(blue_event)
    print(f"  Root Cause : {triage['root_cause']}")
    print(f"  MITRE      : {triage['mitre_attack']['id']} - {triage['mitre_attack']['name']} ({triage['mitre_attack']['tactic']})")
    print(f"  Containment: {triage['containment']['action']} -> {triage['containment']['target_ip']}")

    # --- Task 4 & Task 6: NL2SQL Read-Only Guard + Event Correlation Engine ---
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        siem_db = tmp_path / "siem.db"
        setup_database(siem_db, normal_count=100, attack_count=0, seed=42)
        inject_demo_scenarios(siem_db)

        print("\n[Task 4] NL2SQL Threat Hunter (Hardened Read-Only Authorizer)")
        ok_res = run_safe_query("SELECT COUNT(*) AS total_events FROM events", db_path=siem_db)
        blocked_res = run_safe_query("DELETE FROM events", db_path=siem_db)
        print(f"  Read Query  : ok={ok_res['ok']} rows={ok_res.get('rows')}")
        print(f"  Write Guard : ok={blocked_res['ok']} error={blocked_res.get('error')}")

        # --- Task 5: Deception Honeypots ---
        print("\n[Task 5] Deception Honeypots")
        honeypot_db = tmp_path / "honeypot.db"
        app = create_app(db_path=honeypot_db)
        client = app.test_client()
        client.get("/decoy/database")
        client.get("/decoy/admin")
        client.get("/decoy/config")
        honeypot_alerts = client.get("/alerts").get_json()
        print(f"  Triggered 3 canary decoys -> {len(honeypot_alerts)} CRITICAL (100% confidence) alerts logged.")
        for ha in honeypot_alerts:
            print(f"    - [{ha['severity']} {ha['confidence']}%] {ha['resource']}: {ha['event_type']}")

        # --- Task 6: Event Correlation Engine ---
        print("\n[Task 6] Event Correlation Engine")
        events = load_events(siem_db)
        correlated_alerts = correlate(events)
        print(f"  Analysed {len(events)} events -> {len(correlated_alerts)} correlated kill-chain alert(s)")
        for alert in correlated_alerts:
            print(format_alert(alert, max_chain=4))

    print("\n" + "=" * 72)
    print("  Pipeline completed successfully.")
    print("=" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelAI & ML-Enhanced Mini SIEM")
    parser.add_argument(
        "--use-llm",
        action="store_true",
        help="Use Gemini API for Task 2 Purple Team regex synthesis (requires GEMINI_API_KEY).",
    )
    args = parser.parse_args()
    run_full_demo(use_llm=args.use_llm)


if __name__ == "__main__":
    main()
