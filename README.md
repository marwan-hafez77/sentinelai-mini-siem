# SentinelAI & ML-Enhanced Mini SIEM

A unified, next-generation Security Operations Center (SOC) platform that merges **Unsupervised Machine Learning (Isolation Forest)** for deep behavioral anomaly detection with **Generative AI (Gemini)** and deterministic security engines for autonomous triage, threat hunting, deception, event correlation, and self-healing.

## Architecture Overview (6 Modules)

| Task | Module | Description |
| :--- | :--- | :--- |
| **Task 1** | `task1_ml_anomaly/` | **ML Anomaly Detection Core** — Isolation Forest trained on 800 synthetic normal events, extracting 7 behavioral features (inter-arrival interval, request rate, Shannon entropy, payload length, failed login flag, unique username ratio, off-hours score) and outputting a continuous `0–100` AI Risk Score. |
| **Task 2** | `task2_purple_team/` | **Autonomous Purple Team (Self-Healing)** — Launches a 20-attempt adaptive brute-force campaign (*Burst*, *Low-and-Slow*, *Password Spraying*, *Credential Stuffing*), identifies detection gaps missed by static rules & ML, synthesizes Python Regex rules (via Gemini or deterministic fallback), deploys them, and verifies **100% coverage**. |
| **Task 3** | `task3_blue_team/` | **AI Blue Team Analyst** — Performs structured root-cause analysis, extracts Indicators of Compromise (IOCs), maps attacks to MITRE ATT&CK tactics, and generates containment (`BLOCK_IP` / `MONITOR`) & remediation playbooks. |
| **Task 4** | `task4_nl2sql/` | **NL2SQL Threat Hunter** — Translates natural English security questions into SQLite queries via Gemini, safeguarded by a hardened C-level SQLite Read-Only Authorizer (`safe_db.py`) that blocks all `INSERT`/`UPDATE`/`DELETE`/`DROP` operations. |
| **Task 5** | `task5_honeypots/` | **Deception Honeypots** — Flask-based canary decoys (`/decoy/database`, `/decoy/admin`, `/decoy/config`) that log immediate `CRITICAL` (100% confidence) alerts into SQLite. |
| **Task 6** | `task6_correlation/` | **Event Correlation Engine** — Links sequential events across the kill-chain (`BRUTE_FORCE_THEN_SUCCESS`, `SPRAY_THEN_SUCCESS`, and post-compromise `file_access` collection `T1005`) using the read-only `safe_db` layer. |

## Quick Start

```bash
pip install -r requirements.txt
python main.py
```

To enable live Gemini API calls for Task 2 (Purple Team LLM synthesis) and Task 4 (NL2SQL Threat Hunter):

```bash
export GEMINI_API_KEY="your-api-key"   # PowerShell: $env:GEMINI_API_KEY="your-api-key"
python main.py --use-llm
```

### Run Individual Modules

```bash
# Task 4: Initialize synthetic SIEM DB & verify read-only guard
python -m task4_nl2sql.setup_db
python -m task4_nl2sql.safe_db

# Task 5: Start Deception Honeypots Flask server
python -m task5_honeypots.honeypot_app

# Task 6: Run Event Correlation Engine demo
python -m task6_correlation.correlator --db task4_nl2sql/siem.db --demo
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```
