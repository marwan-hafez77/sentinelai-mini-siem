# SentinelAI & ML-Enhanced Mini SIEM

A unified Security Operations Center (SOC) platform that merges **Unsupervised Machine Learning (Isolation Forest)** for behavioral anomaly detection with **Generative AI (Gemini)** and deterministic security engines for autonomous triage, threat hunting, deception, event correlation, and self-healing.

## Architecture Overview (6 Modules)

| Task | Module | Description |
| :--- | :--- | :--- |
| **Task 1** | `task1_ml_anomaly/` | **ML Anomaly Detection Core** — Chronological feature extraction across 7 behavioral dimensions (`inter_arrival_interval`, `request_rate`, `shannon_entropy`, `payload_length`, `is_failed_login`, trailing 15-min `unique_usernames_ratio`, `off_hours_score`) feeding an Isolation Forest (`scikit-learn` with an automatic pure-NumPy fallback) calibrated to a `0–100` AI Risk Score, plus `static_rule_detect` supporting deployed signature rules. |
| **Task 2** | `task2_purple_team/` | **Autonomous Purple Team (Self-Healing)** — Runs a 20-attempt multi-vector campaign (*SSH Burst*, *Low-and-Slow*, *Password Spraying*, *Credential Stuffing*) using strictly observable telemetry (no label leakage), identifies detection gaps, synthesizes Python Regex rules via Gemini or contrastive indicator mining, validates every rule for **ReDoS safety** and **0 False Positives** against baseline traffic, deploys them into `static_rule_detect` (with JSON persistence), and verifies **100% coverage** on both the campaign and an unseen rotated holdout campaign. |
| **Task 3** | `task3_blue_team/` | **AI Blue Team Analyst** — Validated IOC extraction (`ipaddress`-checked IPv4/IPv6, external vs internal IP classification, endpoints, ports, user agents, hashes), evidence-based MITRE ATT&CK inference, context-aware containment (`BLOCK_IP` for external attackers, `ISOLATE_HOST` for internal RFC1918 hosts, plus `REVOKE_SESSIONS` / `FORCE_PASSWORD_RESET` on compromise), and optional Gemini AI triage enrichment (`--use-llm`). |
| **Task 4** | `task4_nl2sql/` | **NL2SQL Threat Hunter** — Translates natural-language security questions into SQLite queries via Gemini over an enriched `events` schema (`port`, `endpoint`, `user_agent`, `payload`), guarded by a C-level SQLite Read-Only Authorizer (`safe_db.py`) blocking writes (`INSERT`/`UPDATE`/`DELETE`/`DROP`) and dangerous built-in functions (`load_extension`, `randomblob`, `writefile`, etc.). |
| **Task 5** | `task5_honeypots/` | **Deception Honeypots** — Flask-based realistic deception endpoints (`/decoy/database`, `/decoy/admin` `GET`/`POST`, `/decoy/config`, `/.env`) that avoid revealing they are traps, serve canary honey-tokens, and log `CRITICAL` (`100%` confidence) forensic alerts (`src_ip`, `method`, `path`, `user_agent`, `payload_preview`) into SQLite. |
| **Task 6** | `task6_correlation/` | **Event Correlation Engine** — Time-ordered sliding-window kill-chain correlation (`BRUTE_FORCE_THEN_SUCCESS`, `SPRAY_THEN_SUCCESS`, and post-compromise `file_access` collection `T1005`) reading strictly through the read-only `safe_db` layer. |
| **AI Agent** | `ai_agent/` | **Bilingual AI SOC Agent** — Interactive Arabic & English SOC assistant unifying Tasks 1–6: queries logs read-only via `safe_db`, detects kill-chain attacks via correlation, scores any IP with ML (`AnomalyDetector`), maps MITRE ATT&CK & response playbooks, displays honeypot alerts, runs Purple Team audits, and writes blocked IPs to `blocklist.txt` **only after explicit human approval** (file-based only, no OS firewall integration). |

## Quick Start

```bash
pip install -r requirements.txt
python main.py
```

Launch the **Bilingual AI SOC Agent** (interactive Arabic / English CLI connecting all 6 modules):

```bash
python main.py --agent --demo-db
# Or single-query mode:
python main.py --agent --demo-db -q "analyze 203.0.113.45"
python main.py --agent --demo-db -q "اكتشف الهجمات"
```

To enable live Gemini API calls for **Task 2** (Purple Team rule synthesis), **Task 3** (AI Blue Team triage), **Task 4** (NL2SQL Threat Hunter), and **AI SOC Agent** tool-calling:

```bash
export GEMINI_API_KEY="your-api-key"   # PowerShell: $env:GEMINI_API_KEY="your-api-key"
# Optional model override (defaults to gemini-3.5-flash-lite)
# export GEMINI_MODEL="gemini-3.5-flash-lite"
python main.py --use-llm
python main.py --agent --use-llm --demo-db
```

### Run Individual Modules

```bash
# AI SOC Agent standalone entrypoint
python -m ai_agent.soc_agent --demo-db

# Task 4: Initialize SIEM DB, verify read-only guard, or run NL2SQL CLI
python -m task4_nl2sql.setup_db
python -m task4_nl2sql.safe_db
python -m task4_nl2sql.threat_hunter -q "Show the top 5 IPs with the most failed logins"
python -m task4_nl2sql.threat_hunter -i

# Task 5: Start Deception Honeypots Flask server (127.0.0.1:5055)
python -m task5_honeypots.honeypot_app

# Task 6: Run Event Correlation Engine demo
python -m task6_correlation.correlator --db task4_nl2sql/siem.db --demo
```

## Running Tests

Runs the full test suite across Tasks 1–6 and the AI SOC Agent (`tests/test_sentinelai.py`, `tests/test_task6_correlator.py`, and `tests/test_soc_agent.py`):

```bash
python -m unittest discover -s tests -v
```

## Notes

- **Safe Demo Execution**: Normal baseline and attack campaigns in `main.py` and `setup_db.py` are synthetically generated so the pipeline runs deterministically offline without modifying host firewall rules or ingesting sensitive local logs.
- **File-Based Blocklist (`blocklist.txt`)**: Approving an IP block in `ai_agent` appends the IP strictly to `blocklist.txt` with timestamp/risk/MITRE metadata; it never alters OS firewall rules (`netsh`, `iptables`, `ufw`).
- **OpenBLAS on Windows**: `main.py` and `task1_ml_anomaly` default `OPENBLAS_NUM_THREADS=1` and `OMP_NUM_THREADS=1` to prevent Windows OpenBLAS thread-buffer allocation failures.
- **ML Backend**: `AnomalyDetector` uses `scikit-learn` by default and automatically falls back to an exact pure-NumPy Isolation Forest (`_NumpyIsolationForest`) if native `sklearn` binaries are blocked by OS Application Control policies.
