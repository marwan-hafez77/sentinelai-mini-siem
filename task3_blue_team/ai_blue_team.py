import re


def analyze_alert(event):
    """
    Task 3: AI Blue Team Analyst
    Takes an alert/event dictionary and returns:
    - root_cause (what happened)
    - iocs (IP, username, port)
    - mitre_attack (tactic and technique)
    - containment (e.g. BLOCK_IP)
    - playbook (response steps)
    """
    ip = event.get("source_ip") or event.get("ip_address") or "unknown"
    username = event.get("username") or "unknown"
    port = event.get("port") or "unknown"
    attack_type = str(event.get("strategy") or event.get("alert_type") or "brute_force")
    risk_score = float(event.get("ai_risk_score", 70.0))
    payload = str(event.get("payload", ""))

    # 1. Extract IOCs (Indicators of Compromise)
    extra_ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", payload)
    ips = list(dict.fromkeys([ip] + extra_ips)) if ip != "unknown" else extra_ips

    iocs = {
        "ips": ips,
        "usernames": [username] if username != "unknown" else [],
        "ports": [str(port)] if port != "unknown" else [],
    }

    # 2. Map to MITRE ATT&CK
    text = attack_type.lower()
    if "spray" in text:
        mitre = {"tactic": "Credential Access", "id": "T1110.003", "name": "Password Spraying"}
    elif "stuffing" in text:
        mitre = {"tactic": "Credential Access", "id": "T1110.004", "name": "Credential Stuffing"}
    elif "honeypot" in text:
        mitre = {"tactic": "Reconnaissance", "id": "T1595", "name": "Active Scanning / Decoy Hit"}
    else:
        mitre = {"tactic": "Credential Access", "id": "T1110", "name": "Brute Force"}

    # 3. Root-Cause Analysis
    root_cause = (
        f"Source IP {ip} triggered '{attack_type}' activity on port {port} "
        f"targeting user '{username}' (risk score: {risk_score}/100)."
    )

    # 4. Containment & Remediation Playbook
    should_block = ip != "unknown" and risk_score >= 50.0
    containment = {
        "action": "BLOCK_IP" if should_block else "MONITOR",
        "target_ip": ip if should_block else None,
    }

    playbook = [
        f"Check login logs for IP {ip} and user '{username}'.",
        f"Run {containment['action']} on {ip}." if should_block else f"Monitor {ip} for repeated attempts.",
        "Enforce strong passwords and Multi-Factor Authentication (MFA).",
    ]

    return {
        "root_cause": root_cause,
        "iocs": iocs,
        "mitre_attack": mitre,
        "containment": containment,
        "playbook": playbook,
    }
