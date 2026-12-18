"""Task 2: Autonomous Purple Team (Self-Healing).

Simulates a realistic 20-attempt multi-vector brute-force campaign without
embedding ground-truth labels into observable log fields, compares Static Rules
vs ML Anomaly Detection, mines discriminative indicators (via Gemini or
contrastive feature extraction), validates candidate Python regexes for ReDoS
safety and zero false positives against normal baseline traffic, deploys them
into the detection engine, and verifies coverage on both the campaign and an
unseen holdout campaign.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from task1_ml_anomaly.anomaly_detector import (
    AnomalyDetector,
    generate_normal_events,
    static_rule_detect,
)

MAX_RULE_LENGTH = 256
# Reject backreferences, lookarounds, and nested quantifiers (ReDoS protection).
DISALLOWED_REGEX_FEATURES = re.compile(r"\\[1-9]|\(\?[=!<]|\([^)]*[+*][^)]*\)[+*{]")

# Strictly observable log fields; ground-truth labels are NEVER matched.
OBSERVABLE_FIELDS: tuple[str, ...] = (
    "src_ip",
    "username",
    "event_type",
    "status",
    "port",
    "endpoint",
    "user_agent",
    "payload",
)

TOKEN_EXTRACTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("user_agent", re.compile(r"^[A-Za-z0-9_.-]+/\d+(?:\.\d+)*")),
    ("endpoint", re.compile(r"^/[A-Za-z0-9_./-]+$")),
    ("payload_kv", re.compile(r"\b(?:err|grant_type|auth_mode)=[A-Za-z0-9_.:-]+")),
    ("payload_daemon", re.compile(r"\bsshd\[\d+\]:\s*Failed password for invalid user\b")),
)


@dataclass
class RegexRule:
    """A validated self-healing Python regex detection rule."""

    name: str
    pattern: str
    description: str
    target_strategy: str
    source: str = "deterministic"
    _compiled: re.Pattern[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._compiled = re.compile(self.pattern, re.IGNORECASE)

    @staticmethod
    def event_to_text(event: dict[str, Any]) -> str:
        """Serialize only observable log fields (never ground-truth labels)."""
        return " | ".join(str(event.get(key, "")) for key in OBSERVABLE_FIELDS)

    def matches(self, event: dict[str, Any]) -> bool:
        return bool(self._compiled.search(self.event_to_text(event)))

    def to_dict(self) -> dict[str, str]:
        return {
            "name": self.name,
            "pattern": self.pattern,
            "description": self.description,
            "target_strategy": self.target_strategy,
            "source": self.source,
        }


@dataclass
class PurpleTeamReport:
    """Summary of an Autonomous Purple Team self-healing cycle."""

    total_attacks: int
    static_detected: int
    ml_detected: int
    mean_risk_score: float
    missed_before_healing: int
    synthesized_rules: list[RegexRule]
    final_detected: int
    final_coverage_pct: float
    false_positives: int = 0
    holdout_coverage_pct: float | None = None
    rejected_rules: list[dict[str, str]] = field(default_factory=list)
    llm_error: str | None = None


def validate_regex_pattern(
    pattern: str,
    target_events: list[dict[str, Any]],
    benign_events: list[dict[str, Any]] | None = None,
    max_false_positives: int = 0,
) -> tuple[bool, int, int, str | None]:
    """Validate regex safety, zero-FP precision against benign traffic, and recall."""
    if not pattern or len(pattern) > MAX_RULE_LENGTH or "\n" in pattern or "\r" in pattern:
        return False, 0, 0, "Pattern is empty, multiline, or exceeds max length."
    if DISALLOWED_REGEX_FEATURES.search(pattern):
        return False, 0, 0, "Pattern uses disallowed or ReDoS-prone regex constructs."
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        return False, 0, 0, f"Invalid regex syntax: {exc}"

    false_positives = 0
    if benign_events:
        false_positives = sum(
            1 for ev in benign_events if compiled.search(RegexRule.event_to_text(ev))
        )
        if false_positives > max_false_positives:
            return (
                False,
                0,
                false_positives,
                f"Pattern triggered {false_positives} false positive(s) on normal traffic.",
            )

    hits = sum(1 for ev in target_events if compiled.search(RegexRule.event_to_text(ev)))
    if hits == 0:
        return False, 0, false_positives, "Pattern did not match any missed attack event."

    return True, hits, false_positives, None


def generate_adaptive_campaign(
    base_time: datetime | None = None,
    variant: int = 0,
) -> list[dict[str, Any]]:
    """Generate 20 realistic multi-vector auth-attack events without label leakage.

    Args:
        base_time: Starting timestamp for the campaign.
        variant: Integer seed offset (0 for primary campaign, >0 for unseen
            holdout campaigns with rotated IPs, usernames, and client versions).
    """
    t0 = base_time or datetime(2026, 12, 15, 2, 0, 0) + timedelta(days=variant)
    events: list[dict[str, Any]] = []
    idx = 1

    burst_ip = f"203.0.113.{45 + variant}"
    slow_ip = f"198.51.100.{44 + variant}"
    spray_ip = f"198.51.100.{77 + variant}"
    stuff_prefix = f"45.33.{32 + variant}"
    curl_ver = f"8.{7 + (variant % 3)}.1"
    req_ver = f"2.{31 + (variant % 2)}.0"
    go_ver = f"{1 + (variant % 2)}.1"

    # 1. SSH Burst Brute Force (5 attempts, 2s apart, off-hours)
    burst_user = "admin" if variant == 0 else "sysadmin"
    for i in range(5):
        src_port = 51900 + variant * 10 + i
        events.append(
            {
                "id": idx,
                "timestamp": (t0 + timedelta(seconds=i * 2)).isoformat(timespec="seconds"),
                "src_ip": burst_ip,
                "username": burst_user,
                "event_type": "login",
                "status": "failed",
                "port": 22,
                "endpoint": "/ssh/auth",
                "user_agent": "SSH-2.0-OpenSSH_8.9",
                "payload": (
                    f"sshd[{4100 + idx}]: Failed password for invalid user {burst_user} "
                    f"from {burst_ip} port {src_port} ssh2"
                ),
            }
        )
        idx += 1

    # 2. Low-and-Slow Evasive Probing (5 attempts, 75s apart during daytime)
    # Mimics normal inter-arrival timing (25-150s) and payload length to evade both
    # static 60s burst rules and behavioral ML thresholds, while using an anomalous
    # legacy client & endpoint detectable via signature synthesis.
    slow_t0 = t0.replace(hour=11, minute=5, second=0)
    slow_user = "ola" if variant == 0 else "david"
    agent_ver = f"1.{4 + (variant % 3)}"
    for i in range(5):
        ua = f"LegacyAuthSync/{agent_ver} (Win64; x64)"
        events.append(
            {
                "id": idx,
                "timestamp": (slow_t0 + timedelta(seconds=i * 75)).isoformat(timespec="seconds"),
                "src_ip": slow_ip,
                "username": slow_user,
                "event_type": "login",
                "status": "failed",
                "port": 443,
                "endpoint": "/api/v1/legacy-auth",
                "user_agent": ua,
                "payload": (
                    f'POST /api/v1/legacy-auth HTTP/1.1 status=401 user={slow_user} '
                    f'err=ERR_LEGACY_PIN_MISMATCH ua="Mozilla/5.0 (compatible; {ua})"'
                ),
            }
        )
        idx += 1

    # 3. Password Spraying via Scripted OAuth Client (5 distinct users, 25s apart)
    spray_t0 = t0.replace(hour=14, minute=10, second=0)
    spray_users = (
        ("root", "admin", "alice", "bob", "charlie")
        if variant == 0
        else ("ops", "svc_backup", "maya", "david", "ola")
    )
    for i, user in enumerate(spray_users):
        ua = f"python-requests/{req_ver}"
        events.append(
            {
                "id": idx,
                "timestamp": (spray_t0 + timedelta(seconds=i * 25)).isoformat(timespec="seconds"),
                "src_ip": spray_ip,
                "username": user,
                "event_type": "login",
                "status": "failed",
                "port": 443,
                "endpoint": "/oauth2/token",
                "user_agent": ua,
                "payload": (
                    f'POST /oauth2/token HTTP/1.1 status=401 grant_type=password '
                    f'user={user} err=invalid_grant ua="{ua}"'
                ),
            }
        )
        idx += 1

    # 4. Distributed Credential Stuffing (5 rotating IPs, legacy digest auth)
    stuff_t0 = t0.replace(hour=3, minute=15, second=0)
    for i in range(5):
        ip = f"{stuff_prefix}.{156 + i}"
        user = f"user{i + 10 + variant * 10}@corp.local"
        ua = f"Go-http-client/{go_ver}"
        events.append(
            {
                "id": idx,
                "timestamp": (stuff_t0 + timedelta(seconds=i * 15)).isoformat(timespec="seconds"),
                "src_ip": ip,
                "username": user,
                "event_type": "login",
                "status": "failed",
                "port": 443,
                "endpoint": "/api/v2/session/login",
                "user_agent": ua,
                "payload": (
                    f'POST /api/v2/session/login HTTP/1.1 status=401 user={user} '
                    f'auth_mode=legacy_digest ua="{ua}"'
                ),
            }
        )
        idx += 1

    return events


def _llm_synthesize_rules(
    missed_events: list[dict[str, Any]],
    benign_events: list[dict[str, Any]],
) -> tuple[list[RegexRule], list[dict[str, str]], str | None]:
    """Ask Gemini to propose Python regex rules, then validate them against benign traffic."""
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key or not missed_events:
        return [], [], "GEMINI_API_KEY not set." if missed_events and not api_key else None

    rejected: list[dict[str, str]] = []
    try:
        from google import genai

        client = genai.Client(api_key=api_key)
        model = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

        attack_samples = [RegexRule.event_to_text(ev) for ev in missed_events[:10]]
        benign_samples = [RegexRule.event_to_text(ev) for ev in benign_events[:6]]
        prompt = (
            "You are a Purple Team detection engineer.\n"
            "Each event is serialized as: src_ip | username | event_type | status | port | endpoint | user_agent | payload.\n"
            "Write minimal, generalizable Python regex rules that match the MISSED ATTACK events below "
            "and produce ZERO matches on the BENIGN events.\n"
            "Do NOT hardcode single IP addresses or use lookarounds, backreferences, or nested quantifiers.\n"
            "Return ONLY a JSON array of objects with keys: name, pattern, description, target_strategy.\n\n"
            "MISSED ATTACK EVENTS:\n"
            + "\n".join(attack_samples)
            + "\n\nBENIGN BASELINE EVENTS (MUST NOT MATCH):\n"
            + "\n".join(benign_samples)
        )
        resp = client.models.generate_content(model=model, contents=prompt)
        raw = (resp.text or "").strip()
        raw = re.sub(r"^```(?:json)?\s*", "", raw, flags=re.IGNORECASE)
        raw = re.sub(r"\s*```$", "", raw).strip()
        items = json.loads(raw)
        if not isinstance(items, list):
            return [], [], "Gemini response was not a JSON array."

        rules: list[RegexRule] = []
        for item in items:
            if not isinstance(item, dict) or "pattern" not in item or "name" not in item:
                continue
            pattern = str(item["pattern"])
            ok, _, _, reason = validate_regex_pattern(
                pattern,
                target_events=missed_events,
                benign_events=benign_events,
            )
            if not ok:
                rejected.append({"name": str(item.get("name", "unknown")), "pattern": pattern, "reason": reason or "rejected"})
                continue
            rules.append(
                RegexRule(
                    name=str(item["name"]),
                    pattern=pattern,
                    description=str(item.get("description", "LLM synthesized rule")),
                    target_strategy=str(item.get("target_strategy", "evasive")),
                    source="gemini",
                )
            )
        return rules, rejected, None
    except Exception as exc:
        return [], rejected, str(exc)


def _extract_candidate_patterns(event: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Extract generalizable observable indicators from a single event without label leakage."""
    candidates: list[tuple[str, str, str]] = []

    ua = str(event.get("user_agent", "")).strip()
    if ua:
        family_match = re.match(r"^([A-Za-z0-9_.-]+)/\d+", ua)
        if family_match:
            family = family_match.group(1)
            candidates.append(
                (
                    f"RULE_ANOMALOUS_CLIENT_{re.sub(r'[^A-Z0-9]+', '_', family.upper())}",
                    rf"\b{re.escape(family)}/\d+(?:\.\d+)*",
                    f"Detects anomalous automated client '{family}' interacting with auth endpoints.",
                )
            )

    endpoint = str(event.get("endpoint", "")).strip()
    if endpoint and endpoint.startswith("/"):
        candidates.append(
            (
                f"RULE_SENSITIVE_ENDPOINT_{re.sub(r'[^A-Z0-9]+', '_', endpoint.strip('/').upper())}",
                re.escape(endpoint),
                f"Detects targeted authentication probing on endpoint '{endpoint}'.",
            )
        )

    payload = str(event.get("payload", ""))
    for token in re.findall(r"\b(?:err|grant_type|auth_mode)=[A-Za-z0-9_.:-]+", payload):
        key = token.split("=", 1)[1].upper()
        candidates.append(
            (
                f"RULE_AUTH_SIG_{re.sub(r'[^A-Z0-9]+', '_', key)}",
                re.escape(token),
                f"Detects anomalous auth parameter '{token}' in request payload.",
            )
        )

    if re.search(r"\bsshd\[\d+\]:\s*Failed password for invalid user\b", payload, re.IGNORECASE):
        candidates.append(
            (
                "RULE_SSH_INVALID_USER",
                r"\bsshd\[\d+\]:\s*Failed password for invalid user\b",
                "Detects SSH invalid-user brute-force authentication attempts.",
            )
        )

    return candidates


def _infer_strategy_tag(events: list[dict[str, Any]]) -> str:
    """Summarize the observed pattern category for reporting only (never used for matching)."""
    ports = {ev.get("port") for ev in events}
    ips = {str(ev.get("src_ip", "")) for ev in events}
    users = {str(ev.get("username", "")) for ev in events}
    endpoints = " ".join(str(ev.get("endpoint", "")) for ev in events).lower()
    if 22 in ports or "/ssh" in endpoints:
        return "ssh_brute_force"
    if len(ips) > 1 and len(users) >= len(ips):
        return "credential_stuffing"
    if len(ips) == 1 and len(users) >= 3:
        return "password_spraying"
    return "low_and_slow"


def _deterministic_synthesize_rules(
    missed_events: list[dict[str, Any]],
    benign_events: list[dict[str, Any]],
) -> tuple[list[RegexRule], list[dict[str, str]]]:
    """Synthesize safe, zero-FP Python regex rules via contrastive indicator mining."""
    if not missed_events:
        return [], []

    # Score candidate patterns by coverage across missed events while filtering out any benign hits.
    candidate_meta: dict[str, tuple[str, str]] = {}
    candidate_hits: Counter[str] = Counter()
    rejected: list[dict[str, str]] = []

    for ev in missed_events:
        seen_in_event: set[str] = set()
        for name, pattern, desc in _extract_candidate_patterns(ev):
            if pattern in seen_in_event:
                continue
            seen_in_event.add(pattern)
            candidate_meta.setdefault(pattern, (name, desc))
            candidate_hits[pattern] += 1

    valid_candidates: list[tuple[int, str, str, str]] = []
    for pattern, hit_count in candidate_hits.most_common():
        name, desc = candidate_meta[pattern]
        ok, _, _, reason = validate_regex_pattern(
            pattern,
            target_events=missed_events,
            benign_events=benign_events,
        )
        if ok:
            valid_candidates.append((hit_count, name, pattern, desc))
        else:
            rejected.append({"name": name, "pattern": pattern, "reason": reason or "rejected"})

    # Greedy set cover: pick minimal rules covering as many uncovered events as possible.
    selected_rules: list[RegexRule] = []
    remaining = list(missed_events)

    while remaining and valid_candidates:
        best_choice: tuple[int, str, str, str, list[dict[str, Any]]] | None = None
        for _, name, pattern, desc in valid_candidates:
            compiled = re.compile(pattern, re.IGNORECASE)
            matched = [ev for ev in remaining if compiled.search(RegexRule.event_to_text(ev))]
            if matched and (best_choice is None or len(matched) > best_choice[0]):
                best_choice = (len(matched), name, pattern, desc, matched)

        if best_choice is None:
            break

        _, name, pattern, desc, matched = best_choice
        selected_rules.append(
            RegexRule(
                name=name,
                pattern=pattern,
                description=desc,
                target_strategy=_infer_strategy_tag(matched),
                source="contrastive_miner",
            )
        )
        matched_ids = {id(ev) for ev in matched}
        remaining = [ev for ev in remaining if id(ev) not in matched_ids]
        valid_candidates = [c for c in valid_candidates if c[2] != pattern]

    # Last-resort structural fallback only if custom caller events shared no endpoint/UA/payload difference.
    for ev in remaining:
        user = str(ev.get("username", "")).strip()
        ip = str(ev.get("src_ip", "")).strip()
        for label, field_val in (("USER", user), ("IP", ip)):
            if not field_val:
                continue
            pattern = rf"\b{re.escape(field_val)}\b"
            ok, _, _, _ = validate_regex_pattern(
                pattern,
                target_events=remaining,
                benign_events=benign_events,
            )
            if ok:
                rule = RegexRule(
                    name=f"RULE_OBSERVED_{label}_{re.sub(r'[^A-Z0-9]+', '_', field_val.upper())}",
                    pattern=pattern,
                    description=f"Auto-synthesized exact indicator rule for anomalous {label.lower()} '{field_val}'.",
                    target_strategy=_infer_strategy_tag([ev]),
                    source="indicator_fallback",
                )
                selected_rules.append(rule)
                remaining = [item for item in remaining if not rule.matches(item)]
                break

    return selected_rules, rejected


def synthesize_regex_rules(
    missed_events: list[dict[str, Any]],
    use_llm: bool = True,
    benign_events: list[dict[str, Any]] | None = None,
) -> list[RegexRule]:
    """Synthesize validated, zero-FP Python regex rules to cover missed events."""
    rules, _, _ = _synthesize_with_diagnostics(
        missed_events=missed_events,
        benign_events=benign_events,
        use_llm=use_llm,
    )
    return rules


def _synthesize_with_diagnostics(
    missed_events: list[dict[str, Any]],
    benign_events: list[dict[str, Any]] | None = None,
    use_llm: bool = True,
) -> tuple[list[RegexRule], list[dict[str, str]], str | None]:
    if not missed_events:
        return [], [], None

    baseline = benign_events if benign_events is not None else generate_normal_events(count=300, seed=101)
    rules: list[RegexRule] = []
    rejected: list[dict[str, str]] = []
    llm_error: str | None = None

    if use_llm:
        llm_rules, llm_rejected, llm_error = _llm_synthesize_rules(missed_events, baseline)
        rules.extend(llm_rules)
        rejected.extend(llm_rejected)

    uncovered = [ev for ev in missed_events if not any(r.matches(ev) for r in rules)]
    if uncovered:
        det_rules, det_rejected = _deterministic_synthesize_rules(uncovered, baseline)
        rules.extend(det_rules)
        rejected.extend(det_rejected)

    return rules, rejected, llm_error


def save_rules(rules: list[RegexRule], path: str | Path) -> Path:
    """Persist validated Purple Team rules to a JSON file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps([rule.to_dict() for rule in rules], indent=2) + "\n",
        encoding="utf-8",
    )
    return target


def load_rules(path: str | Path) -> list[RegexRule]:
    """Load persisted Purple Team regex rules from JSON."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [
        RegexRule(
            name=item["name"],
            pattern=item["pattern"],
            description=item.get("description", ""),
            target_strategy=item.get("target_strategy", "unknown"),
            source=item.get("source", "persisted"),
        )
        for item in raw
    ]


def run_purple_team_cycle(
    detector: AnomalyDetector | None = None,
    events: list[dict[str, Any]] | None = None,
    use_llm: bool = True,
    benign_events: list[dict[str, Any]] | None = None,
    rules_path: str | Path | None = None,
) -> PurpleTeamReport:
    """Execute the full Autonomous Purple Team self-healing loop."""
    uses_builtin_campaign = events is None
    campaign = events if events is not None else generate_adaptive_campaign()
    baseline = benign_events if benign_events is not None else generate_normal_events(count=300, seed=101)
    ml = detector or AnomalyDetector().fit()

    static_hits = static_rule_detect(campaign)
    ml_scored = ml.score_events(campaign)

    static_count = sum(1 for hit in static_hits if hit)
    ml_count = sum(1 for item in ml_scored if item.is_anomaly)
    mean_risk = (
        round(sum(item.ai_risk_score for item in ml_scored) / len(ml_scored), 2)
        if ml_scored
        else 0.0
    )

    missed: list[dict[str, Any]] = [
        ev
        for idx, ev in enumerate(campaign)
        if not static_hits[idx] and not ml_scored[idx].is_anomaly
    ]

    new_rules, rejected, llm_error = _synthesize_with_diagnostics(
        missed_events=missed,
        benign_events=baseline,
        use_llm=use_llm,
    )

    if rules_path is not None:
        save_rules(new_rules, rules_path)

    # Deploy synthesized rules into the static rule detector and re-evaluate.
    deployed_static_hits = static_rule_detect(campaign, extra_rules=new_rules)
    final_detected = sum(
        1
        for idx in range(len(campaign))
        if deployed_static_hits[idx] or ml_scored[idx].is_anomaly
    )
    coverage_pct = round((final_detected / len(campaign)) * 100.0, 2) if campaign else 100.0

    # Audit false positives across normal baseline traffic.
    fp_hits = static_rule_detect(baseline, extra_rules=new_rules)
    false_positives = sum(1 for idx, hit in enumerate(fp_hits) if hit and any(r.matches(baseline[idx]) for r in new_rules))

    # Verify generalization on an unseen holdout campaign (rotated IPs, users, versions).
    holdout_coverage_pct: float | None = None
    if uses_builtin_campaign:
        holdout = generate_adaptive_campaign(variant=3)
        holdout_static = static_rule_detect(holdout, extra_rules=new_rules)
        holdout_ml = ml.score_events(holdout)
        holdout_hits = sum(
            1
            for idx in range(len(holdout))
            if holdout_static[idx] or holdout_ml[idx].is_anomaly
        )
        holdout_coverage_pct = round((holdout_hits / len(holdout)) * 100.0, 2)

    return PurpleTeamReport(
        total_attacks=len(campaign),
        static_detected=static_count,
        ml_detected=ml_count,
        mean_risk_score=mean_risk,
        missed_before_healing=len(missed),
        synthesized_rules=new_rules,
        final_detected=final_detected,
        final_coverage_pct=coverage_pct,
        false_positives=false_positives,
        holdout_coverage_pct=holdout_coverage_pct,
        rejected_rules=rejected,
        llm_error=llm_error,
    )
