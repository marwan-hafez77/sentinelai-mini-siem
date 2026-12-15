"""Task 1: Machine Learning (Anomaly Detection) Core.

Implements an Isolation Forest anomaly detector trained on 800 synthetic normal
SIEM events, extracting 7 behavioral dimensions per event and outputting a
continuous 0-100 AI Risk Score.
"""

from __future__ import annotations

import math
import random
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

FEATURE_NAMES: tuple[str, ...] = (
    "inter_arrival_interval",
    "request_rate",
    "shannon_entropy",
    "payload_length",
    "is_failed_login",
    "unique_usernames_ratio",
    "off_hours_score",
)


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def generate_normal_events(count: int = 800, seed: int = 42) -> list[dict[str, Any]]:
    """Generate synthetic normal baseline SIEM events for model training."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 1, 9, 0, 0)
    normal_ips = ("10.0.0.5", "10.0.0.8", "10.0.0.12", "192.168.1.20", "192.168.1.35")
    normal_users = ("alice", "bob", "ola", "charlie", "david")
    normal_endpoints = ("/api/profile", "/dashboard", "/reports", "/auth/login", "/files/list")

    events: list[dict[str, Any]] = []
    current_time = base_time

    for i in range(count):
        # Normal traffic arrives every 20-120 seconds during business hours
        current_time += timedelta(seconds=rng.randint(20, 120))
        if current_time.hour >= 18:
            current_time = (current_time + timedelta(days=1)).replace(hour=9, minute=rng.randint(0, 30))

        ip = rng.choice(normal_ips)
        user = rng.choice(normal_users)
        event_type = rng.choices(("login", "file_access", "logout"), weights=(0.35, 0.45, 0.20))[0]
        # Occasional normal typo (5% failed login), mostly success
        status = "failed" if (event_type == "login" and rng.random() < 0.05) else "success"
        endpoint = rng.choice(normal_endpoints)
        payload = f"user={user}&action={event_type}&ep={endpoint}"

        events.append(
            {
                "id": i + 1,
                "timestamp": current_time.isoformat(timespec="seconds"),
                "src_ip": ip,
                "username": user,
                "event_type": event_type,
                "status": status,
                "port": 443,
                "payload": payload,
            }
        )
    return events


def _parse_ts(ts: Any) -> datetime:
    if isinstance(ts, datetime):
        return ts
    if isinstance(ts, str) and ts:
        return datetime.fromisoformat(ts)
    return datetime.now()


def extract_features(events: list[dict[str, Any]]) -> np.ndarray:
    """Extract the 7-dimensional behavioral feature matrix for a list of events."""
    if not events:
        return np.empty((0, len(FEATURE_NAMES)), dtype=float)

    last_seen_by_ip: dict[str, datetime] = {}
    recent_times_by_ip: dict[str, list[datetime]] = defaultdict(list)
    users_by_ip: dict[str, set[str]] = defaultdict(set)
    counts_by_ip: dict[str, int] = defaultdict(int)

    rows: list[list[float]] = []
    for ev in events:
        ts = _parse_ts(ev.get("timestamp"))
        ip = str(ev.get("src_ip") or ev.get("ip_address") or "0.0.0.0")
        user = str(ev.get("username") or "unknown")
        event_type = str(ev.get("event_type") or "login")
        status = str(ev.get("status") or "success")
        payload = str(ev.get("payload") or f"user={user}&type={event_type}")

        # 1. Inter-arrival interval (seconds since previous event from same IP)
        if ip in last_seen_by_ip:
            inter_arrival = max(0.0, (ts - last_seen_by_ip[ip]).total_seconds())
        else:
            inter_arrival = 60.0
        last_seen_by_ip[ip] = ts

        # 2. Request rate (events from same IP in trailing 60-second window)
        ip_times = recent_times_by_ip[ip]
        ip_times.append(ts)
        cutoff = ts - timedelta(seconds=60)
        recent_times_by_ip[ip] = [t for t in ip_times if t >= cutoff]
        request_rate = float(len(recent_times_by_ip[ip]))

        # 3. Shannon payload entropy
        entropy = shannon_entropy(payload)

        # 4. Payload length
        payload_len = float(len(payload))

        # 5. Failed login indicator
        is_failed_login = 1.0 if (event_type == "login" and status == "failed") else 0.0

        # 6. Unique usernames ratio per IP
        counts_by_ip[ip] += 1
        users_by_ip[ip].add(user)
        unique_user_ratio = len(users_by_ip[ip]) / counts_by_ip[ip]

        # 7. Off-hours score (0.0 during 08:00-18:59, 1.0 outside business hours)
        off_hours = 0.0 if 8 <= ts.hour <= 18 else 1.0

        rows.append(
            [
                inter_arrival,
                request_rate,
                entropy,
                payload_len,
                is_failed_login,
                unique_user_ratio,
                off_hours,
            ]
        )

    return np.asarray(rows, dtype=float)


def static_rule_detect(events: list[dict[str, Any]], threshold: int = 5) -> list[bool]:
    """Traditional static SIEM rule: >= threshold failed logins from one IP within 60s."""
    recent_fails: dict[str, list[datetime]] = defaultdict(list)
    alerts: list[bool] = []

    for ev in events:
        ts = _parse_ts(ev.get("timestamp"))
        ip = str(ev.get("src_ip") or ev.get("ip_address") or "0.0.0.0")
        is_fail = ev.get("event_type") == "login" and ev.get("status") == "failed"

        if is_fail:
            cutoff = ts - timedelta(seconds=60)
            recent_fails[ip] = [t for t in recent_fails[ip] if t >= cutoff]
            recent_fails[ip].append(ts)
            alerts.append(len(recent_fails[ip]) >= threshold)
        else:
            alerts.append(False)
    return alerts


@dataclass
class ScoredEvent:
    """Result of scoring a single event with the Isolation Forest model."""

    event: dict[str, Any]
    ai_risk_score: float
    is_anomaly: bool
    severity: str
    features: dict[str, float]


class AnomalyDetector:
    """Isolation Forest anomaly detector with continuous 0-100 AI Risk Scoring."""

    def __init__(
        self,
        contamination: float = 0.03,
        risk_threshold: float = 50.0,
        random_state: int = 42,
    ) -> None:
        self.contamination = contamination
        self.risk_threshold = risk_threshold
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=150,
            contamination=contamination,
            random_state=random_state,
        )
        self._is_fitted = False
        self._baseline_min = -0.25
        self._baseline_max = 0.25

    def fit(self, normal_events: list[dict[str, Any]] | None = None) -> "AnomalyDetector":
        """Train Isolation Forest on synthetic normal events (default: 800 events)."""
        if normal_events is None:
            normal_events = generate_normal_events(count=800, seed=self.random_state)

        X = extract_features(normal_events)
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)

        scores = self.model.decision_function(X_scaled)
        self._baseline_min = float(np.percentile(scores, 1))
        self._baseline_max = float(np.percentile(scores, 99))
        self._is_fitted = True
        return self

    def _raw_to_risk_score(self, decision_score: float) -> float:
        """Map IsolationForest decision_function to a continuous 0-100 risk score.

        Negative decision_function values indicate anomalies -> higher risk.
        """
        # Center around 0.0 (the IsolationForest decision boundary)
        # Sigmoid scaling: decision_score = 0 -> ~50, negative -> 50..100, positive -> 0..50
        raw = 100.0 / (1.0 + math.exp(12.0 * decision_score))
        return round(max(0.0, min(100.0, raw)), 2)

    @staticmethod
    def _risk_to_severity(risk_score: float) -> str:
        if risk_score >= 80.0:
            return "CRITICAL"
        if risk_score >= 60.0:
            return "HIGH"
        if risk_score >= 40.0:
            return "MEDIUM"
        return "LOW"

    def score_events(self, events: list[dict[str, Any]]) -> list[ScoredEvent]:
        """Score a batch of events and return ScoredEvent objects."""
        if not self._is_fitted:
            self.fit()

        if not events:
            return []

        X = extract_features(events)
        X_scaled = self.scaler.transform(X)
        decision_scores = self.model.decision_function(X_scaled)

        results: list[ScoredEvent] = []
        for idx, ev in enumerate(events):
            risk = self._raw_to_risk_score(float(decision_scores[idx]))
            is_anomaly = risk >= self.risk_threshold
            feat_dict = {name: round(float(X[idx, j]), 4) for j, name in enumerate(FEATURE_NAMES)}
            results.append(
                ScoredEvent(
                    event=ev,
                    ai_risk_score=risk,
                    is_anomaly=is_anomaly,
                    severity=self._risk_to_severity(risk),
                    features=feat_dict,
                )
            )
        return results
