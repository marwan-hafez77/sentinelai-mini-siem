"""Task 1: Machine Learning (Anomaly Detection) Core.

Implements an Isolation Forest anomaly detector trained on synthetic normal
SIEM events, extracting 7 behavioral dimensions per event and outputting a
calibrated 0-100 AI Risk Score. Also provides static threshold + deployed
signature rule detection.
"""

from __future__ import annotations

import math
import os
import random
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterable

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")

import numpy as np

try:
    from sklearn.ensemble import IsolationForest as _SklearnIsolationForest
    from sklearn.preprocessing import StandardScaler as _SklearnStandardScaler

    _HAS_SKLEARN = True
except ImportError:
    _SklearnIsolationForest = None
    _SklearnStandardScaler = None
    _HAS_SKLEARN = False


def _c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a Binary Search Tree."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    euler_gamma = 0.5772156649015329
    return 2.0 * (math.log(n - 1) + euler_gamma) - (2.0 * (n - 1) / n)


class _NumpyStandardScaler:
    """Pure-NumPy zero-mean unit-variance scaler compatible with StandardScaler."""

    def __init__(self) -> None:
        self.mean_: np.ndarray | None = None
        self.scale_: np.ndarray | None = None

    def fit_transform(self, X: np.ndarray) -> np.ndarray:
        self.mean_ = np.mean(X, axis=0)
        std = np.std(X, axis=0)
        self.scale_ = np.where(std == 0.0, 1.0, std)
        return (X - self.mean_) / self.scale_

    def transform(self, X: np.ndarray) -> np.ndarray:
        if self.mean_ is None or self.scale_ is None:
            raise RuntimeError("Scaler must be fitted before calling transform().")
        return (X - self.mean_) / self.scale_


class _NumpyIsolationForest:
    """Pure-NumPy Isolation Forest (Liu, Ting & Zhou 2008) fallback when sklearn cannot load."""

    def __init__(
        self,
        n_estimators: int = 150,
        contamination: float = 0.03,
        max_samples: int = 256,
        random_state: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.max_samples = max_samples
        self.random_state = random_state
        self._trees: list[tuple[Any, ...]] = []
        self._sample_size = 256
        self.offset_ = -0.5

    def _build_tree(
        self,
        X_sub: np.ndarray,
        depth: int,
        height_limit: int,
        rng: np.random.Generator,
    ) -> tuple[Any, ...]:
        n_rows, n_cols = X_sub.shape
        if depth >= height_limit or n_rows <= 1:
            return ("leaf", n_rows)

        # Pick a feature with non-zero variance if available
        mins = X_sub.min(axis=0)
        maxs = X_sub.max(axis=0)
        valid_feats = np.flatnonzero(maxs > mins)
        if valid_feats.size == 0:
            return ("leaf", n_rows)

        feat = int(rng.choice(valid_feats))
        split = float(rng.uniform(mins[feat], maxs[feat]))
        left_mask = X_sub[:, feat] < split
        if not np.any(left_mask) or np.all(left_mask):
            return ("leaf", n_rows)

        left = self._build_tree(X_sub[left_mask], depth + 1, height_limit, rng)
        right = self._build_tree(X_sub[~left_mask], depth + 1, height_limit, rng)
        return ("node", feat, split, left, right)

    def _path_lengths(
        self,
        tree: tuple[Any, ...],
        X: np.ndarray,
        indices: np.ndarray,
        depth: int,
        out: np.ndarray,
    ) -> None:
        if indices.size == 0:
            return
        if tree[0] == "leaf":
            out[indices] = float(depth) + _c_factor(int(tree[1]))
            return
        _, feat, split, left, right = tree
        left_mask = X[indices, feat] < split
        self._path_lengths(left, X, indices[left_mask], depth + 1, out)
        self._path_lengths(right, X, indices[~left_mask], depth + 1, out)

    def fit(self, X: np.ndarray) -> "_NumpyIsolationForest":
        rng = np.random.default_rng(self.random_state)
        n_rows = X.shape[0]
        self._sample_size = min(self.max_samples, n_rows)
        height_limit = max(1, math.ceil(math.log2(max(2, self._sample_size))))
        self._trees = []

        for _ in range(self.n_estimators):
            idx = rng.choice(n_rows, size=self._sample_size, replace=False)
            self._trees.append(self._build_tree(X[idx], 0, height_limit, rng))

        train_scores = self._score_samples(X)
        self.offset_ = float(np.percentile(train_scores, 100.0 * self.contamination))
        return self

    def _score_samples(self, X: np.ndarray) -> np.ndarray:
        n_rows = X.shape[0]
        c_n = max(1e-9, _c_factor(self._sample_size))
        total_depths = np.zeros(n_rows, dtype=float)
        all_idx = np.arange(n_rows)
        for tree in self._trees:
            depths = np.empty(n_rows, dtype=float)
            self._path_lengths(tree, X, all_idx, 0, depths)
            total_depths += depths
        mean_depths = total_depths / len(self._trees)
        return -(2.0 ** (-mean_depths / c_n))

    def decision_function(self, X: np.ndarray) -> np.ndarray:
        return self._score_samples(X) - self.offset_

FEATURE_NAMES: tuple[str, ...] = (
    "inter_arrival_interval",
    "request_rate",
    "shannon_entropy",
    "payload_length",
    "is_failed_login",
    "unique_usernames_ratio",
    "off_hours_score",
)

NORMAL_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
)


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def generate_normal_events(count: int = 800, seed: int = 42) -> list[dict[str, Any]]:
    """Generate realistic synthetic normal baseline SIEM events for model training."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 1, 8, 30, 0)
    ip_user_pairs = (
        ("10.0.0.5", "alice"),
        ("10.0.0.8", "bob"),
        ("10.0.0.12", "ola"),
        ("192.168.1.20", "charlie"),
        ("192.168.1.35", "david"),
        ("172.16.4.18", "maya"),
    )
    normal_endpoints = (
        "/api/v1/profile",
        "/dashboard",
        "/reports/daily",
        "/auth/login",
        "/files/list",
    )

    events: list[dict[str, Any]] = []
    current_time = base_time

    for i in range(count):
        # Normal traffic arrives every 25-150s during business hours, with ~5% on-call activity
        current_time += timedelta(seconds=rng.randint(25, 150))
        if current_time.hour >= 19 and rng.random() > 0.05:
            current_time = (current_time + timedelta(days=1)).replace(
                hour=8, minute=rng.randint(15, 55), second=rng.randint(0, 59)
            )
        elif current_time.hour < 8 and rng.random() > 0.05:
            current_time = current_time.replace(
                hour=8, minute=rng.randint(15, 55), second=rng.randint(0, 59)
            )

        ip, primary_user = rng.choice(ip_user_pairs)
        # Occasional shared workstation login (5%)
        user = primary_user if rng.random() < 0.95 else rng.choice(ip_user_pairs)[1]
        event_type = rng.choices(("login", "file_access", "logout"), weights=(0.35, 0.45, 0.20))[0]
        # Occasional legitimate typo/expiry (~10% of logins, ~3.5% of all events)
        status = "failed" if (event_type == "login" and rng.random() < 0.10) else "success"
        endpoint = "/auth/login" if event_type == "login" else rng.choice(normal_endpoints)
        ua = rng.choice(NORMAL_USER_AGENTS)
        http_code = 401 if status == "failed" else 200
        method = "POST" if event_type == "login" else "GET"
        payload = f'{method} {endpoint} HTTP/1.1 status={http_code} user={user} ua="{ua}"'

        events.append(
            {
                "id": i + 1,
                "timestamp": current_time.isoformat(timespec="seconds"),
                "src_ip": ip,
                "username": user,
                "event_type": event_type,
                "status": status,
                "port": 443,
                "endpoint": endpoint,
                "user_agent": ua,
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


def extract_features(
    events: list[dict[str, Any]],
    context_events: list[dict[str, Any]] | None = None,
) -> np.ndarray:
    """Extract the 7-dimensional behavioral feature matrix aligned with ``events``.

    Events are evaluated in chronological order so inter-arrival intervals and
    sliding time windows are accurate even when input records arrive unsorted.
    Optional ``context_events`` warm up per-IP state before scoring ``events``.
    """
    if not events:
        return np.empty((0, len(FEATURE_NAMES)), dtype=float)

    last_seen_by_ip: dict[str, datetime] = {}
    recent_times_by_ip: dict[str, deque[datetime]] = defaultdict(deque)
    recent_users_by_ip: dict[str, deque[tuple[datetime, str]]] = defaultdict(deque)

    def _compute_row(ev: dict[str, Any]) -> list[float]:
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
        rate_cutoff = ts - timedelta(seconds=60)
        while ip_times and ip_times[0] < rate_cutoff:
            ip_times.popleft()
        request_rate = float(len(ip_times))

        # 3. Shannon payload entropy
        entropy = shannon_entropy(payload)

        # 4. Payload length
        payload_len = float(len(payload))

        # 5. Failed login indicator
        is_failed_login = 1.0 if (event_type == "login" and status == "failed") else 0.0

        # 6. Excess distinct-usernames ratio per IP in trailing 15-minute window
        user_win = recent_users_by_ip[ip]
        user_win.append((ts, user))
        user_cutoff = ts - timedelta(seconds=900)
        while user_win and user_win[0][0] < user_cutoff:
            user_win.popleft()
        distinct_users = len({u for _, u in user_win})
        total_win = len(user_win)
        unique_user_ratio = (distinct_users - 1.0) / total_win if total_win >= 2 else 0.0

        # 7. Off-hours score (0.0 during 08:00-18:59, 1.0 outside business hours)
        off_hours = 0.0 if 8 <= ts.hour <= 18 else 1.0

        return [
            inter_arrival,
            request_rate,
            entropy,
            payload_len,
            is_failed_login,
            unique_user_ratio,
            off_hours,
        ]

    if context_events:
        for ctx_ev in sorted(context_events, key=lambda item: _parse_ts(item.get("timestamp"))):
            _compute_row(ctx_ev)

    indexed = sorted(
        enumerate(events),
        key=lambda pair: (_parse_ts(pair[1].get("timestamp")), pair[0]),
    )
    rows: list[list[float]] = [[] for _ in range(len(events))]
    for orig_idx, ev in indexed:
        rows[orig_idx] = _compute_row(ev)

    return np.asarray(rows, dtype=float)


def _rule_matches(rule: Any, event: dict[str, Any]) -> bool:
    if hasattr(rule, "matches") and callable(rule.matches):
        return bool(rule.matches(event))
    if callable(rule):
        return bool(rule(event))
    return False


def static_rule_detect(
    events: list[dict[str, Any]],
    threshold: int = 5,
    window_seconds: int = 60,
    extra_rules: Iterable[Any] | None = None,
) -> list[bool]:
    """Static threshold SIEM rule plus optional deployed signature rules."""
    if not events:
        return []

    deployed = list(extra_rules) if extra_rules else []
    recent_fails: dict[str, deque[datetime]] = defaultdict(deque)
    alerts = [False] * len(events)

    indexed = sorted(
        enumerate(events),
        key=lambda pair: (_parse_ts(pair[1].get("timestamp")), pair[0]),
    )

    for orig_idx, ev in indexed:
        ts = _parse_ts(ev.get("timestamp"))
        ip = str(ev.get("src_ip") or ev.get("ip_address") or "0.0.0.0")
        is_fail = ev.get("event_type") == "login" and ev.get("status") == "failed"

        threshold_hit = False
        if is_fail:
            cutoff = ts - timedelta(seconds=window_seconds)
            q = recent_fails[ip]
            while q and q[0] < cutoff:
                q.popleft()
            q.append(ts)
            threshold_hit = len(q) >= threshold

        rule_hit = any(_rule_matches(rule, ev) for rule in deployed) if deployed else False
        alerts[orig_idx] = threshold_hit or rule_hit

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
    """Isolation Forest anomaly detector with calibrated 0-100 AI Risk Scoring."""

    def __init__(
        self,
        contamination: float = 0.02,
        risk_threshold: float = 60.0,
        random_state: int = 42,
    ) -> None:
        self.contamination = contamination
        self.risk_threshold = risk_threshold
        self.random_state = random_state
        self.backend = "sklearn" if _HAS_SKLEARN else "numpy_fallback"
        self.scaler = _SklearnStandardScaler() if _HAS_SKLEARN else _NumpyStandardScaler()
        self.model = (
            _SklearnIsolationForest(
                n_estimators=150,
                contamination=contamination,
                random_state=random_state,
            )
            if _HAS_SKLEARN
            else _NumpyIsolationForest(
                n_estimators=150,
                contamination=contamination,
                random_state=random_state,
            )
        )
        self._is_fitted = False
        self._baseline_min = -0.05
        self._baseline_max = 0.25

    def fit(self, normal_events: list[dict[str, Any]] | None = None) -> "AnomalyDetector":
        """Train Isolation Forest on normal baseline events (default: 800 synthetic events)."""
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
        """Map IsolationForest decision_function to a calibrated 0-100 risk score.

        Uses the fitted baseline spread so scores <= 0 (IsolationForest anomaly
        region) map above 50 while typical inlier traffic maps well below 50.
        """
        spread = max(0.08, self._baseline_max - self._baseline_min)
        steepness = max(10.0, min(25.0, 3.6 / spread))
        exponent = max(-60.0, min(60.0, steepness * decision_score))
        raw = 100.0 / (1.0 + math.exp(exponent))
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

    def score_events(
        self,
        events: list[dict[str, Any]],
        context_events: list[dict[str, Any]] | None = None,
    ) -> list[ScoredEvent]:
        """Score a batch of events and return ScoredEvent objects."""
        if not self._is_fitted:
            self.fit()

        if not events:
            return []

        X = extract_features(events, context_events=context_events)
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
