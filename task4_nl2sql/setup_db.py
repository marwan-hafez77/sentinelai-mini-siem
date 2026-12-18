"""Initialize and populate the synthetic SIEM SQLite database."""

from __future__ import annotations

import argparse
import os
import random
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

DEFAULT_DB_PATH = Path(
    os.environ.get("SIEM_DB_PATH", Path(__file__).resolve().parent / "siem.db")
)

SAMPLE_IPS = ("10.0.0.5", "10.0.0.8", "192.168.1.20", "172.16.4.18", "10.0.0.12")
SAMPLE_USERS = ("admin", "root", "ola", "bob", "alice")
EVENT_TYPES = ("login", "logout", "file_access")
NORMAL_ENDPOINTS = ("/auth/login", "/dashboard", "/reports/daily", "/files/list", "/api/v1/profile")
NORMAL_UAS = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 Safari/605.1.15",
)

SCHEMA_SQL = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    endpoint TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_events_timestamp ON events(timestamp);
CREATE INDEX idx_events_src_ip ON events(src_ip);
CREATE INDEX idx_events_status ON events(status);
"""


def generate_events(
    normal_count: int = 300,
    attack_count: int = 25,
    seed: int | None = None,
) -> list[tuple[str, str, str, str, str]]:
    """Generate baseline 5-column SIEM event tuples (legacy compatible)."""
    rich = generate_rich_events(normal_count=normal_count, attack_count=attack_count, seed=seed)
    return [(r[0], r[1], r[2], r[3], r[4]) for r in rich]


def generate_rich_events(
    normal_count: int = 300,
    attack_count: int = 25,
    seed: int | None = None,
) -> list[tuple[str, str, str, str, str, int, str, str, str]]:
    """Generate chronologically ordered realistic SIEM events plus an SSH brute-force burst."""
    rng = random.Random(seed)
    now = datetime.now().replace(microsecond=0)
    rows: list[tuple[str, str, str, str, str, int, str, str, str]] = []

    for _ in range(normal_count):
        ts = (now - timedelta(minutes=rng.randint(1, 1440))).isoformat(timespec="seconds")
        ip = rng.choice(SAMPLE_IPS)
        user = rng.choice(SAMPLE_USERS[2:])  # normal corporate users
        event_type = rng.choices(EVENT_TYPES, weights=(0.35, 0.20, 0.45))[0]
        # Realistic baseline typo rate (~6% failed logins)
        status = "failed" if (event_type == "login" and rng.random() < 0.06) else "success"
        endpoint = "/auth/login" if event_type == "login" else rng.choice(NORMAL_ENDPOINTS[1:])
        ua = rng.choice(NORMAL_UAS)
        http_code = 401 if status == "failed" else 200
        method = "POST" if event_type == "login" else "GET"
        payload = f'{method} {endpoint} HTTP/1.1 status={http_code} user={user} ua="{ua}"'
        rows.append((ts, ip, user, event_type, status, 443, endpoint, ua, payload))

    for offset in range(attack_count):
        ts = (now - timedelta(seconds=offset * 12)).isoformat(timespec="seconds")
        src_port = 51800 + offset
        payload = (
            f"sshd[{4200 + offset}]: Failed password for admin from 203.0.113.45 "
            f"port {src_port} ssh2"
        )
        rows.append(
            (
                ts,
                "203.0.113.45",
                "admin",
                "login",
                "failed",
                22,
                "/ssh/auth",
                "SSH-2.0-OpenSSH_8.9",
                payload,
            )
        )

    rows.sort(key=lambda item: item[0])
    return rows


def setup_database(
    db_path: Path = DEFAULT_DB_PATH,
    normal_count: int = 300,
    attack_count: int = 25,
    seed: int | None = None,
) -> int:
    """Recreate the ``events`` table and insert generated SIEM records."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    rows = generate_rich_events(normal_count=normal_count, attack_count=attack_count, seed=seed)

    conn = sqlite3.connect(db_path)
    try:
        with conn:
            conn.execute("DROP TABLE IF EXISTS events")
            conn.executescript(SCHEMA_SQL)
            conn.executemany(
                "INSERT INTO events "
                "(timestamp, src_ip, username, event_type, status, port, endpoint, user_agent, payload) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
    finally:
        conn.close()

    return len(rows)


def parse_args() -> argparse.Namespace:
    """Parse CLI options for database initialization."""
    parser = argparse.ArgumentParser(description="Initialize synthetic SIEM SQLite database.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="Path to SQLite DB file.")
    parser.add_argument("--count", type=int, default=300, help="Baseline event count.")
    parser.add_argument("--attack-count", type=int, default=25, help="Simulated brute-force events.")
    parser.add_argument("--seed", type=int, default=None, help="Optional RNG seed for reproducibility.")
    return parser.parse_args()


def main() -> None:
    """CLI entrypoint."""
    args = parse_args()
    total = setup_database(
        db_path=args.db,
        normal_count=args.count,
        attack_count=args.attack_count,
        seed=args.seed,
    )
    print(f"Initialized {args.db} with {total} events.")


if __name__ == "__main__":
    main()
