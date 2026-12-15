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

SAMPLE_IPS = ("10.0.0.5", "10.0.0.8", "192.168.1.20", "203.0.113.45", "198.51.100.7")
SAMPLE_USERS = ("admin", "root", "ola", "Bl7ob", "guest")
EVENT_TYPES = ("login", "logout", "file_access")

SCHEMA_SQL = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL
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
    """Generate synthetic baseline SIEM events plus a simulated brute-force burst."""
    rng = random.Random(seed)
    now = datetime.now()
    rows: list[tuple[str, str, str, str, str]] = []

    for _ in range(normal_count):
        ts = (now - timedelta(minutes=rng.randint(0, 1440))).isoformat(timespec="seconds")
        ip = rng.choice(SAMPLE_IPS)
        user = rng.choice(SAMPLE_USERS)
        event_type = rng.choice(EVENT_TYPES)
        status = rng.choice(("success", "failed")) if event_type == "login" else "success"
        rows.append((ts, ip, user, event_type, status))

    for offset in range(attack_count):
        ts = (now - timedelta(minutes=offset)).isoformat(timespec="seconds")
        rows.append((ts, "203.0.113.45", "admin", "login", "failed"))

    return rows


def setup_database(
    db_path: Path = DEFAULT_DB_PATH,
    normal_count: int = 300,
    attack_count: int = 25,
    seed: int | None = None,
) -> int:
    """Recreate the ``events`` table and insert generated SIEM records."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    rows = generate_events(normal_count=normal_count, attack_count=attack_count, seed=seed)

    conn = sqlite3.connect(db_path)
    try:
        with conn:
            conn.execute("DROP TABLE IF EXISTS events")
            conn.executescript(SCHEMA_SQL)
            conn.executemany(
                "INSERT INTO events (timestamp, src_ip, username, event_type, status) "
                "VALUES (?, ?, ?, ?, ?)",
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
