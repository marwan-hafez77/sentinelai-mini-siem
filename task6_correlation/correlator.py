"""Task 6 - Event Correlation Engine.

Links sequential events across the kill-chain instead of judging each log line
in isolation. Reads the ``events`` table through the read-only ``safe_db``
runner, so the engine can never modify the SIEM database.

Detection rules
---------------
BRUTE_FORCE_THEN_SUCCESS
    >= ``fail_threshold`` failed logins for one (src_ip, username) followed by
    a successful login within ``window`` of the last failure.
    MITRE: T1110 Brute Force (Credential Access) -> T1078 Valid Accounts.
SPRAY_THEN_SUCCESS
    One src_ip fails against >= ``spray_users`` distinct usernames, then
    succeeds (as any user) within ``window``.
    MITRE: T1110.003 Password Spraying -> T1078 Valid Accounts.

Post-compromise extension
    Any ``file_access`` by the compromised user from the same IP within
    ``followup`` after the successful login is added to the chain as the
    collection stage (T1005) and recorded in the alert.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sqlite3
import tempfile
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

try:
    from task4_nl2sql.safe_db import DEFAULT_DB_PATH, run_safe_query
except ImportError:
    from safe_db import DEFAULT_DB_PATH, run_safe_query

MAX_EVENTS = 1_000_000


@dataclass(frozen=True)
class Event:
    id: int
    ts: datetime
    src_ip: str
    username: str
    event_type: str
    status: str

    def brief(self) -> str:
        return (
            f"#{self.id} {self.ts.isoformat(timespec='seconds')} "
            f"{self.event_type}/{self.status} user={self.username}"
        )


@dataclass
class CorrelatedAlert:
    rule: str
    severity: str
    src_ip: str
    username: str
    confidence: int
    mitre: list[str]
    summary: str
    chain: list[str]
    event_ids: list[int]
    first_seen: str
    last_seen: str
    recommended_actions: list[dict[str, str]] = field(default_factory=list)


def load_events(db_path: str | Path = DEFAULT_DB_PATH) -> list[Event]:
    """Load all events (read-only) ordered by time."""
    result = run_safe_query(
        "SELECT id, timestamp, src_ip, username, event_type, status "
        "FROM events ORDER BY timestamp, id",
        db_path=db_path,
        max_rows=MAX_EVENTS,
    )
    if not result["ok"]:
        raise RuntimeError(result["error"])
    return [
        Event(r[0], datetime.fromisoformat(r[1]), r[2], r[3], r[4], r[5])
        for r in result["rows"]
    ]


def _followup_events(
    events: list[Event], success: Event, followup: timedelta
) -> list[Event]:
    end = success.ts + followup
    return [
        e
        for e in events
        if e.event_type == "file_access"
        and e.status == "success"
        and e.src_ip == success.src_ip
        and e.username == success.username
        and success.ts < e.ts <= end
    ]


def _build_alert(
    rule: str,
    failures: list[Event],
    success: Event,
    post: list[Event],
    mitre: list[str],
    summary: str,
    base_confidence: int,
) -> CorrelatedAlert:
    chain = [e.brief() for e in failures] + [f"{success.brief()}  <-- COMPROMISE"]
    chain += [f"{e.brief()}  <-- post-compromise activity" for e in post]
    ids = [e.id for e in failures] + [success.id] + [e.id for e in post]
    mitre = list(mitre)
    confidence = base_confidence
    if post:
        mitre.append("T1005 Data from Local System (Collection)")
        confidence = min(100, confidence + 5)
    actions = [
        {"action": "BLOCK_IP", "target": success.src_ip},
        {"action": "FORCE_PASSWORD_RESET", "target": success.username},
        {"action": "TERMINATE_SESSIONS", "target": success.username},
    ]
    last = post[-1] if post else success
    return CorrelatedAlert(
        rule=rule,
        severity="CRITICAL",
        src_ip=success.src_ip,
        username=success.username,
        confidence=confidence,
        mitre=mitre,
        summary=summary,
        chain=chain,
        event_ids=ids,
        first_seen=failures[0].ts.isoformat(timespec="seconds"),
        last_seen=last.ts.isoformat(timespec="seconds"),
        recommended_actions=actions,
    )


def correlate(
    events: list[Event],
    window: timedelta = timedelta(minutes=10),
    fail_threshold: int = 5,
    spray_users: int = 3,
    followup: timedelta = timedelta(minutes=15),
) -> list[CorrelatedAlert]:
    """Run all correlation rules over time-ordered events."""
    ordered_events = sorted(events, key=lambda e: (e.ts, e.id))
    logins = [e for e in ordered_events if e.event_type == "login"]
    alerts: list[CorrelatedAlert] = []
    flagged_success: set[int] = set()

    # Rule 1: brute force on one account, then success.
    recent_fail: dict[tuple[str, str], deque[Event]] = {}
    for e in logins:
        key = (e.src_ip, e.username)
        q = recent_fail.setdefault(key, deque())
        while q and e.ts - q[0].ts > window:
            q.popleft()
        if e.status == "failed":
            q.append(e)
        elif e.status == "success" and len(q) >= fail_threshold:
            fails = list(q)
            alerts.append(
                _build_alert(
                    "BRUTE_FORCE_THEN_SUCCESS",
                    fails,
                    e,
                    _followup_events(ordered_events, e, followup),
                    ["T1110 Brute Force (Credential Access)", "T1078 Valid Accounts (Initial Access)"],
                    f"{len(fails)} failed logins for '{e.username}' from {e.src_ip} "
                    f"followed by a successful login - account likely compromised.",
                    95,
                )
            )
            flagged_success.add(e.id)
            q.clear()

    # Rule 2: password spraying from one IP, then success.
    ip_fail: dict[str, deque[Event]] = {}
    for e in logins:
        q = ip_fail.setdefault(e.src_ip, deque())
        while q and e.ts - q[0].ts > window:
            q.popleft()
        if e.status == "failed":
            q.append(e)
        elif e.status == "success" and e.id not in flagged_success:
            users = {f.username for f in q}
            if len(users) >= spray_users:
                fails = list(q)
                alerts.append(
                    _build_alert(
                        "SPRAY_THEN_SUCCESS",
                        fails,
                        e,
                        _followup_events(ordered_events, e, followup),
                        ["T1110.003 Password Spraying (Credential Access)", "T1078 Valid Accounts (Initial Access)"],
                        f"{e.src_ip} failed against {len(users)} different accounts "
                        f"then logged in as '{e.username}' - password spraying succeeded.",
                        90,
                    )
                )
                flagged_success.add(e.id)
                q.clear()

    alerts.sort(key=lambda a: a.first_seen)
    return alerts


def format_alert(a: CorrelatedAlert, max_chain: int = 8) -> str:
    lines = [
        f"[{a.severity}] {a.rule}  (confidence {a.confidence}%)",
        f"  {a.summary}",
        f"  Window : {a.first_seen} -> {a.last_seen}",
        f"  MITRE  : {'; '.join(a.mitre)}",
        "  Chain  :",
    ]
    shown = a.chain if len(a.chain) <= max_chain else a.chain[:2] + [f"... ({len(a.chain) - max_chain + 1} more) ..."] + a.chain[-(max_chain - 3):]
    lines += [f"    {c}" for c in shown]
    lines.append("  Actions: " + ", ".join(f"{x['action']}({x['target']})" for x in a.recommended_actions))
    return "\n".join(lines)


def inject_demo_scenarios(db_path: Path) -> None:
    """Add three attack scenarios (plus one benign decoy) to ``db_path``."""
    now = datetime.now().replace(microsecond=0)
    base = now - timedelta(minutes=30)
    rows: list[tuple[str, str, str, str, str]] = []

    def add(offset_s: int, ip: str, user: str, etype: str, status: str) -> None:
        rows.append(((base + timedelta(seconds=offset_s)).isoformat(), ip, user, etype, status))

    # 1) Brute force on 'admin' then success then data access.
    for i in range(8):
        add(i * 15, "203.0.113.45", "admin", "login", "failed")
    add(8 * 15 + 10, "203.0.113.45", "admin", "login", "success")
    add(8 * 15 + 70, "203.0.113.45", "admin", "file_access", "success")
    # 2) Password spraying across users then one success.
    for i, user in enumerate(("root", "ola", "guest", "bob")):
        add(600 + i * 20, "198.51.100.99", user, "login", "failed")
    add(600 + 100, "198.51.100.99", "ola", "login", "success")
    # 3) Benign: a user fumbles twice then logs in - must NOT alert.
    add(900, "10.0.0.8", "ola", "login", "failed")
    add(930, "10.0.0.8", "ola", "login", "failed")
    add(960, "10.0.0.8", "ola", "login", "success")

    conn = sqlite3.connect(db_path)
    try:
        with conn:
            conn.executemany(
                "INSERT INTO events (timestamp, src_ip, username, event_type, status) VALUES (?, ?, ?, ?, ?)",
                rows,
            )
    finally:
        conn.close()


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="SIEM event correlation engine (Task 6).")
    p.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="Path to SQLite DB file.")
    p.add_argument("--window", type=int, default=10, help="Correlation window in minutes.")
    p.add_argument("--threshold", type=int, default=5, help="Failed logins before a success is suspicious.")
    p.add_argument("--spray-users", type=int, default=3, help="Distinct users failed from one IP = spraying.")
    p.add_argument("--json", action="store_true", help="Emit alerts as JSON.")
    p.add_argument("--demo", action="store_true", help="Run on a temp copy of the DB with attack scenarios injected.")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    db = args.db
    tmpdir = None
    if args.demo:
        tmpdir = tempfile.mkdtemp(prefix="siem_demo_")
        db = Path(tmpdir) / "siem_demo.db"
        shutil.copy(args.db, db)
        inject_demo_scenarios(db)
        print(f"[demo] injected scenarios into temp copy; original {args.db.name} untouched\n")
    try:
        events = load_events(db)
        alerts = correlate(
            events,
            window=timedelta(minutes=args.window),
            fail_threshold=args.threshold,
            spray_users=args.spray_users,
        )
    finally:
        if tmpdir:
            shutil.rmtree(tmpdir, ignore_errors=True)

    if args.json:
        print(json.dumps([asdict(a) for a in alerts], indent=2))
        return
    print(f"Analysed {len(events)} events -> {len(alerts)} correlated alert(s)\n")
    for a in alerts:
        print(format_alert(a))
        print()


if __name__ == "__main__":
    main()
