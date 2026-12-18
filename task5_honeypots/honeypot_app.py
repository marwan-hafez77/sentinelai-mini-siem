"""Task 5: Deception Honeypots.

Deploys realistic canary decoys (Database status portal, Admin login portal,
and Canary .env/config endpoint) via Flask that avoid revealing they are traps,
capture full attacker telemetry (source IP, HTTP method, path, User-Agent),
and log immediate 100% confidence CRITICAL alerts into SQLite.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, request

DEFAULT_HONEYPOT_DB = Path(
    os.environ.get("HONEYPOT_DB_PATH", Path(__file__).resolve().parent / "honeypot.db")
)

EXPECTED_COLUMNS: dict[str, str] = {
    "src_ip": "TEXT NOT NULL DEFAULT 'unknown'",
    "method": "TEXT NOT NULL DEFAULT 'GET'",
    "path": "TEXT NOT NULL DEFAULT ''",
    "user_agent": "TEXT NOT NULL DEFAULT ''",
    "payload_preview": "TEXT NOT NULL DEFAULT ''",
}


def init_db(db_path: str | Path = DEFAULT_HONEYPOT_DB) -> None:
    """Initialize or migrate the honeypot SQLite alerts table."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                resource TEXT,
                event_type TEXT,
                severity TEXT,
                confidence INTEGER,
                src_ip TEXT NOT NULL DEFAULT 'unknown',
                method TEXT NOT NULL DEFAULT 'GET',
                path TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT '',
                payload_preview TEXT NOT NULL DEFAULT '',
                timestamp TEXT
            )
            """
        )
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
        }
        for col_name, col_def in EXPECTED_COLUMNS.items():
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {col_name} {col_def}")
        conn.commit()
    finally:
        conn.close()


def log_event(
    resource: str,
    event_type: str,
    db_path: str | Path = DEFAULT_HONEYPOT_DB,
    src_ip: str = "unknown",
    method: str = "GET",
    path: str = "",
    user_agent: str = "",
    payload_preview: str = "",
) -> None:
    """Record a 100% confidence CRITICAL honeypot interaction with attacker telemetry."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO alerts
            (resource, event_type, severity, confidence, src_ip, method, path, user_agent, payload_preview, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                resource,
                event_type,
                "CRITICAL",
                100,
                src_ip[:64],
                method[:16],
                path[:200],
                user_agent[:200],
                payload_preview[:240],
                datetime.now().isoformat(timespec="seconds"),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _client_telemetry() -> tuple[str, str, str, str]:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    src_ip = forwarded or request.remote_addr or "unknown"
    method = request.method
    path = request.path
    user_agent = request.headers.get("User-Agent", "")
    return src_ip, method, path, user_agent


def create_app(db_path: str | Path = DEFAULT_HONEYPOT_DB) -> Flask:
    """Create and configure the Flask Deception Honeypots application."""
    app = Flask(__name__)
    init_db(db_path)

    @app.route("/decoy/database", methods=["GET", "POST"])
    def fake_database():
        src_ip, method, path, ua = _client_telemetry()
        log_event(
            "Fake Database",
            "Database access attempt",
            db_path=db_path,
            src_ip=src_ip,
            method=method,
            path=path,
            user_agent=ua,
        )
        return jsonify(
            {
                "engine": "PostgreSQL 16.4",
                "cluster": "corp-reporting-replica-01",
                "status": "authentication_required",
                "tables_exposed": ["accounts", "invoices", "audit_logs"],
                "hint": "Supply ?token= or POST credentials to inspect snapshot metadata.",
            }
        )

    @app.route("/decoy/admin", methods=["GET", "POST"])
    def fake_admin():
        src_ip, method, path, ua = _client_telemetry()
        preview = ""
        if method == "POST":
            body = request.get_json(silent=True) or request.form.to_dict()
            attempted_user = str(body.get("username") or body.get("user") or "").strip()
            preview = f"attempted_user={attempted_user}" if attempted_user else "empty_login_post"
        log_event(
            "Fake Admin",
            "Admin account interaction",
            db_path=db_path,
            src_ip=src_ip,
            method=method,
            path=path,
            user_agent=ua,
            payload_preview=preview,
        )
        if method == "POST":
            return jsonify({"authenticated": False, "error": "Invalid administrator credentials."})
        return jsonify(
            {
                "portal": "Operations Admin Console v4.2",
                "sso_enforced": False,
                "auth_required": True,
                "login_endpoint": "/decoy/admin",
            }
        )

    @app.route("/decoy/config", methods=["GET"])
    @app.route("/.env", methods=["GET"])
    def fake_env():
        src_ip, method, path, ua = _client_telemetry()
        log_event(
            "Fake .env",
            "Configuration file access",
            db_path=db_path,
            src_ip=src_ip,
            method=method,
            path=path,
            user_agent=ua,
            payload_preview="canary_token=CANARY-ENV-98421",
        )
        return jsonify(
            {
                "APP_ENV": "staging",
                "DB_HOST": "10.42.0.19",
                "DB_PORT": 5432,
                "DB_USER": "svc_readonly",
                "CANARY_ACCESS_ID": "CANARY-ENV-98421",
            }
        )

    @app.route("/alerts")
    def get_alerts():
        return jsonify(load_honeypot_alerts(db_path=db_path))

    @app.route("/health")
    def health():
        return jsonify(
            {
                "status": "running",
                "module": "Deception Honeypots",
                "honeypots": 3,
            }
        )

    return app


def load_honeypot_alerts(
    db_path: str | Path = DEFAULT_HONEYPOT_DB,
    limit: int = 100,
) -> list[dict[str, object]]:
    """Read honeypot alerts in read-only mode (returns empty list if DB does not exist)."""
    path = Path(db_path).resolve()
    if not path.exists():
        return []
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
            (max(1, int(limit)),),
        ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def __getattr__(name: str):
    if name == "app":
        return create_app()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5055, debug=False)
