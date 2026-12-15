"""Task 5: Deception Honeypots.

Deploys canary decoys (Fake Database, Fake Admin, Fake .env) via Flask that
trigger immediate, 100% confidence CRITICAL alerts upon interaction and store
them in SQLite.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify

DEFAULT_HONEYPOT_DB = Path(
    os.environ.get("HONEYPOT_DB_PATH", Path(__file__).resolve().parent / "honeypot.db")
)


def init_db(db_path: str | Path = DEFAULT_HONEYPOT_DB) -> None:
    """Initialize the honeypot SQLite alerts table."""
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
                timestamp TEXT
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def log_event(resource: str, event_type: str, db_path: str | Path = DEFAULT_HONEYPOT_DB) -> None:
    """Record a 100% confidence CRITICAL honeypot interaction."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            INSERT INTO alerts
            (resource, event_type, severity, confidence, timestamp)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                resource,
                event_type,
                "CRITICAL",
                100,
                datetime.now().isoformat(timespec="seconds"),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def create_app(db_path: str | Path = DEFAULT_HONEYPOT_DB) -> Flask:
    """Create and configure the Flask Deception Honeypots application."""
    app = Flask(__name__)
    init_db(db_path)

    @app.route("/decoy/database")
    def fake_database():
        log_event("Fake Database", "Database access attempt", db_path=db_path)
        return jsonify({"message": "Decoy database detected"})

    @app.route("/decoy/admin")
    def fake_admin():
        log_event("Fake Admin", "Admin account interaction", db_path=db_path)
        return jsonify({"message": "Decoy admin detected"})

    @app.route("/decoy/config")
    def fake_env():
        log_event("Fake .env", "Configuration file access", db_path=db_path)
        return jsonify({"message": "Decoy configuration detected"})

    @app.route("/alerts")
    def get_alerts():
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        try:
            alerts = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
            return jsonify([dict(alert) for alert in alerts])
        finally:
            conn.close()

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


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5055, debug=False)
