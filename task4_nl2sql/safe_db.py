"""Read-only SQLite query runner protected by a SQLite authorizer."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(
    os.environ.get("SIEM_DB_PATH", Path(__file__).resolve().parent / "siem.db")
)

ALLOWED_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_SELECT,
        sqlite3.SQLITE_READ,
        sqlite3.SQLITE_FUNCTION,
    }
)

ALLOWED_TABLES = frozenset({"events"})
DISALLOWED_FUNCTIONS = frozenset(
    {
        "load_extension",
        "fts3_tokenizer",
        "randomblob",
        "zeroblob",
        "edit",
        "readfile",
        "writefile",
    }
)


def read_only_authorizer(
    action: int,
    arg1: str | None,
    arg2: str | None,
    db_name: str | None,
    trigger: str | None,
) -> int:
    """Allow only read-only SELECT operations against approved tables and safe functions."""
    if action not in ALLOWED_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_READ and arg1 not in ALLOWED_TABLES:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in DISALLOWED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def run_safe_query(
    sql: str,
    db_path: str | Path = DEFAULT_DB_PATH,
    max_rows: int = 100,
) -> dict[str, Any]:
    """Execute a single read-only SQL query and return structured results.

    Returns a dictionary with ``ok`` (bool). On success, includes ``columns``
    and ``rows`` (capped at ``max_rows``) plus ``truncated`` (bool). On
    failure, includes ``error`` (str).
    """
    cleaned_sql = sql.strip()
    if not cleaned_sql:
        return {"ok": False, "error": "SQL query must not be empty."}

    path = Path(db_path).resolve()
    if not path.exists():
        return {"ok": False, "error": f"Database not found: {path}"}

    uri = f"file:{path.as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.set_authorizer(read_only_authorizer)
    try:
        cur = conn.execute(cleaned_sql)
        columns = [desc[0] for desc in cur.description] if cur.description else []
        rows = cur.fetchmany(max_rows + 1)
        truncated = len(rows) > max_rows
        if truncated:
            rows = rows[:max_rows]
        return {
            "ok": True,
            "columns": columns,
            "rows": rows,
            "truncated": truncated,
        }
    except sqlite3.Error as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        conn.close()


def format_results_table(
    columns: list[str],
    rows: list[tuple[Any, ...]],
    limit: int | None = None,
) -> str:
    """Format query columns and rows into an aligned ASCII table."""
    display_rows = rows[:limit] if limit is not None else rows
    if not columns:
        return "(no columns)"
    widths = [len(str(col)) for col in columns]
    for row in display_rows:
        for i, val in enumerate(row):
            widths[i] = max(widths[i], len(str(val)))

    header = " | ".join(str(col).ljust(widths[i]) for i, col in enumerate(columns))
    sep = "-+-".join("-" * w for w in widths)
    lines = [header, sep]
    for row in display_rows:
        lines.append(" | ".join(str(val).ljust(widths[i]) for i, val in enumerate(row)))
    if not display_rows:
        lines.append("(0 rows)")
    return "\n".join(lines)


def main() -> None:
    """Run built-in verification checks for read-only enforcement."""
    test_statements = [
        "SELECT COUNT(*) AS total_events FROM events",
        "DELETE FROM events",
        "DROP TABLE events",
        "INSERT INTO events (src_ip) VALUES ('1.1.1.1')",
        "SELECT name FROM sqlite_master WHERE type='table'",
        "SELECT COUNT(*) AS total_events FROM events",
    ]
    for stmt in test_statements:
        result = run_safe_query(stmt)
        status = "OK" if result["ok"] else "BLOCKED"
        print(f"[{status}] {stmt} -> {result}")


if __name__ == "__main__":
    main()
