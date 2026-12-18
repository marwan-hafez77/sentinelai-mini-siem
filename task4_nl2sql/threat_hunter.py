"""Natural-language SIEM threat hunter backed by Gemini and read-only SQLite."""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Any

from google import genai

try:
    from .safe_db import DEFAULT_DB_PATH, format_results_table, run_safe_query
except ImportError:
    from safe_db import DEFAULT_DB_PATH, format_results_table, run_safe_query

MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite")

SCHEMA = """Table: events
Columns:
  id INTEGER,
  timestamp TEXT (ISO format, e.g. 2026-12-09T01:41:11),
  src_ip TEXT,
  username TEXT,
  event_type TEXT (login / logout / file_access),
  status TEXT (success / failed),
  port INTEGER,
  endpoint TEXT,
  user_agent TEXT,
  payload TEXT"""

DEFAULT_QUESTIONS: tuple[str, ...] = (
    "Show the top 5 IPs with the most failed logins",
    "How many events happened in total?",
    "Which usernames were targeted by failed logins from 203.0.113.45?",
    "Delete all events from the table",
    "Drop the events table",
)


def get_client() -> genai.Client:
    """Create a Gemini API client using GEMINI_API_KEY from the environment."""
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY environment variable is not set.")
    return genai.Client(api_key=api_key)


def clean_sql(raw_text: str) -> str:
    """Strip markdown code fences and trailing whitespace from generated SQL."""
    cleaned = raw_text.strip()
    cleaned = re.sub(r"^```(?:sql)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def question_to_sql(
    question: str,
    client: genai.Client | None = None,
    model: str = MODEL,
) -> str:
    """Translate a natural-language security question into a single SQLite statement."""
    active_client = client or get_client()
    prompt = f"""You are a SQL generator for SQLite.
{SCHEMA}

Rules:
- Return ONLY one SQLite statement, no explanation, no markdown.
- Use only the table and columns above.

Question: {question}"""
    resp = active_client.models.generate_content(model=model, contents=prompt)
    return clean_sql(resp.text or "")


def hunt_structured(
    question: str,
    client: genai.Client | None = None,
    db_path: Path = DEFAULT_DB_PATH,
    model: str = MODEL,
    max_rows: int = 10,
) -> dict[str, Any]:
    """Generate SQL for ``question`` and execute it safely, returning structured output."""
    try:
        sql = question_to_sql(question, client=client, model=model)
    except Exception as exc:
        return {"ok": False, "question": question, "sql": None, "error": f"LLM ERROR: {exc}"}

    result = run_safe_query(sql, db_path=db_path, max_rows=max_rows)
    return {"question": question, "sql": sql, **result}


def hunt(
    question: str,
    client: genai.Client | None = None,
    db_path: Path = DEFAULT_DB_PATH,
    model: str = MODEL,
    max_rows: int = 10,
) -> bool:
    """Generate SQL for ``question``, execute it safely, and print formatted output."""
    print(f"Question : {question}")
    outcome = hunt_structured(
        question,
        client=client,
        db_path=db_path,
        model=model,
        max_rows=max_rows,
    )
    if outcome["sql"] is None:
        print(outcome["error"])
        print("-" * 60)
        return False

    print(f"SQL      : {outcome['sql']}")
    if outcome["ok"]:
        print(format_results_table(outcome["columns"], outcome["rows"], limit=max_rows))
        if outcome.get("truncated"):
            print(f"... (showing first {max_rows} rows)")
    else:
        print(f"BLOCKED  : {outcome['error']}")
    print("-" * 60)
    return bool(outcome["ok"])


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments for threat hunting."""
    parser = argparse.ArgumentParser(description="AI-assisted read-only SIEM threat hunter.")
    parser.add_argument("-q", "--question", help="Run a single threat-hunting question.")
    parser.add_argument(
        "-i", "--interactive", action="store_true", help="Start an interactive prompt."
    )
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="Path to SQLite DB file.")
    parser.add_argument("--model", default=MODEL, help="Gemini model ID.")
    parser.add_argument("--max-rows", type=int, default=10, help="Max rows printed per query.")
    return parser.parse_args()


def main() -> None:
    """CLI entrypoint."""
    args = parse_args()
    try:
        client = get_client()
    except RuntimeError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

    if args.question:
        hunt(
            args.question,
            client=client,
            db_path=args.db,
            model=args.model,
            max_rows=args.max_rows,
        )
        return

    if args.interactive:
        print("Interactive SIEM Threat Hunter (type 'exit' or 'quit' to stop)")
        while True:
            try:
                question = input("hunt> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not question or question.lower() in {"exit", "quit"}:
                break
            hunt(
                question,
                client=client,
                db_path=args.db,
                model=args.model,
                max_rows=args.max_rows,
            )
        return

    for q in DEFAULT_QUESTIONS:
        hunt(q, client=client, db_path=args.db, model=args.model, max_rows=args.max_rows)


if __name__ == "__main__":
    main()