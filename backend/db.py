"""SQLite persistence for masked scam-check results only."""

import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).with_name("scams.db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def initialize() -> None:
    with _connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            template_hash TEXT NOT NULL,
            masked_preview TEXT NOT NULL,
            verdict TEXT NOT NULL,
            language TEXT NOT NULL,
            seen_count INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )""")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_submissions_hash ON submissions(template_hash)")


def add_submission(digest: str, masked_preview: str, verdict: str, language: str) -> int:
    """Count prior matches and insert the current masked record atomically."""
    with _connect() as conn:
        previous = conn.execute("SELECT COUNT(*) FROM submissions WHERE template_hash = ?", (digest,)).fetchone()[0]
        conn.execute("INSERT INTO submissions(template_hash, masked_preview, verdict, language, seen_count, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                     (digest, masked_preview, verdict, language, previous, datetime.now().isoformat(timespec="seconds")))
        return previous


def recent(limit: int = 10) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute("SELECT masked_preview, verdict, language, seen_count, created_at FROM submissions ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]
