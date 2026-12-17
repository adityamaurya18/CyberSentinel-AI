
import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

DB_PATH = Path(__file__).resolve().parent / "incidents.db"


def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                thread_id TEXT PRIMARY KEY,
                alert_id TEXT,
                alert_raw TEXT,
                severity TEXT,
                status TEXT,
                decision TEXT,
                report TEXT,
                response_json TEXT,
                created_at TEXT,
                updated_at TEXT
            )
        """)


def save_incident(request, response):
    init_db()

    thread_id = response.get("thread_id")

    if not thread_id:
        return

    now = datetime.now(timezone.utc).isoformat()
    status = response.get("status", "unknown")

    decision = (
        "Pending"
        if status == "pending_approval"
        else "Not required"
    )

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            INSERT INTO incidents (
                thread_id, alert_id, alert_raw,
                severity, status, decision,
                report, response_json,
                created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(thread_id) DO UPDATE SET
                severity = excluded.severity,
                status = excluded.status,
                report = excluded.report,
                response_json = excluded.response_json,
                updated_at = excluded.updated_at
        """, (
            thread_id,
            request.get("alert_id") or thread_id,
            request.get("alert_raw", ""),
            str(response.get("severity") or "Unknown"),
            status,
            decision,
            str(response.get("report") or ""),
            json.dumps(response, default=str),
            now,
            now
        ))


def update_approval(thread_id, request, response):
    init_db()

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            UPDATE incidents
            SET decision = ?,
                status = ?,
                report = COALESCE(?, report),
                response_json = ?,
                updated_at = ?
            WHERE thread_id = ?
        """, (
            request.get("decision", "Unknown").capitalize(),
            response.get("status", "unknown"),
            response.get("report"),
            json.dumps(response, default=str),
            datetime.now(timezone.utc).isoformat(),
            thread_id
        ))


def get_incidents():
    init_db()

    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT * FROM incidents
            ORDER BY created_at DESC
        """).fetchall()

        return [dict(row) for row in rows]


if __name__ == "__main__":
    init_db()
    print(f"Database initialized: {DB_PATH}")
