import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from sentinel.scanner import ScanResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    files_scanned INTEGER NOT NULL,
    skipped INTEGER NOT NULL,
    flagged INTEGER NOT NULL,
    duration_sec REAL NOT NULL,
    ran_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    score REAL NOT NULL,
    level TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
);
"""


def _connect(db_path: str | Path) -> sqlite3.Connection:
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str | Path) -> None:
    conn = _connect(db_path)
    try:
        with conn:
            conn.executescript(_SCHEMA)
    finally:
        conn.close()


def save_scan(db_path: str | Path, result: ScanResult) -> int:
    flagged = sum(1 for item in result.findings if item.level != "clean" or item.reasons)
    ran_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    conn = _connect(db_path)
    try:
        with conn:
            conn.executescript(_SCHEMA)
            cur = conn.execute(
                """
                INSERT INTO scans (target, files_scanned, skipped, flagged, duration_sec, ran_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    result.target,
                    result.files_scanned,
                    result.skipped,
                    flagged,
                    result.duration_sec,
                    ran_at,
                ),
            )
            scan_id = int(cur.lastrowid)
            conn.executemany(
                """
                INSERT INTO findings (scan_id, path, sha256, score, level, reasons_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        item.path,
                        item.sha256,
                        item.score,
                        item.level,
                        json.dumps(item.reasons),
                    )
                    for item in result.findings
                ],
            )
            return scan_id
    finally:
        conn.close()


def recent_scans(db_path: str | Path, limit: int = 20) -> list[dict]:
    p = Path(db_path)
    # dont create an empty db just from running history
    if not p.is_file() or limit <= 0:
        return []

    conn = _connect(p)
    try:
        conn.executescript(_SCHEMA)
        rows = conn.execute(
            """
            SELECT id, target, files_scanned, skipped, flagged, duration_sec, ran_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
