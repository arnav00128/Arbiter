import json
import sqlite3

from sentinel.history import init_db, recent_scans, save_scan
from sentinel.scanner import ScanFinding, ScanResult


def test_recent_scans_missing_db_does_not_create_file(tmp_path):
    db_path = tmp_path / "missing" / "history.db"
    assert recent_scans(db_path) == []
    assert not db_path.exists()


def test_save_and_recent_scans_order_and_limit(tmp_path):
    db_path = tmp_path / "history.db"
    init_db(db_path)

    first = ScanResult(
        target="folder_a",
        files_scanned=4,
        skipped=1,
        duration_sec=0.25,
        findings=[
            ScanFinding(
                path="folder_a/clean.txt",
                sha256="0" * 64,
                md5="0" * 32,
                size=10,
                score=0.0,
                level="clean",
                reasons=[],
            ),
            ScanFinding(
                path="folder_a/bad.bin",
                sha256="a" * 64,
                md5="b" * 32,
                size=20,
                score=90.0,
                level="alert",
                reasons=["hash:sha256 (Demo)"],
            ),
        ],
    )
    second = ScanResult(
        target="folder_b",
        files_scanned=1,
        skipped=0,
        duration_sec=0.05,
        findings=[],
    )

    id1 = save_scan(db_path, first)
    id2 = save_scan(db_path, second)
    assert id2 > id1

    rows = recent_scans(db_path, limit=10)
    assert [r["id"] for r in rows] == [id2, id1]
    assert rows[0]["target"] == "folder_b"
    assert rows[0]["flagged"] == 0
    assert rows[1]["flagged"] == 1
    assert rows[1]["skipped"] == 1

    assert len(recent_scans(db_path, limit=1)) == 1
    assert recent_scans(db_path, limit=0) == []

    # make sure finding rows and reasons_json actually landed
    conn = sqlite3.connect(db_path)
    try:
        finding_rows = conn.execute(
            "SELECT path, level, reasons_json FROM findings WHERE scan_id = ? ORDER BY id",
            (id1,),
        ).fetchall()
    finally:
        conn.close()

    assert len(finding_rows) == 2
    assert finding_rows[1][0] == "folder_a/bad.bin"
    assert finding_rows[1][1] == "alert"
    assert json.loads(finding_rows[1][2]) == ["hash:sha256 (Demo)"]
