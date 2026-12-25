# phase 2 todo save past scans in sqlite data/history db two tables is enough
# scans with id target files_scanned skipped flagged duration_sec ran_at
# findings with id scan_id path sha256 score level reasons_json

from pathlib import Path

from sentinel.scanner import ScanResult


def init_db(db_path: str | Path) -> None:
    raise NotImplementedError("TODO: create scans and findings tables")


def save_scan(db_path: str | Path, result: ScanResult) -> int:
    raise NotImplementedError("TODO: insert scan summary and finding rows")


def recent_scans(db_path: str | Path, limit: int = 20) -> list[dict]:
    raise NotImplementedError("TODO: fetch most recent scan rows")
