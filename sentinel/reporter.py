# phase 2 todo dump scanresult to json or a basic html table nothing fancy

from pathlib import Path

from sentinel.scanner import ScanResult


def write_json(result: ScanResult, out_path: str | Path) -> None:
    raise NotImplementedError("TODO: serialize ScanResult with json.dump")


def write_html(result: ScanResult, out_path: str | Path) -> None:
    raise NotImplementedError("TODO: render simple static HTML report (escape file paths!)")
