import json

from sentinel.reporter import write_html, write_json
from sentinel.scanner import ScanFinding, ScanResult


def _sample_result(path="bad.bin", reasons=None):
    return ScanResult(
        target="scan_dir",
        files_scanned=3,
        skipped=1,
        duration_sec=0.123,
        findings=[
            ScanFinding(
                path=path,
                sha256="a" * 64,
                md5="b" * 32,
                size=42,
                score=100.0,
                level="alert",
                reasons=reasons if reasons is not None else ["hash:sha256 (TestHit)"],
            )
        ],
    )


def test_write_json_creates_parent_and_serializes(tmp_path):
    out = tmp_path / "reports" / "scan.json"
    write_json(_sample_result(), out)

    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["target"] == "scan_dir"
    assert data["files_scanned"] == 3
    assert data["skipped"] == 1
    assert data["duration_sec"] == 0.123
    assert len(data["findings"]) == 1
    assert data["findings"][0]["level"] == "alert"
    assert data["findings"][0]["reasons"] == ["hash:sha256 (TestHit)"]


def test_write_html_escapes_paths_and_reasons(tmp_path):
    out = tmp_path / "reports" / "scan.html"
    res = _sample_result(
        path='<script>alert("p")</script>.exe',
        reasons=["yara:<img src=x onerror=alert(1)>"],
    )
    res.target = "dir/<bad>"
    write_html(res, out)

    text = out.read_text(encoding="utf-8")
    assert "<script>" not in text
    assert "<img " not in text
    assert "&lt;script&gt;alert(&quot;p&quot;)&lt;/script&gt;.exe" in text
    assert "&lt;img src=x onerror=alert(1)&gt;" in text
    assert "dir/&lt;bad&gt;" in text


def test_write_html_empty_findings(tmp_path):
    out = tmp_path / "empty.html"
    res = ScanResult(target="clean_dir", files_scanned=2, skipped=0, duration_sec=0.01)
    write_html(res, out)

    text = out.read_text(encoding="utf-8")
    assert "No findings." in text
    assert "Flagged: 0" in text
