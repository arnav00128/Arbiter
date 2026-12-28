import hashlib
import json

import yaml

from sentinel.cli import main


def _write_cfg(tmp_path, hashes_text=""):
    hashes_file = tmp_path / "hashes.txt"
    hashes_file.write_text(hashes_text, encoding="utf-8")
    db_path = tmp_path / "history.db"
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "paths": {
                    "hashes_file": str(hashes_file),
                    "rules_dir": str(tmp_path / "no_rules"),
                    "quarantine_dir": str(tmp_path / "quarantine"),
                    "history_db": str(db_path),
                }
            }
        ),
        encoding="utf-8",
    )
    return cfg_path, db_path


def test_history_empty(tmp_path, capsys):
    cfg_path, db_path = _write_cfg(tmp_path)
    rc = main(["--config", str(cfg_path), "history"])
    out = capsys.readouterr().out

    assert rc == 0
    assert "no scan history yet" in out
    assert not db_path.exists()


def test_scan_saves_reports_and_history(tmp_path, capsys):
    scan_dir = tmp_path / "target"
    scan_dir.mkdir()
    payload = b"dummy-cli-test-sample"
    (scan_dir / "bad.bin").write_bytes(payload)
    sha = hashlib.sha256(payload).hexdigest()

    cfg_path, db_path = _write_cfg(tmp_path, f"{sha};100;CliDummy\n")
    json_out = tmp_path / "out.json"
    html_out = tmp_path / "out.html"

    rc = main(
        [
            "--config",
            str(cfg_path),
            "scan",
            str(scan_dir),
            "--no-yara",
            "--json",
            str(json_out),
            "--html",
            str(html_out),
            "--save",
        ]
    )
    assert rc == 0
    assert json_out.is_file()
    assert html_out.is_file()
    assert db_path.is_file()

    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["files_scanned"] == 1
    assert report["findings"][0]["level"] == "alert"
    assert "CliDummy" in html_out.read_text(encoding="utf-8")

    capsys.readouterr()
    rc_hist = main(["--config", str(cfg_path), "history", "--limit", "5"])
    hist_out = capsys.readouterr().out
    assert rc_hist == 0
    assert "#1" in hist_out
    assert "flagged=1" in hist_out
    assert str(scan_dir) in hist_out
