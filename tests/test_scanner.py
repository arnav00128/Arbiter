import hashlib

from sentinel.config import DEFAULTS
from sentinel.scanner import Scanner


def _make_config(tmp_path, hashes_text=""):
    hashes_file = tmp_path / "hashes.txt"
    hashes_file.write_text(hashes_text, encoding="utf-8")
    return {
        **DEFAULTS,
        "paths": {
            "hashes_file": str(hashes_file),
            "rules_dir": str(tmp_path / "no_rules"),
        },
    }


def test_flags_known_hash_and_skips_clean_by_default(tmp_path):
    target_dir = tmp_path / "scan_me"
    target_dir.mkdir()

    clean = target_dir / "notes.txt"
    clean.write_text("just normal homework notes", encoding="utf-8")

    # dummy payload instead of real eicar so defender doesnt delete the test file
    bad = target_dir / "sample.bin"
    payload = b"dummy-bad-sample-for-unit-test"
    bad.write_bytes(payload)
    bad_sha = hashlib.sha256(payload).hexdigest()

    cfg = _make_config(tmp_path, f"{bad_sha};100;DummyTest\n")
    scanner = Scanner(cfg, use_yara=False)
    res = scanner.scan(target_dir)

    assert res.files_scanned == 2
    assert res.skipped == 0
    assert len(res.findings) == 1
    assert res.findings[0].level == "alert"
    assert "DummyTest" in res.findings[0].reasons[0]


def test_flags_fake_upx_pe_header(tmp_path):
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    buf[0x3C:0x40] = (0x80).to_bytes(4, "little")
    buf[0x80:0x84] = b"PE\x00\x00"
    buf[0x86:0x88] = (1).to_bytes(2, "little")
    buf[0x94:0x96] = (0x70).to_bytes(2, "little")
    opt = 0x84 + 20
    buf[opt : opt + 2] = (0x20B).to_bytes(2, "little")
    sh = opt + 0x70
    buf[sh : sh + 4] = b"UPX0"

    pe_file = tmp_path / "packed.exe"
    pe_file.write_bytes(buf)

    scanner = Scanner(_make_config(tmp_path), use_yara=False)
    res = scanner.scan(pe_file)

    assert res.files_scanned == 1
    assert len(res.findings) == 1
    assert any("packer_sections" in r for r in res.findings[0].reasons)
