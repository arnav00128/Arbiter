# Arbiter

A simplified, user-mode antivirus scanner written in **Rust + Python**.
This is a stripped-down student-project version of [sentinel-antivirus](https://github.com/mukti-sys/sentinel-antivirus)
with no kernel minifilter, no ML model, and no OS-specific ETW/fanotify sensors.

Currently **about halfway done** — on-demand static scanning works, and the phase 2
modules (quarantine, real-time watcher, history DB, reports, updater, parallel walker,
optional GUI) are intentionally left as stubs.

## Layout

```text
crates/sentinel_core/   Rust library compiled to cdylib for hashing, entropy, PE checks
sentinel/               Python CLI and scan engine (uses ctypes to call Rust, with fallback)
data/hashes.txt         Local SHA-256 / MD5 blocklist (Loki-style `hash;score;label`)
rules/                  Optional YARA rules
tests/                  Pytest unit tests for the working modules
```

## Status

Done (working):
- `crates/sentinel_core/src/hashing.rs` — streaming SHA-256, MD5, dual hash, Shannon entropy
- `crates/sentinel_core/src/pe_check.rs` — basic PE32/PE32+ header & packer-section check
- `crates/sentinel_core/src/lib.rs` — C-ABI exports (`version`, `sha256`, `dual_hash`, `entropy`, `check_pe`)
- `sentinel/native.py` — `ctypes` loader with pure-Python fallback
- `sentinel/hash_db.py` — text IOC hash loader
- `sentinel/scoring.py` — diminishing-returns risk score (`clean` / `notice` / `warning` / `alert`)
- `sentinel/yara_scan.py` — optional `yara-python` wrapper
- `sentinel/scanner.py` — recursive on-demand file/folder scanner
- `sentinel/cli.py` — `scan`, `info`, and `history` commands
- `sentinel/history.py` — store past scan runs in SQLite
- `sentinel/reporter.py` — JSON / HTML scan reports

Still to do (phase 2):
- `crates/sentinel_core/src/walker.rs` — finish `rayon` parallel scan + export callback to Python
- `sentinel/quarantine.py` — SQLite-tracked quarantine vault (move, restore, confirmed delete)
- `sentinel/watcher.py` — real-time folder monitoring with `watchdog`
- `sentinel/updater.py` — pull recent SHA-256 hashes from MalwareBazaar
- Simple Tkinter / PyQt / web UI (optional)

## Build & Run

Build the Rust core (optional — Python falls back automatically if you skip this):

```bash
cd crates/sentinel_core
cargo build --release
cargo test
```

Install Python deps:

```bash
pip install -r requirements.txt
```

Run:

```bash
python -m sentinel info
python -m sentinel scan ./samples
python -m sentinel scan ./samples --all --no-yara
python -m sentinel scan ./samples --json report.json --html report.html --save
python -m sentinel history
pytest
```

## Credits / Design Notes

The hash list format (`hash;score;label`) and diminishing-returns scoring formula
follow the approach used in [Loki](https://github.com/Neo23x0/Loki) and
[Loki-RS](https://github.com/Neo23x0/Loki-RS). The overall layout keeps things
small and direct like [Raspirus](https://github.com/Raspirus/raspirus).
