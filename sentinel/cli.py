import argparse
from pathlib import Path

from sentinel import __version__, native
from sentinel.config import load_config, resolve_path
from sentinel.hash_db import HashDB
from sentinel.history import recent_scans, save_scan
from sentinel.reporter import write_html, write_json
from sentinel.scanner import Scanner
from sentinel.yara_scan import YaraScanner


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sentinel",
        description="Lightweight Rust + Python antivirus scanner (in progress)",
    )
    p.add_argument("--config", help="Path to config.yaml")
    p.add_argument("--version", action="version", version=f"sentinel {__version__}")

    sub = p.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("path", help="Target file or folder")
    scan.add_argument("--no-yara", action="store_true", help="Skip YARA rule matching")
    scan.add_argument("--all", action="store_true", help="Print clean files too")
    scan.add_argument("--json", metavar="FILE", help="Write scan report as JSON")
    scan.add_argument("--html", metavar="FILE", help="Write scan report as HTML")
    scan.add_argument("--save", action="store_true", help="Save scan to history DB")

    sub.add_parser("info", help="Show backend status (native lib, hash db, yara)")

    history = sub.add_parser("history", help="View past scans from SQLite")
    history.add_argument("--limit", type=int, default=20, help="Max scans to show")

    # phase 2 stubs so cli layout is already there
    watch = sub.add_parser("watch", help="Real-time folder watch (TODO)")
    watch.add_argument("path", nargs="?", help="Folder to watch")
    sub.add_parser("quarantine", help="List/restore quarantined files (TODO)")
    sub.add_parser("update", help="Download updated hash signatures (TODO)")
    return p


def _prepare_config(config_path: str | None) -> dict:
    cfg = load_config(config_path)
    paths = cfg.get("paths", {})
    for key in ("hashes_file", "rules_dir", "quarantine_dir", "history_db"):
        if key in paths:
            paths[key] = str(resolve_path(paths[key]))
    return cfg


def cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"error: path not found: {target}")
        return 1

    cfg = _prepare_config(args.config)
    scanner = Scanner(cfg, use_yara=not args.no_yara)

    backend = f"rust ({native.native_version()})" if native.using_native() else "python fallback"
    print(f"backend: {backend} | hashes: {len(scanner.hash_db)} | yara: {'on' if scanner.yara else 'off'}")
    if not args.no_yara and scanner.yara is None:
        print(f"note: {getattr(scanner, 'yara_note', 'yara unavailable')}")

    result = scanner.scan(target, include_clean=args.all)
    flagged = [f for f in result.findings if f.level != "clean" or f.reasons]

    for item in result.findings:
        tag = item.level.upper()
        detail = ", ".join(item.reasons) if item.reasons else "no hits"
        print(f"[{tag:7}] ({item.score:5.1f}) {item.path} :: {detail}")

    print(
        f"\nscanned {result.files_scanned} file(s) in {result.duration_sec:.3f}s "
        f"({result.skipped} skipped, {len(flagged)} flagged)"
    )

    if args.json:
        write_json(result, args.json)
        print(f"saved json report: {args.json}")
    if args.html:
        write_html(result, args.html)
        print(f"saved html report: {args.html}")
    if args.save:
        db_path = cfg["paths"]["history_db"]
        scan_id = save_scan(db_path, result)
        print(f"saved scan #{scan_id} to history: {db_path}")
    return 0


def cmd_history(args: argparse.Namespace) -> int:
    cfg = _prepare_config(args.config)
    rows = recent_scans(cfg["paths"]["history_db"], limit=args.limit)
    if not rows:
        print("no scan history yet")
        return 0

    for row in rows:
        print(
            f"#{row['id']}  {row['ran_at']}  {row['target']}  "
            f"scanned={row['files_scanned']} skipped={row['skipped']} "
            f"flagged={row['flagged']} ({row['duration_sec']:.3f}s)"
        )
    return 0


def cmd_info(args: argparse.Namespace) -> int:
    cfg = _prepare_config(args.config)
    db = HashDB()
    db.load_file(cfg["paths"]["hashes_file"])
    ys = YaraScanner(cfg["paths"]["rules_dir"])

    print(f"sentinel {__version__}")
    if native.using_native():
        print(f"native core : loaded (v{native.native_version()})")
    else:
        print("native core : not built (using python fallback)")
    print(f"hash db     : {len(db)} entries ({cfg['paths']['hashes_file']})")
    if ys.available:
        print(f"yara        : ready ({len(ys.rule_files)} rule file(s))")
    else:
        print(f"yara        : disabled ({ys.error})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "info":
        return cmd_info(args)
    if args.command == "history":
        return cmd_history(args)

    todo_map = {
        "watch": "sentinel/watcher.py",
        "quarantine": "sentinel/quarantine.py",
        "update": "sentinel/updater.py",
    }
    target_mod = todo_map[args.command]
    print(f"'{args.command}' is not implemented yet — see {target_mod}")
    return 2
