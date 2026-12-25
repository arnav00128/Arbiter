# phase 2 todo realtime folder watcher with watchdog
# 1 watch folders from config using observer
# 2 debounce half a sec so partial downloads settle
# 3 call scanner scan_file and warn on hits
# 4 skip quarantine folder or itll loop forever

from pathlib import Path

from sentinel.scanner import Scanner


def watch_folders(folders: list[str | Path], scanner: Scanner) -> None:
    raise NotImplementedError("TODO: implement watchdog observer loop")
