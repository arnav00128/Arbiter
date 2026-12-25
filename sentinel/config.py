from pathlib import Path

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent

DEFAULTS = {
    "paths": {
        "hashes_file": "data/hashes.txt",
        "rules_dir": "rules",
        "quarantine_dir": "data/quarantine",
        "history_db": "data/history.db",
    },
    "limits": {
        "max_file_size_mb": 50,
        "pe_read_bytes": 262144,
    },
    "thresholds": {
        "entropy_high": 7.4,
        "notice": 40,
        "warning": 60,
        "alert": 80,
    },
    "ignore_dirs": [
        ".git",
        "__pycache__",
        "node_modules",
        "$recycle.bin",
        "system volume information",
        "recovery",
    ],
    "watch_folders": [],
}


def load_config(path: str | Path | None = None) -> dict:
    cfg_path = Path(path) if path else ROOT_DIR / "config.yaml"
    cfg = {
        k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
        for k, v in DEFAULTS.items()
    }
    if not cfg_path.is_file():
        return cfg

    with open(cfg_path, "r", encoding="utf-8") as f:
        loaded = yaml.safe_load(f) or {}

    for key, val in loaded.items():
        if isinstance(val, dict) and isinstance(cfg.get(key), dict):
            cfg[key].update(val)
        else:
            cfg[key] = val
    return cfg


def resolve_path(value: str | Path, base_dir: Path | None = None) -> Path:
    p = Path(value).expanduser()
    if p.is_absolute():
        return p
    return (base_dir or ROOT_DIR) / p
