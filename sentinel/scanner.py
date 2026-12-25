import os
import time
from dataclasses import dataclass, field
from pathlib import Path

from sentinel import native, scoring
from sentinel.hash_db import HashDB
from sentinel.yara_scan import YaraScanner


@dataclass
class ScanFinding:
    path: str
    sha256: str
    md5: str
    size: int
    score: float
    level: str
    reasons: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    target: str
    files_scanned: int
    skipped: int
    duration_sec: float
    findings: list[ScanFinding] = field(default_factory=list)


def iter_files(target: Path, ignore_dirs: set[str], max_bytes: int):
    if target.is_file():
        yield target
        return
    if not target.is_dir():
        return

    for root, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = [d for d in dirs if d.lower() not in ignore_dirs]
        for fname in files:
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            try:
                if max_bytes > 0 and fpath.stat().st_size > max_bytes:
                    continue
            except OSError:
                continue
            yield fpath


class Scanner:
    def __init__(self, config: dict, use_yara: bool = True) -> None:
        self.config = config
        self.thresholds = config.get("thresholds", {})
        self.limits = config.get("limits", {})
        self.ignore_dirs = {d.lower() for d in config.get("ignore_dirs", [])}

        self.max_bytes = int(self.limits.get("max_file_size_mb", 50)) * 1024 * 1024
        self.pe_read_bytes = int(self.limits.get("pe_read_bytes", 262144))
        self.entropy_high = float(self.thresholds.get("entropy_high", 7.4))

        self.hash_db = HashDB()
        hashes_path = config.get("paths", {}).get("hashes_file", "data/hashes.txt")
        self.hash_db.load_file(hashes_path)

        self.yara = None
        if use_yara:
            rules_dir = config.get("paths", {}).get("rules_dir", "rules")
            ys = YaraScanner(rules_dir)
            if ys.available:
                self.yara = ys
            else:
                self.yara_note = ys.error

    def scan_file(self, path: Path) -> ScanFinding | None:
        digests = native.dual_hash(path)
        if digests is None:
            return None
        sha256, md5 = digests

        try:
            size = path.stat().st_size
        except OSError:
            return None

        scores: list[int] = []
        reasons: list[str] = []

        hit = self.hash_db.lookup(sha256=sha256, md5=md5)
        if hit is not None:
            scores.append(hit.score)
            reasons.append(f"hash:{hit.algo} ({hit.label})")

        if self.yara is not None:
            for yh in self.yara.scan_file(path):
                key = f"yara_{yh.severity}"
                w = scoring.DEFAULT_WEIGHTS.get(key, scoring.DEFAULT_WEIGHTS["yara_medium"])
                scores.append(w)
                reasons.append(f"yara:{yh.rule}")

        # quick pe header check on files starting with mz
        if size >= 64:
            try:
                with open(path, "rb") as f:
                    head = f.read(self.pe_read_bytes)
                pe = native.check_pe(head)
                if pe is not None:
                    if pe.packer_sections > 0:
                        scores.append(scoring.DEFAULT_WEIGHTS["pe_packer"])
                        reasons.append(f"pe:packer_sections={pe.packer_sections}")
                    if pe.max_section_entropy >= self.entropy_high:
                        scores.append(scoring.DEFAULT_WEIGHTS["high_entropy"])
                        reasons.append(f"pe:high_entropy={pe.max_section_entropy:.2f}")
            except OSError:
                pass

        total = scoring.combine_scores(scores)
        level = scoring.verdict(total, self.thresholds)

        return ScanFinding(
            path=str(path),
            sha256=sha256,
            md5=md5,
            size=size,
            score=total,
            level=level,
            reasons=reasons,
        )

    def scan(self, target: str | Path, include_clean: bool = False) -> ScanResult:
        t0 = time.perf_counter()
        target_path = Path(target)
        scanned = 0
        skipped = 0
        findings: list[ScanFinding] = []

        for fpath in iter_files(target_path, self.ignore_dirs, self.max_bytes):
            res = self.scan_file(fpath)
            if res is None:
                skipped += 1
                continue
            scanned += 1
            if include_clean or res.level != "clean" or res.reasons:
                findings.append(res)

        return ScanResult(
            target=str(target_path),
            files_scanned=scanned,
            skipped=skipped,
            duration_sec=round(time.perf_counter() - t0, 3),
            findings=findings,
        )
