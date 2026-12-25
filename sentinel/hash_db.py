from dataclasses import dataclass
from pathlib import Path

_HEX = frozenset("0123456789abcdef")


@dataclass
class HashMatch:
    algo: str
    digest: str
    score: int
    label: str


class HashDB:
    def __init__(self) -> None:
        self.sha256: dict[str, tuple[int, str]] = {}
        self.md5: dict[str, tuple[int, str]] = {}

    def __len__(self) -> int:
        return len(self.sha256) + len(self.md5)

    def load_file(self, path: str | Path) -> int:
        p = Path(path)
        if not p.is_file():
            return 0

        loaded = 0
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                entry = _parse_line(raw)
                if entry is None:
                    continue
                digest, score, label = entry
                if len(digest) == 64:
                    self.sha256[digest] = (score, label)
                    loaded += 1
                elif len(digest) == 32:
                    self.md5[digest] = (score, label)
                    loaded += 1
        return loaded

    def lookup(self, sha256: str = "", md5: str = "") -> HashMatch | None:
        if sha256:
            s = sha256.lower()
            if s in self.sha256:
                score, label = self.sha256[s]
                return HashMatch(algo="sha256", digest=s, score=score, label=label)
        if md5:
            m = md5.lower()
            if m in self.md5:
                score, label = self.md5[m]
                return HashMatch(algo="md5", digest=m, score=score, label=label)
        return None


def _parse_line(line: str) -> tuple[str, int, str] | None:
    text = line.strip()
    if not text or text.startswith("#"):
        return None

    parts = [part.strip() for part in text.split(";")]
    digest = parts[0].lower()
    if len(digest) not in (32, 64) or not all(ch in _HEX for ch in digest):
        return None

    if len(parts) >= 3:
        try:
            score = int(parts[1])
        except ValueError:
            score = 90
        label = ";".join(parts[2:]).strip() or "known-bad-hash"
    elif len(parts) == 2:
        score = 90
        label = parts[1] or "known-bad-hash"
    else:
        score = 90
        label = "known-bad-hash"

    return digest, score, label
