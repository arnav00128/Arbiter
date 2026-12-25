from dataclasses import dataclass
from pathlib import Path

try:
    import yara
except ImportError:
    yara = None


@dataclass
class YaraHit:
    rule: str
    severity: str
    description: str


class YaraScanner:
    def __init__(self, rules_dir: str | Path) -> None:
        self.rules_dir = Path(rules_dir)
        self.rules = None
        self.error: str | None = None
        self.rule_files: list[Path] = []
        self._compile()

    @property
    def available(self) -> bool:
        return self.rules is not None

    def _compile(self) -> None:
        if yara is None:
            self.error = "yara-python not installed"
            return
        if not self.rules_dir.is_dir():
            self.error = f"rules directory missing: {self.rules_dir}"
            return

        files = sorted(
            p for p in self.rules_dir.iterdir()
            if p.is_file() and p.suffix.lower() in (".yar", ".yara")
        )
        if not files:
            self.error = f"no .yar files found in {self.rules_dir}"
            return

        filepaths = {p.stem: str(p) for p in files}
        try:
            self.rules = yara.compile(filepaths=filepaths)
            self.rule_files = files
        except Exception as exc:
            self.error = f"failed to compile rules: {exc}"
            self.rules = None

    def scan_file(self, path: str | Path) -> list[YaraHit]:
        if self.rules is None:
            return []
        try:
            matches = self.rules.match(filepath=str(path), timeout=5)
        except Exception:
            return []

        hits = []
        for m in matches:
            meta = getattr(m, "meta", {}) or {}
            hits.append(
                YaraHit(
                    rule=m.rule,
                    severity=str(meta.get("severity", "medium")).lower(),
                    description=str(meta.get("description", "")),
                )
            )
        return hits
