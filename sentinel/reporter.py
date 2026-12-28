import html
import json
from dataclasses import asdict
from pathlib import Path

from sentinel.scanner import ScanResult


def write_json(result: ScanResult, out_path: str | Path) -> None:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(asdict(result), f, indent=2)


def write_html(result: ScanResult, out_path: str | Path) -> None:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    flagged = sum(1 for item in result.findings if item.level != "clean" or item.reasons)
    rows = []
    for item in result.findings:
        # escape paths and reasons so weird filenames cant inject html
        path_txt = html.escape(item.path, quote=True)
        level_txt = html.escape(item.level.upper(), quote=True)
        level_cls = html.escape(item.level.lower(), quote=True)
        reasons_txt = html.escape(", ".join(item.reasons) if item.reasons else "no hits", quote=True)
        sha_txt = html.escape(item.sha256, quote=True)
        rows.append(
            f"<tr class=\"lvl-{level_cls}\">"
            f"<td>{level_txt}</td>"
            f"<td>{item.score:.1f}</td>"
            f"<td class=\"mono\">{path_txt}</td>"
            f"<td>{reasons_txt}</td>"
            f"<td class=\"mono\">{sha_txt}</td>"
            f"</tr>"
        )

    body_rows = "\n".join(rows) if rows else '<tr><td colspan="5">No findings.</td></tr>'
    target_txt = html.escape(result.target, quote=True)

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Arbiter Scan Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 24px; color: #222; }}
  .summary {{ margin-bottom: 16px; color: #444; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
  th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; vertical-align: top; }}
  th {{ background: #f4f4f4; }}
  .mono {{ font-family: monospace; word-break: break-all; }}
  .lvl-alert {{ background: #fdeaea; }}
  .lvl-warning {{ background: #fff4e5; }}
  .lvl-notice {{ background: #eef6ff; }}
</style>
</head>
<body>
<h1>Arbiter Scan Report</h1>
<p class="summary">
  Target: <span class="mono">{target_txt}</span> |
  Scanned: {result.files_scanned} |
  Skipped: {result.skipped} |
  Flagged: {flagged} |
  Duration: {result.duration_sec:.3f}s
</p>
<table>
  <thead>
    <tr><th>Level</th><th>Score</th><th>Path</th><th>Reasons</th><th>SHA-256</th></tr>
  </thead>
  <tbody>
    {body_rows}
  </tbody>
</table>
</body>
</html>
"""
    out.write_text(doc, encoding="utf-8")
