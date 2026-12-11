"""Render the same normalized checks as JSON, text or a self-contained HTML report."""

from dataclasses import asdict
from html import escape
import json

HTML_START = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HTTP security header review</title>
<style>
body { max-width: 68rem; margin: 2rem auto; padding: 0 1rem; color: #172333;
       font: 1rem/1.5 system-ui, sans-serif; background: #fff }
table { border-collapse: collapse; width: 100%; overflow-wrap: anywhere }
th, td { border-bottom: 1px solid #d3dce7; text-align: left; padding: .65rem; vertical-align: top }
thead { background: #edf3f9 } td:nth-child(2) { font-weight: 600 }
</style></head><body><main><h1>HTTP security header review</h1>
"""


def render(checks, source, http_status, format_name):
    if format_name == "json":
        return json.dumps({"source": source, "http_status": http_status,
                           "checks": [asdict(check) for check in checks]}, indent=2)
    if format_name == "text":
        lines = []
        if http_status is not None:
            lines.append(f"HTTP {http_status}")
        for check in checks:
            lines.append(f"{check.status.upper():14} {check.name}: {check.observation}")
            if check.recommendation:
                lines.append(f"{'':16}{check.recommendation}")
        return "\n".join(lines)
    status = f"HTTP {http_status}" if http_status is not None else "Saved header section"
    rows = [HTML_START, f"<p>{escape(status)} · {escape(source)}</p>",
            "<table><thead><tr><th>Control</th><th>Status</th><th>Observation</th>"
            "<th>Remediation</th></tr></thead><tbody>"]
    for check in checks:
        cells = (check.name, check.status, check.observation, check.recommendation or "—")
        rows.append("<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in cells) + "</tr>")
    rows.extend(["</tbody></table>", "<p>Results apply to one response. Validate browser behavior "
                 "and deployment coverage separately.</p></main></body></html>"])
    return "\n".join(rows)
