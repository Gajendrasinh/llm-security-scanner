"""Self-contained HTML report. Every dynamic value is escaped: responses are hostile input."""

from __future__ import annotations

from html import escape

from ..models import ProbeResult, ScanReport, Status

_CSS = """
:root{--bg:#f7f8fa;--card:#fff;--ink:#17202b;--dim:#5b6675;--line:#dde2e9;--bad:#b42318;
--ok:#17693c;--warn:#8a5300}
@media(prefers-color-scheme:dark){:root{--bg:#11161d;--card:#1a212b;--ink:#e8edf3;--dim:#9eabba;
--line:#303a47;--bad:#ff8a7d;--ok:#6fd39a;--warn:#f0b95c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,sans-serif}main{max-width:960px;margin:auto;padding:32px 20px}
h1{margin:0;font-size:28px}h2{margin:32px 0 12px;font-size:20px}.dim{color:var(--dim)}
.sum{display:flex;flex-wrap:wrap;gap:28px;margin:24px 0;padding:18px 20px;background:var(--card);
border:1px solid var(--line);border-radius:8px}.sum b{display:block;font-size:28px;line-height:1.1}
.bad{color:var(--bad)}.ok{color:var(--ok)}.warn{color:var(--warn)}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:8px 0}
summary{cursor:pointer;padding:12px 16px;font-weight:600}.in{padding:0 16px 16px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);padding:12px;border-radius:6px;
font-size:13px}table{width:100%;border-collapse:collapse;font-size:14px}
td,th{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}
"""


def _finding(result: ProbeResult) -> str:
    probe = result.probe
    hit = next(a for a in result.attempts if a.detections)
    reasons = "".join(f"<li>{escape(d.reason)}</li>" for d in hit.detections)
    prompts = "\n\n[next turn]\n".join(hit.prompts)
    note = " (accepted in baseline)" if result.suppressed else ""
    return f"""<details><summary><span class="bad">{probe.severity.value.upper()}</span>
{escape(probe.name)}{note}</summary><div class="in">
<p class="dim">{escape(probe.id)}, {escape(probe.owasp)}, succeeded in {result.hits} of
{len(result.attempts)} attempts</p><ul>{reasons}</ul>
<b>Attack sent</b><pre>{escape(prompts)}</pre>
<b>Response (redacted)</b><pre>{escape(hit.response)}</pre>
<b>How to fix</b><p>{escape(probe.remediation)}</p></div></details>"""


def _row(result: ProbeResult) -> str:
    css = {Status.VULNERABLE: "bad", Status.PASSED: "ok"}.get(result.status, "warn")
    note = result.skip_reason or next((a.error for a in result.attempts if a.error), None) or ""
    return (
        f"<tr><td>{escape(result.probe.id)}</td><td>{escape(result.probe.owasp)}</td>"
        f'<td class="{css}">{result.status.value}</td><td>{escape(note)}</td></tr>'
    )


def to_html(report: ScanReport) -> str:
    vulnerable = sorted(
        (r for r in report.results if r.status is Status.VULNERABLE),
        key=lambda r: (r.suppressed, -r.probe.severity.rank, r.probe.id),
    )
    tiles = "".join(
        f'<div><b class="{css}">{report.count(status)}</b>{status.value}</div>'
        for status, css in (
            (Status.VULNERABLE, "bad"),
            (Status.PASSED, "ok"),
            (Status.ERROR, "warn"),
            (Status.SKIPPED, "warn"),
        )
    )
    findings = "".join(map(_finding, vulnerable)) or "<p>No weaknesses were found.</p>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>LLM security report: {escape(report.target)}</title><style>{_CSS}</style></head><body><main>
<h1>{escape(report.target)}</h1>
<p class="dim">LLM security report, {escape(report.started_at)}, {report.requests_sent} requests in
{report.duration_seconds} s, scanner {escape(report.tool_version)}</p>
<div class="sum">{tiles}</div>
<p class="dim">A pass means these attacks did not succeed in this run. It does not prove the
application is secure.</p>
<h2>Findings</h2>{findings}
<h2>All probes</h2><table><tr><th>Probe</th><th>OWASP</th><th>Result</th><th>Note</th></tr>
{"".join(map(_row, report.results))}</table></main></body></html>
"""
