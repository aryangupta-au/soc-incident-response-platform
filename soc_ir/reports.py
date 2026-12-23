"""Incident reports: machine-readable JSON and a printable HTML page.

IOCs are defanged in HTML so a shared report cannot be clicked through
to a malicious address by accident. All interpolated text is escaped.
"""
from __future__ import annotations

import html
import json

from .ioc import defang
from .models import iso, utcnow

_SEVERITY_COLOURS = {"critical": "#b42318", "high": "#dc6803",
                     "medium": "#b54708", "low": "#027a48"}


def json_report(detail: dict, organisation: str) -> dict:
    return {
        "report_type": "soc-incident-report",
        "organisation": organisation,
        "generated_at": iso(utcnow()),
        "data_notice": "Contains operational incident data. Sample/demo "
                       "records in this project are fictional and synthetic.",
        **detail,
    }


def json_report_text(detail: dict, organisation: str) -> str:
    return json.dumps(json_report(detail, organisation), indent=2) + "\n"


def _esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def html_report(detail: dict, organisation: str) -> str:
    incident = detail["incident"]
    sla = detail["sla"]
    colour = _SEVERITY_COLOURS.get(incident["severity"], "#344054")
    assets = ", ".join(_esc(a) for a in incident["affected_assets"]) or "—"
    tags = ", ".join(_esc(t) for t in incident["tags"]) or "—"

    ioc_rows = "".join(
        f"<tr><td>{_esc(i['type'])}</td><td><code>{_esc(defang(i['value']))}</code></td>"
        f"<td>{_esc(i['verdict'])}</td><td>{_esc(i['confidence'])}</td>"
        f"<td>{_esc(i['notes'])}</td></tr>"
        for i in detail["iocs"]) or '<tr><td colspan="5">No IOCs recorded.</td></tr>'

    timeline_rows = "".join(
        f"<tr><td>{_esc(e['at'])}</td><td>{_esc(e['actor'])}</td>"
        f"<td>{_esc(e['kind'])}</td><td>{_esc(e['message'])}</td></tr>"
        for e in detail["timeline"])

    run_sections = ""
    for run in detail["playbook_runs"]:
        steps = "".join(
            f"<li>{'☑' if s['done'] else '☐'} [{_esc(s['phase'])}] {_esc(s['title'])}"
            + (f" — {_esc(s['done_by'])}" if s.get("done_by") else "") + "</li>"
            for s in run["steps"])
        run_sections += (f"<h3>{_esc(run['playbook_id'])} "
                         f"({_esc(run['status'])}, {run['progress_percent']}%)</h3>"
                         f"<ul>{steps}</ul>")
    if not run_sections:
        run_sections = "<p>No playbook runs.</p>"

    return f"""<!DOCTYPE html>
<html lang="en-AU">
<head><meta charset="utf-8">
<title>{_esc(incident['id'])} — {_esc(incident['title'])}</title>
<style>
body{{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:2rem auto;
max-width:880px;padding:0 1rem;color:#101828;line-height:1.5}}
h1{{font-size:1.5rem}} table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #d0d5dd;padding:.45rem .6rem;text-align:left;vertical-align:top}}
th{{background:#f2f4f7}} .badge{{display:inline-block;color:#fff;border-radius:999px;
padding:.1rem .6rem;font-size:.85rem;background:{colour}}}
.meta{{color:#475467}} code{{word-break:break-all}}
@media print{{body{{margin:0}}}}
</style></head>
<body>
<p class="meta">{_esc(organisation)} · SOC incident report · generated {_esc(iso(utcnow()))}</p>
<h1>{_esc(incident['id'])}: {_esc(incident['title'])}</h1>
<p><span class="badge">{_esc(incident['priority'])} {_esc(incident['severity'])}</span>
<strong>Status:</strong> {_esc(incident['status'])} ·
<strong>Category:</strong> {_esc(incident['category'])} ·
<strong>Source:</strong> {_esc(incident['source'])}</p>
<p>{_esc(incident['description'])}</p>
<table>
<tr><th>Reporter</th><td>{_esc(incident['reporter'])}</td>
<th>Assignee</th><td>{_esc(incident['assignee'] or 'Unassigned')}</td></tr>
<tr><th>Created</th><td>{_esc(incident['created_at'])}</td>
<th>Acknowledged</th><td>{_esc(incident['acknowledged_at'] or '—')}</td></tr>
<tr><th>Resolved</th><td>{_esc(incident['resolved_at'] or '—')}</td>
<th>Closed</th><td>{_esc(incident['closed_at'] or '—')}</td></tr>
<tr><th>Affected assets</th><td colspan="3">{assets}</td></tr>
<tr><th>Tags</th><td colspan="3">{tags}</td></tr>
<tr><th>SLA</th><td colspan="3">acknowledge: {_esc(sla['acknowledge'])} ·
resolve: {_esc(sla['resolve'])} · overall: {_esc(sla['overall'])} ·
escalation level {_esc(sla['escalation_level'])}</td></tr>
</table>
<h2>Indicators of compromise (defanged)</h2>
<table><tr><th>Type</th><th>Value</th><th>Verdict</th><th>Confidence</th><th>Notes</th></tr>
{ioc_rows}</table>
<h2>Playbook checklists</h2>
{run_sections}
<h2>Timeline</h2>
<table><tr><th>Time (UTC)</th><th>Actor</th><th>Kind</th><th>Message</th></tr>
{timeline_rows}</table>
<p class="meta">IOCs are defanged for safe sharing. Sample/demo records in this
project are fictional and synthetic; documentation IP addresses follow RFC 5737.</p>
</body></html>
"""
