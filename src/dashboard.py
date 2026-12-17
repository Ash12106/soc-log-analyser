"""Server-rendered dashboard for reviewing scored alerts.

The dashboard is plain HTML with inline styles, served by the FastAPI
backend at GET /dashboard. It shows the latest analysis: how many
events were parsed, the score bands, the MITRE ATT&CK techniques seen,
and every alert worst first with the reasons behind its score.

All alert fields come from log data, so everything interpolated into
the page is HTML-escaped.
"""

from html import escape

BAND_ORDER = ["critical", "high", "medium", "low"]

BAND_COLOURS = {
    "critical": "#b91c1c",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
}

_PAGE_STYLE = """
body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 960px;
       padding: 0 1rem; color: #111827; background: #f9fafb; }
h1 { font-size: 1.5rem; margin-bottom: 0.25rem; }
.sub { color: #6b7280; margin-top: 0; }
.cards { display: flex; gap: 0.75rem; flex-wrap: wrap; margin: 1rem 0; }
.card { background: #fff; border: 1px solid #e5e7eb; border-radius: 0.5rem;
        padding: 0.75rem 1rem; min-width: 8rem; }
.card .value { font-size: 1.5rem; font-weight: 700; }
.card .label { color: #6b7280; font-size: 0.85rem; }
table { border-collapse: collapse; width: 100%; background: #fff; }
th, td { border: 1px solid #e5e7eb; padding: 0.5rem 0.75rem;
         text-align: left; vertical-align: top; font-size: 0.9rem; }
th { background: #f3f4f6; }
.band { color: #fff; border-radius: 0.25rem; padding: 0.1rem 0.45rem;
        font-size: 0.8rem; font-weight: 600; white-space: nowrap; }
.reasons { color: #4b5563; font-size: 0.85rem; }
.empty { background: #fff; border: 1px solid #e5e7eb; border-radius: 0.5rem;
         padding: 1.5rem; text-align: center; color: #6b7280; }
code { background: #f3f4f6; padding: 0.1rem 0.3rem; border-radius: 0.25rem; }
"""


def _band_badge(band):
    colour = BAND_COLOURS.get(band, "#6b7280")
    return (
        f'<span class="band" style="background:{colour}">'
        f"{escape(str(band))}</span>"
    )


def _summary_cards(summary):
    bands = summary.get("score_bands", {})
    cards = [
        ("Events parsed", summary.get("events_parsed", 0)),
        ("Lines skipped", summary.get("lines_skipped", 0)),
        ("Alerts", summary.get("alert_count", 0)),
    ]
    cards += [(band.capitalize(), bands.get(band, 0)) for band in BAND_ORDER]
    return "".join(
        f'<div class="card"><div class="value">{escape(str(value))}</div>'
        f'<div class="label">{escape(label)}</div></div>'
        for label, value in cards
    )


def _technique_rows(summary):
    by_technique = summary.get("by_technique", {})
    if not by_technique:
        return '<tr><td colspan="2">No techniques mapped yet.</td></tr>'
    return "".join(
        f"<tr><td>{escape(str(technique))}</td><td>{escape(str(count))}</td></tr>"
        for technique, count in by_technique.items()
    )


def _alert_rows(alerts):
    rows = []
    for alert in alerts:
        mitre = alert.get("mitre") or {}
        technique = mitre.get("technique_id", "Unmapped")
        if mitre.get("technique_name"):
            technique = f"{technique} {mitre['technique_name']}"
        reasons = "; ".join(alert.get("score_reasons", []))
        rows.append(
            "<tr>"
            f"<td>{escape(str(alert.get('score', '')))}</td>"
            f"<td>{_band_badge(alert.get('score_band', 'low'))}</td>"
            f"<td>{escape(str(alert.get('rule', '')))}</td>"
            f"<td>{escape(str(alert.get('user', '')))}</td>"
            f"<td>{escape(str(alert.get('source_ip', '')))}</td>"
            f"<td>{escape(str(technique))}</td>"
            f"<td>{escape(str(alert.get('first_seen', '')))}</td>"
            f'<td class="reasons">{escape(reasons)}</td>'
            "</tr>"
        )
    return "".join(rows)


def render_dashboard(alerts, summary):
    """Render the dashboard page for one analysis result.

    alerts are the enriched alerts from the scoring layer, already
    sorted worst first. summary is the counts dict the API serves at
    GET /summary.
    """
    if alerts:
        alerts_section = (
            "<table><thead><tr>"
            "<th>Score</th><th>Band</th><th>Rule</th><th>User</th>"
            "<th>Source IP</th><th>MITRE ATT&amp;CK</th><th>First seen</th>"
            "<th>Why this score</th>"
            f"</tr></thead><tbody>{_alert_rows(alerts)}</tbody></table>"
        )
    else:
        alerts_section = (
            '<div class="empty">No alerts yet. Post log lines to '
            "<code>POST /analyse</code> or run <code>POST /demo</code>, "
            "then reload this page.</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SOC Log Analyser</title>
<style>{_PAGE_STYLE}</style>
</head>
<body>
<h1>SOC Log Analyser</h1>
<p class="sub">Latest analysis, worst alerts first.</p>
<div class="cards">{_summary_cards(summary)}</div>
<h2>MITRE ATT&amp;CK techniques</h2>
<table><thead><tr><th>Technique</th><th>Alerts</th></tr></thead>
<tbody>{_technique_rows(summary)}</tbody></table>
<h2>Alerts</h2>
{alerts_section}
</body>
</html>
"""
