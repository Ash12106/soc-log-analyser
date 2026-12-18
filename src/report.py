"""Report export for an analysis result.

An analyst needs to hand findings to someone else: a ticket, an incident
channel, a manager. This module renders the scored alerts as JSON for
other tools, CSV for a spreadsheet, or Markdown for a ticket or chat,
worst alerts first in every format.
"""

import csv
import io
import json

CSV_FIELDS = [
    "id",
    "score",
    "score_band",
    "rule",
    "severity",
    "user",
    "source_ip",
    "first_seen",
    "last_seen",
    "event_count",
    "mitre_technique",
    "detail",
    "score_reasons",
]


def _sorted(alerts):
    return sorted(alerts, key=lambda a: (-a.get("score", 0), a.get("first_seen", "")))


def _technique(alert):
    mitre = alert.get("mitre")
    if not mitre:
        return ""
    return f"{mitre['technique_id']} {mitre['technique_name']}"


def export_json(alerts, summary):
    """Full report as JSON text: summary plus every alert."""
    return json.dumps(
        {"summary": summary, "alerts": _sorted(alerts)},
        indent=2,
        sort_keys=True,
    ) + "\n"


def export_csv(alerts):
    """One row per alert, worst first, with a stable column order."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS)
    writer.writeheader()
    for alert in _sorted(alerts):
        writer.writerow(
            {
                "id": alert.get("id", ""),
                "score": alert.get("score", ""),
                "score_band": alert.get("score_band", ""),
                "rule": alert.get("rule", ""),
                "severity": alert.get("severity", ""),
                "user": alert.get("user", ""),
                "source_ip": alert.get("source_ip", ""),
                "first_seen": alert.get("first_seen", ""),
                "last_seen": alert.get("last_seen", ""),
                "event_count": alert.get("event_count", ""),
                "mitre_technique": _technique(alert),
                "detail": alert.get("detail", ""),
                "score_reasons": "; ".join(alert.get("score_reasons", [])),
            }
        )
    return buffer.getvalue()


def _cell(value):
    # A pipe or newline in log data would break the Markdown table.
    return str(value).replace("|", "\\|").replace("\n", " ")


def export_markdown(alerts, summary):
    """Readable report for a ticket: headline counts, then the alerts."""
    lines = [
        "# SOC log analysis report",
        "",
        f"- Events parsed: {summary.get('events_parsed', 0)}",
        f"- Lines skipped: {summary.get('lines_skipped', 0)}",
        f"- Alerts: {summary.get('alert_count', len(alerts))}",
    ]
    bands = summary.get("score_bands") or {}
    if bands:
        lines.append(
            "- Score bands: "
            + ", ".join(f"{band} {bands.get(band, 0)}" for band in
                        ("critical", "high", "medium", "low"))
        )
    by_technique = summary.get("by_technique") or {}
    if by_technique:
        lines.append(
            "- MITRE ATT&CK techniques: "
            + ", ".join(f"{name} ({count})" for name, count in by_technique.items())
        )

    if not alerts:
        lines += ["", "No alerts in this analysis."]
        return "\n".join(lines) + "\n"

    lines += [
        "",
        "| Score | Band | Rule | User | Source IP | MITRE ATT&CK | Detail |",
        "| ---: | --- | --- | --- | --- | --- | --- |",
    ]
    for alert in _sorted(alerts):
        lines.append(
            "| {score} | {band} | {rule} | {user} | {ip} | {mitre} | {detail} |".format(
                score=alert.get("score", ""),
                band=_cell(alert.get("score_band", "")),
                rule=_cell(alert.get("rule", "")),
                user=_cell(alert.get("user", "")),
                ip=_cell(alert.get("source_ip", "")),
                mitre=_cell(_technique(alert) or "Unmapped"),
                detail=_cell(alert.get("detail", "")),
            )
        )
    return "\n".join(lines) + "\n"
