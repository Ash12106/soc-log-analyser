"""Tests for report export and the /report endpoint."""

import csv
import io
import json

from fastapi.testclient import TestClient

from src.api import app
from src.report import export_csv, export_json, export_markdown

client = TestClient(app)

ALERTS = [
    {
        "id": 2,
        "rule": "off_hours_login",
        "severity": "medium",
        "user": "priya",
        "source_ip": "10.0.0.5",
        "first_seen": "2026-12-09T02:00:00",
        "last_seen": "2026-12-09T02:00:00",
        "detail": "login at 02:00",
        "event_count": 1,
        "score": 55,
        "score_band": "medium",
        "score_reasons": ["medium severity base 55"],
        "mitre": {
            "technique_id": "T1078",
            "technique_name": "Valid Accounts",
            "tactic_id": "TA0001",
            "tactic_name": "Initial Access",
        },
    },
    {
        "id": 1,
        "rule": "brute_force_login",
        "severity": "high",
        "user": "admin",
        "source_ip": "45.155.204.17",
        "first_seen": "2026-12-09T03:14:10",
        "last_seen": "2026-12-09T03:14:15",
        "detail": "6 failed logins for admin",
        "event_count": 6,
        "score": 85,
        "score_band": "critical",
        "score_reasons": ["high severity base 80", "6 events in the alert, +5"],
        "mitre": {
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic_id": "TA0006",
            "tactic_name": "Credential Access",
        },
    },
]

SUMMARY = {
    "events_parsed": 7,
    "lines_skipped": 1,
    "alert_count": 2,
    "score_bands": {"critical": 1, "high": 0, "medium": 1, "low": 0},
    "by_technique": {"T1110 Brute Force": 1, "T1078 Valid Accounts": 1},
}


def test_json_export_has_summary_and_alerts_worst_first():
    body = json.loads(export_json(ALERTS, SUMMARY))
    assert body["summary"] == SUMMARY
    assert [a["score"] for a in body["alerts"]] == [85, 55]


def test_csv_export_header_rows_and_technique():
    rows = list(csv.DictReader(io.StringIO(export_csv(ALERTS))))
    assert len(rows) == 2
    assert rows[0]["rule"] == "brute_force_login"
    assert rows[0]["mitre_technique"] == "T1110 Brute Force"
    assert "high severity base 80" in rows[0]["score_reasons"]


def test_csv_export_with_no_alerts_is_header_only():
    rows = list(csv.reader(io.StringIO(export_csv([]))))
    assert len(rows) == 1
    assert rows[0][0] == "id"


def test_markdown_export_counts_and_worst_first():
    text = export_markdown(ALERTS, SUMMARY)
    assert "Events parsed: 7" in text
    assert "critical 1" in text
    assert "T1110 Brute Force (1)" in text
    assert text.index("brute_force_login") < text.index("off_hours_login")


def test_markdown_export_escapes_pipes_in_log_data():
    alerts = [dict(ALERTS[0], detail="odd | detail\nsecond line")]
    text = export_markdown(alerts, SUMMARY)
    assert "odd \\| detail second line" in text


def test_markdown_export_with_no_alerts():
    text = export_markdown([], dict(SUMMARY, alert_count=0))
    assert "No alerts in this analysis." in text


def brute_force_lines(count=6):
    return [
        f"2026-12-09T03:14:{10 + i:02d} user=admin src=45.155.204.17 "
        "event=login outcome=failure"
        for i in range(count)
    ]


def test_report_endpoint_formats_and_download_names():
    client.post(
        "/analyse",
        json={"lines": brute_force_lines(), "include_anomalies": False},
    )

    as_json = client.get("/report", params={"format": "json"})
    assert as_json.status_code == 200
    assert "soc-report.json" in as_json.headers["content-disposition"]
    assert json.loads(as_json.text)["summary"]["alert_count"] >= 1

    as_csv = client.get("/report", params={"format": "csv"})
    assert as_csv.status_code == 200
    assert "text/csv" in as_csv.headers["content-type"]
    assert "brute_force_login" in as_csv.text

    as_md = client.get("/report", params={"format": "markdown"})
    assert as_md.status_code == 200
    assert as_md.text.startswith("# SOC log analysis report")
    assert "T1110" in as_md.text


def test_report_endpoint_rejects_unknown_format():
    response = client.get("/report", params={"format": "pdf"})
    assert response.status_code == 422
