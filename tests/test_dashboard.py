"""Tests for the dashboard page."""

from fastapi.testclient import TestClient

from src.api import app
from src.dashboard import render_dashboard

client = TestClient(app)


def sample_alert(**overrides):
    alert = {
        "id": 1,
        "rule": "brute_force_login",
        "user": "admin",
        "source_ip": "45.155.204.17",
        "severity": "high",
        "event_count": 6,
        "first_seen": "2026-12-09T03:14:10",
        "score": 85,
        "score_band": "critical",
        "score_reasons": ["high severity base 80", "6 events in the alert, +5"],
        "mitre": {
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic_id": "TA0006",
            "tactic_name": "Credential Access",
        },
    }
    alert.update(overrides)
    return alert


def sample_summary(**overrides):
    summary = {
        "events_parsed": 6,
        "lines_skipped": 0,
        "alert_count": 1,
        "score_bands": {"critical": 1, "high": 0, "medium": 0, "low": 0},
        "by_technique": {"T1110 Brute Force": 1},
    }
    summary.update(overrides)
    return summary


def test_dashboard_shows_alert_with_score_and_technique():
    page = render_dashboard([sample_alert()], sample_summary())
    assert "brute_force_login" in page
    assert "45.155.204.17" in page
    assert "T1110 Brute Force" in page
    assert "high severity base 80" in page
    assert "critical" in page


def test_dashboard_shows_summary_counts():
    page = render_dashboard([sample_alert()], sample_summary())
    assert "Events parsed" in page
    assert "Alerts" in page


def test_dashboard_empty_state_when_no_alerts():
    summary = sample_summary(
        events_parsed=0,
        alert_count=0,
        score_bands={"critical": 0, "high": 0, "medium": 0, "low": 0},
        by_technique={},
    )
    page = render_dashboard([], summary)
    assert "No alerts yet" in page
    assert "POST /demo" in page


def test_dashboard_escapes_log_data():
    alert = sample_alert(user="<script>alert(1)</script>")
    page = render_dashboard([alert], sample_summary())
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_dashboard_marks_unmapped_alerts():
    alert = sample_alert(rule="ml_anomaly", mitre=None)
    page = render_dashboard([alert], sample_summary())
    assert "Unmapped" in page


def test_dashboard_route_serves_html():
    lines = [
        f"2026-12-09T03:14:{10 + i:02d} user=admin src=45.155.204.17 "
        "event=login outcome=failure"
        for i in range(6)
    ]
    client.post("/analyse", json={"lines": lines, "include_anomalies": False})
    response = client.get("/dashboard")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "brute_force_login" in response.text
    assert "T1110" in response.text
