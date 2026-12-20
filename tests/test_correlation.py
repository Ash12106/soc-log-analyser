"""Tests for incident correlation."""

from src.correlation import correlate_alerts
from src.scoring import enrich_alerts


def _alert(rule, user, ip, first, last=None, severity="high", event_count=1):
    return {
        "rule": rule,
        "severity": severity,
        "user": user,
        "source_ip": ip,
        "first_seen": first,
        "last_seen": last or first,
        "detail": "test alert",
        "event_count": event_count,
    }


def _enriched(alerts):
    enriched = enrich_alerts(alerts)
    for index, alert in enumerate(enriched, start=1):
        alert["id"] = index
    return enriched


def test_related_alerts_group_into_one_incident():
    alerts = _enriched(
        [
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T02:00:00", "2026-12-20T02:10:00"),
            _alert("off_hours_login", "ash", "203.0.113.5",
                   "2026-12-20T02:20:00"),
            _alert("repeated_sudo_failures", "ash", "203.0.113.5",
                   "2026-12-20T02:40:00"),
        ]
    )
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["alert_count"] == 3
    assert incident["user"] == "ash"
    assert incident["first_seen"] == "2026-12-20T02:00:00"
    assert incident["last_seen"] == "2026-12-20T02:40:00"
    assert set(incident["rules"]) == {
        "brute_force_login",
        "off_hours_login",
        "repeated_sudo_failures",
    }
    technique_ids = {t["technique_id"] for t in incident["mitre_techniques"]}
    assert technique_ids == {"T1110", "T1078", "T1548.003"}


def test_alerts_far_apart_stay_separate():
    alerts = _enriched(
        [
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T02:00:00"),
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T09:00:00"),
        ]
    )
    assert len(correlate_alerts(alerts)) == 2


def test_different_actors_do_not_group():
    alerts = _enriched(
        [
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T02:00:00"),
            _alert("brute_force_login", "priya", "203.0.113.5",
                   "2026-12-20T02:05:00"),
            _alert("brute_force_login", "ash", "198.51.100.9",
                   "2026-12-20T02:06:00"),
        ]
    )
    assert len(correlate_alerts(alerts)) == 3


def test_window_is_configurable():
    alerts = _enriched(
        [
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T02:00:00"),
            _alert("off_hours_login", "ash", "203.0.113.5",
                   "2026-12-20T03:30:00"),
        ]
    )
    assert len(correlate_alerts(alerts)) == 2
    assert len(correlate_alerts(alerts, window_minutes=120)) == 1


def test_incident_score_is_the_worst_alert():
    alerts = _enriched(
        [
            _alert("off_hours_login", "ash", "203.0.113.5",
                   "2026-12-20T02:00:00", severity="low"),
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T02:10:00", severity="critical"),
        ]
    )
    incident = correlate_alerts(alerts)[0]
    assert incident["score"] == max(a["score"] for a in alerts)
    assert incident["score_band"] == "critical"
    assert incident["alerts"][0]["rule"] == "brute_force_login"


def test_incidents_sorted_worst_first_with_ids():
    alerts = _enriched(
        [
            _alert("off_hours_login", "priya", "198.51.100.9",
                   "2026-12-20T02:00:00", severity="low"),
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T02:00:00", severity="critical"),
        ]
    )
    incidents = correlate_alerts(alerts)
    assert [i["id"] for i in incidents] == [1, 2]
    assert incidents[0]["user"] == "ash"
    assert incidents[0]["alert_ids"]


def test_alert_without_timestamp_is_kept_separate():
    alerts = _enriched(
        [
            _alert("brute_force_login", "ash", "203.0.113.5",
                   "2026-12-20T02:00:00"),
            _alert("ml_anomaly", "ash", "203.0.113.5", "not-a-time"),
        ]
    )
    incidents = correlate_alerts(alerts)
    assert len(incidents) == 2
    assert any(i["first_seen"] is None for i in incidents)


def test_empty_input_gives_no_incidents():
    assert correlate_alerts([]) == []
