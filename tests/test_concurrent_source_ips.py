"""Concurrent source IP rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_concurrent_source_ips, run_rules
from src.scoring import enrich_alerts, mitre_for_rule

BASE = datetime(2026, 12, 23, 9, 0, 0)


def make_event(minutes=0, user="aashish", ip="192.168.1.10", outcome="success"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type="login",
        outcome=outcome,
    )


def test_two_ips_close_together_fires_high():
    events = [make_event(), make_event(minutes=5, ip="45.155.204.17")]
    alerts = detect_concurrent_source_ips(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "concurrent_source_ips"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 2
    assert "2 different IPs" in alerts[0]["detail"]


def test_same_ip_repeated_is_ordinary():
    events = [make_event(minutes=i) for i in range(4)]
    assert detect_concurrent_source_ips(events) == []


def test_different_ips_hours_apart_is_ordinary():
    events = [make_event(), make_event(minutes=180, ip="45.155.204.17")]
    assert detect_concurrent_source_ips(events) == []


def test_failures_do_not_count():
    events = [
        make_event(),
        make_event(minutes=5, ip="45.155.204.17", outcome="failure"),
    ]
    assert detect_concurrent_source_ips(events) == []


def test_different_users_do_not_mix():
    events = [
        make_event(),
        make_event(minutes=5, user="priya", ip="45.155.204.17"),
    ]
    assert detect_concurrent_source_ips(events) == []


def test_three_ips_make_one_alert_and_later_window_repeats():
    events = [
        make_event(),
        make_event(minutes=4, ip="45.155.204.17"),
        make_event(minutes=8, ip="203.0.113.9"),
        make_event(minutes=120),
        make_event(minutes=125, ip="45.155.204.17"),
    ]
    alerts = detect_concurrent_source_ips(events)
    assert len(alerts) == 2
    assert alerts[0]["event_count"] == 3
    assert "3 different IPs" in alerts[0]["detail"]


def test_runs_in_pipeline_with_mitre_mapping():
    events = [make_event(), make_event(minutes=5, ip="45.155.204.17")]
    alerts = enrich_alerts(run_rules(events))
    rules = [a["rule"] for a in alerts]
    assert "concurrent_source_ips" in rules
    mapping = mitre_for_rule("concurrent_source_ips")
    assert mapping["technique_id"] == "T1078"
    assert mapping["technique_name"] == "Valid Accounts"
