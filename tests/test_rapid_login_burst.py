"""Rapid login burst rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_rapid_login_burst, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(seconds=0, user="aashish", ip="203.0.113.9",
               outcome="success", event_type="login"):
    return LogEvent(
        timestamp=BASE + timedelta(seconds=seconds),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_eight_successes_in_five_minutes_fires():
    events = [make_event(seconds=i * 30) for i in range(8)]
    alerts = detect_rapid_login_burst(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "rapid_login_burst"
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["event_count"] == 8
    assert "8 successful logins" in alerts[0]["detail"]


def test_seven_successes_stays_quiet():
    events = [make_event(seconds=i * 30) for i in range(7)]
    assert detect_rapid_login_burst(events) == []


def test_successes_spread_out_stays_quiet():
    events = [make_event(seconds=i * 120) for i in range(8)]
    assert detect_rapid_login_burst(events) == []


def test_failures_do_not_count():
    events = [make_event(seconds=i * 10, outcome="failure") for i in range(10)]
    assert detect_rapid_login_burst(events) == []


def test_different_users_stay_quiet():
    events = [
        make_event(seconds=i * 10, user=f"user{i}") for i in range(8)
    ]
    assert detect_rapid_login_burst(events) == []


def test_different_ips_stay_quiet():
    events = [
        make_event(seconds=i * 10, ip=f"203.0.113.{i + 1}") for i in range(8)
    ]
    assert detect_rapid_login_burst(events) == []


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = [make_event(seconds=i * 30) for i in range(8)]
    rules = [a["rule"] for a in run_rules(events)]
    assert "rapid_login_burst" in rules
    mapping = mitre_for_rule("rapid_login_burst")
    assert mapping["technique_id"] == "T1078"
