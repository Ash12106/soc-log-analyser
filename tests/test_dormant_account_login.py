"""Dormant account login rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_dormant_account_login, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(days=0, user="aashish", ip="203.0.113.9", outcome="success",
               event_type="login"):
    return LogEvent(
        timestamp=BASE + timedelta(days=days),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_login_after_long_gap_fires():
    events = [make_event(days=0), make_event(days=45)]
    alerts = detect_dormant_account_login(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "dormant_account_login"
    assert alerts[0]["severity"] == "medium"
    assert "45 days" in alerts[0]["detail"]


def test_exactly_thirty_days_fires():
    events = [make_event(days=0), make_event(days=30)]
    assert len(detect_dormant_account_login(events)) == 1


def test_short_gap_stays_quiet():
    events = [make_event(days=0), make_event(days=7)]
    assert detect_dormant_account_login(events) == []


def test_first_event_never_fires():
    assert detect_dormant_account_login([make_event(days=0)]) == []


def test_failed_login_after_gap_stays_quiet():
    events = [make_event(days=0), make_event(days=45, outcome="failure")]
    assert detect_dormant_account_login(events) == []


def test_other_users_activity_does_not_fill_the_gap():
    events = [
        make_event(days=0),
        make_event(days=20, user="priya"),
        make_event(days=45),
    ]
    assert len(detect_dormant_account_login(events)) == 1


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = [make_event(days=0), make_event(days=60)]
    rules = [a["rule"] for a in run_rules(events)]
    assert "dormant_account_login" in rules
    assert mitre_for_rule("dormant_account_login")["technique_id"] == "T1078"
