"""Sudo success after failures rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_sudo_success_after_failures, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(minutes=0, user="aashish", ip="203.0.113.9",
               outcome="failure", event_type="sudo"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def failures(count=3, **kwargs):
    return [make_event(minutes=i, **kwargs) for i in range(count)]


def test_success_after_three_failures_fires():
    events = failures() + [make_event(minutes=5, outcome="success")]
    alerts = detect_sudo_success_after_failures(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "sudo_success_after_failures"
    assert alerts[0]["severity"] == "critical"
    assert "3 failed" in alerts[0]["detail"]


def test_two_failures_stay_quiet():
    events = failures(2) + [make_event(minutes=5, outcome="success")]
    assert detect_sudo_success_after_failures(events) == []


def test_failures_without_success_stay_quiet():
    assert detect_sudo_success_after_failures(failures(5)) == []


def test_old_failures_outside_window_stay_quiet():
    events = failures() + [make_event(minutes=45, outcome="success")]
    assert detect_sudo_success_after_failures(events) == []


def test_other_user_or_ip_does_not_count():
    events = failures() + [
        make_event(minutes=5, user="priya", outcome="success"),
        make_event(minutes=6, ip="198.51.100.4", outcome="success"),
    ]
    assert detect_sudo_success_after_failures(events) == []


def test_second_success_does_not_repeat_alert():
    events = failures() + [
        make_event(minutes=5, outcome="success"),
        make_event(minutes=6, outcome="success"),
    ]
    assert len(detect_sudo_success_after_failures(events)) == 1


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = failures() + [make_event(minutes=5, outcome="success")]
    rules = [a["rule"] for a in run_rules(events)]
    assert "sudo_success_after_failures" in rules
    mapping = mitre_for_rule("sudo_success_after_failures")
    assert mapping["technique_id"] == "T1548.003"
