"""Sudo command burst rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_sudo_command_burst, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(seconds=0, user="aashish", ip="203.0.113.9",
               outcome="success", event_type="sudo"):
    return LogEvent(
        timestamp=BASE + timedelta(seconds=seconds),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_ten_successes_in_five_minutes_fires():
    events = [make_event(seconds=i * 20) for i in range(10)]
    alerts = detect_sudo_command_burst(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "sudo_command_burst"
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["event_count"] == 10
    assert "10 successful sudo commands" in alerts[0]["detail"]


def test_nine_successes_stays_quiet():
    events = [make_event(seconds=i * 20) for i in range(9)]
    assert detect_sudo_command_burst(events) == []


def test_successes_spread_out_stays_quiet():
    events = [make_event(seconds=i * 60) for i in range(10)]
    assert detect_sudo_command_burst(events) == []


def test_failures_do_not_count():
    events = [make_event(seconds=i * 10, outcome="failure") for i in range(12)]
    assert detect_sudo_command_burst(events) == []


def test_logins_do_not_count():
    events = [make_event(seconds=i * 10, event_type="login") for i in range(12)]
    assert detect_sudo_command_burst(events) == []


def test_different_users_stay_quiet():
    events = [
        make_event(seconds=i * 10, user=f"user{i}") for i in range(10)
    ]
    assert detect_sudo_command_burst(events) == []


def test_different_ips_stay_quiet():
    events = [
        make_event(seconds=i * 10, ip=f"203.0.113.{i + 1}") for i in range(10)
    ]
    assert detect_sudo_command_burst(events) == []


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = [make_event(seconds=i * 20) for i in range(10)]
    rules = [a["rule"] for a in run_rules(events)]
    assert "sudo_command_burst" in rules
    mapping = mitre_for_rule("sudo_command_burst")
    assert mapping["technique_id"] == "T1548.003"
