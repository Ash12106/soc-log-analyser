"""Rule engine tests, including against the simulator's injected attacks."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.parser import parse_lines
from src.rules import (
    detect_brute_force,
    detect_new_source_ip,
    detect_off_hours_login,
    detect_sudo_failures,
    run_rules,
)
from src.simulator import generate_dataset

BASE = datetime(2026, 12, 8, 9, 0, 0)


def make_event(minutes=0, user="aashish", ip="192.168.1.10",
               event_type="login", outcome="failure"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_brute_force_fires_on_burst():
    events = [make_event(minutes=i) for i in range(6)]
    alerts = detect_brute_force(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "brute_force_login"
    assert alerts[0]["event_count"] == 6


def test_brute_force_ignores_spread_out_failures():
    events = [make_event(minutes=i * 30) for i in range(6)]
    assert detect_brute_force(events) == []


def test_sudo_failures_fire_at_threshold():
    events = [make_event(minutes=i, event_type="sudo") for i in range(3)]
    alerts = detect_sudo_failures(events)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "medium"


def test_off_hours_login():
    night = make_event(outcome="success")
    night.timestamp = night.timestamp.replace(hour=3)
    day = make_event(outcome="success")
    alerts = detect_off_hours_login([night, day])
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "off_hours_login"


def test_new_source_ip():
    events = [
        make_event(minutes=0, outcome="success"),
        make_event(minutes=60, outcome="success"),
        make_event(minutes=120, ip="45.155.204.17", outcome="success"),
    ]
    alerts = detect_new_source_ip(events)
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "45.155.204.17"


def test_rules_catch_simulated_attacks():
    events = parse_lines(generate_dataset(normal_count=100, seed=7))
    alerts = run_rules(events)
    rules_fired = {a["rule"] for a in alerts}
    assert "brute_force_login" in rules_fired
    assert "repeated_sudo_failures" in rules_fired
    assert "off_hours_login" in rules_fired
