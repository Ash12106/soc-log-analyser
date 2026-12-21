"""Password spraying rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_password_spraying, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 12, 21, 9, 0, 0)
ATTACKER_IP = "45.155.204.17"


def make_event(minutes=0, user="aashish", ip=ATTACKER_IP, outcome="failure"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type="login",
        outcome=outcome,
    )


def test_spraying_fires_across_many_users():
    events = [make_event(minutes=i, user=f"user{i}") for i in range(6)]
    alerts = detect_password_spraying(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "password_spraying"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["source_ip"] == ATTACKER_IP
    assert alerts[0]["event_count"] == 6
    assert "6 different users" in alerts[0]["detail"]


def test_spraying_ignores_single_user_brute_force():
    events = [make_event(minutes=i) for i in range(8)]
    assert detect_password_spraying(events) == []


def test_spraying_ignores_few_users():
    events = [make_event(minutes=i, user=f"user{i}") for i in range(4)]
    assert detect_password_spraying(events) == []


def test_spraying_ignores_spread_out_attempts():
    events = [make_event(minutes=i * 30, user=f"user{i}") for i in range(6)]
    assert detect_password_spraying(events) == []


def test_spraying_is_per_source_ip():
    events = [make_event(minutes=i, user=f"user{i}") for i in range(3)]
    events += [
        make_event(minutes=i, user=f"user{i + 3}", ip="192.168.1.10")
        for i in range(3)
    ]
    assert detect_password_spraying(events) == []


def test_spraying_ignores_successful_logins():
    events = [
        make_event(minutes=i, user=f"user{i}", outcome="success")
        for i in range(6)
    ]
    assert detect_password_spraying(events) == []


def test_spraying_runs_in_full_pipeline_with_mitre_mapping():
    events = [make_event(minutes=i, user=f"user{i}") for i in range(5)]
    rules_fired = {a["rule"] for a in run_rules(events)}
    assert "password_spraying" in rules_fired
    mapping = mitre_for_rule("password_spraying")
    assert mapping["technique_id"] == "T1110.003"
    assert mapping["technique_name"] == "Password Spraying"
