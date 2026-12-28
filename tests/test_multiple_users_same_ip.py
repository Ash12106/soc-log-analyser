"""Multiple users from one source IP rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_multiple_users_same_ip, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(minutes=0, user="aashish", ip="203.0.113.9",
               outcome="success", event_type="login"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_four_users_from_one_ip_fires():
    events = [
        make_event(minutes=i * 2, user=user)
        for i, user in enumerate(["asha", "ravi", "meena", "kiran"])
    ]
    alerts = detect_multiple_users_same_ip(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "multiple_users_same_ip"
    assert alerts[0]["severity"] == "medium"
    assert alerts[0]["source_ip"] == "203.0.113.9"
    assert "4 different users" in alerts[0]["detail"]


def test_three_users_stays_quiet():
    events = [
        make_event(minutes=i, user=user)
        for i, user in enumerate(["asha", "ravi", "meena"])
    ]
    assert detect_multiple_users_same_ip(events) == []


def test_same_user_repeated_stays_quiet():
    events = [make_event(minutes=i) for i in range(6)]
    assert detect_multiple_users_same_ip(events) == []


def test_users_spread_out_stays_quiet():
    events = [
        make_event(minutes=i * 20, user=user)
        for i, user in enumerate(["asha", "ravi", "meena", "kiran"])
    ]
    assert detect_multiple_users_same_ip(events) == []


def test_failed_logins_do_not_count():
    events = [
        make_event(minutes=i, user=user, outcome="failure")
        for i, user in enumerate(["asha", "ravi", "meena", "kiran"])
    ]
    assert detect_multiple_users_same_ip(events) == []


def test_different_ips_stay_quiet():
    events = [
        make_event(minutes=i, user=user, ip=f"203.0.113.{i + 1}")
        for i, user in enumerate(["asha", "ravi", "meena", "kiran"])
    ]
    assert detect_multiple_users_same_ip(events) == []


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = [
        make_event(minutes=i, user=user)
        for i, user in enumerate(["asha", "ravi", "meena", "kiran"])
    ]
    rules = [a["rule"] for a in run_rules(events)]
    assert "multiple_users_same_ip" in rules
    mapping = mitre_for_rule("multiple_users_same_ip")
    assert mapping["technique_id"] == "T1078"
