"""Direct root login rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_direct_root_login, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(minutes=0, user="root", ip="203.0.113.9",
               outcome="success", event_type="login"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_root_login_fires():
    alerts = detect_direct_root_login([make_event()])
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "direct_root_login"
    assert alerts[0]["severity"] == "critical"
    assert "1 successful direct root login" in alerts[0]["detail"]


def test_named_account_login_stays_quiet():
    assert detect_direct_root_login([make_event(user="aashish")]) == []


def test_failed_root_login_stays_quiet():
    assert detect_direct_root_login([make_event(outcome="failure")]) == []


def test_root_sudo_is_not_a_login():
    assert detect_direct_root_login([make_event(event_type="sudo")]) == []


def test_close_root_logins_group_into_one_alert():
    events = [make_event(minutes=m) for m in (0, 5, 12)]
    alerts = detect_direct_root_login(events)
    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 3
    assert "3 successful" in alerts[0]["detail"]


def test_root_logins_far_apart_alert_separately():
    events = [make_event(minutes=0), make_event(minutes=60)]
    assert len(detect_direct_root_login(events)) == 2


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    rules = [a["rule"] for a in run_rules([make_event()])]
    assert "direct_root_login" in rules
    mapping = mitre_for_rule("direct_root_login")
    assert mapping["technique_id"] == "T1078.003"
