"""Success after failures rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_success_after_failures, run_rules
from src.scoring import enrich_alerts, mitre_for_rule

BASE = datetime(2026, 12, 22, 9, 0, 0)
ATTACKER_IP = "45.155.204.17"


def make_event(minutes=0, user="aashish", ip=ATTACKER_IP, outcome="failure"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type="login",
        outcome=outcome,
    )


def burst(count=6, **kwargs):
    return [make_event(minutes=i, **kwargs) for i in range(count)]


def test_success_after_burst_fires_critical():
    events = burst() + [make_event(minutes=7, outcome="success")]
    alerts = detect_success_after_failures(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "success_after_failures"
    assert alerts[0]["severity"] == "critical"
    assert alerts[0]["event_count"] == 7
    assert "after 6 failed logins" in alerts[0]["detail"]


def test_failures_without_success_do_not_fire():
    assert detect_success_after_failures(burst(10)) == []


def test_few_failures_then_success_is_ordinary():
    events = burst(3) + [make_event(minutes=4, outcome="success")]
    assert detect_success_after_failures(events) == []


def test_old_failures_outside_window_do_not_count():
    events = burst() + [make_event(minutes=45, outcome="success")]
    assert detect_success_after_failures(events) == []


def test_success_must_match_user_and_ip():
    events = burst()
    events.append(make_event(minutes=7, user="priya", outcome="success"))
    events.append(
        make_event(minutes=8, ip="192.168.1.10", outcome="success")
    )
    assert detect_success_after_failures(events) == []


def test_second_success_does_not_repeat_alert():
    events = burst()
    events.append(make_event(minutes=7, outcome="success"))
    events.append(make_event(minutes=9, outcome="success"))
    assert len(detect_success_after_failures(events)) == 1


def test_runs_in_pipeline_with_mitre_mapping_and_top_score():
    events = burst() + [make_event(minutes=7, outcome="success")]
    alerts = enrich_alerts(run_rules(events))
    assert alerts[0]["rule"] == "success_after_failures"
    assert alerts[0]["score"] >= 95
    mapping = mitre_for_rule("success_after_failures")
    assert mapping["technique_id"] == "T1078"
    assert mapping["technique_name"] == "Valid Accounts"
