"""Low-and-slow password guessing rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_slow_brute_force, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(minutes=0, user="aashish", ip="203.0.113.9",
               outcome="failure", event_type="login"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_ten_failures_spread_over_an_hour_fires():
    events = [make_event(minutes=i * 7) for i in range(10)]
    alerts = detect_slow_brute_force(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "slow_brute_force"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 10
    assert "spread over 63 minutes" in alerts[0]["detail"]


def test_nine_failures_stays_quiet():
    events = [make_event(minutes=i * 7) for i in range(9)]
    assert detect_slow_brute_force(events) == []


def test_fast_burst_does_not_double_fire():
    events = [make_event(minutes=i) for i in range(12)]
    assert detect_slow_brute_force(events) == []


def test_failures_over_more_than_two_hours_stays_quiet():
    events = [make_event(minutes=i * 20) for i in range(10)]
    assert detect_slow_brute_force(events) == []


def test_successes_and_sudo_do_not_count():
    events = [make_event(minutes=i * 7, outcome="success") for i in range(10)]
    events += [make_event(minutes=i * 7, event_type="sudo") for i in range(10)]
    assert detect_slow_brute_force(events) == []


def test_different_users_or_ips_stay_quiet():
    events = [make_event(minutes=i * 7, user=f"user{i}") for i in range(10)]
    events += [make_event(minutes=i * 7, ip=f"203.0.113.{i + 1}")
               for i in range(10)]
    assert detect_slow_brute_force(events) == []


def test_second_campaign_fires_separately():
    first = [make_event(minutes=i * 7) for i in range(10)]
    second = [make_event(minutes=600 + i * 7) for i in range(10)]
    assert len(detect_slow_brute_force(first + second)) == 2


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = [make_event(minutes=i * 7) for i in range(10)]
    rules = [a["rule"] for a in run_rules(events)]
    assert "slow_brute_force" in rules
    mapping = mitre_for_rule("slow_brute_force")
    assert mapping["technique_id"] == "T1110.001"
