"""Credential stuffing rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_credential_stuffing, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(seconds=0, user="aashish", ip="203.0.113.9",
               outcome="failure", event_type="login"):
    return LogEvent(
        timestamp=BASE + timedelta(seconds=seconds),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def test_twenty_failures_in_five_minutes_fires():
    events = [make_event(seconds=i * 10, user=f"user{i % 4}")
              for i in range(20)]
    alerts = detect_credential_stuffing(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "credential_stuffing"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 20
    assert "20 failed logins against 4 different users" in alerts[0]["detail"]


def test_nineteen_failures_stays_quiet():
    events = [make_event(seconds=i * 10) for i in range(19)]
    assert detect_credential_stuffing(events) == []


def test_failures_spread_out_stays_quiet():
    events = [make_event(seconds=i * 30) for i in range(20)]
    assert detect_credential_stuffing(events) == []


def test_successes_do_not_count():
    events = [make_event(seconds=i * 10, outcome="success")
              for i in range(25)]
    assert detect_credential_stuffing(events) == []


def test_sudo_failures_do_not_count():
    events = [make_event(seconds=i * 10, event_type="sudo")
              for i in range(25)]
    assert detect_credential_stuffing(events) == []


def test_different_ips_stay_quiet():
    events = [make_event(seconds=i * 10, ip=f"203.0.113.{i + 1}")
              for i in range(20)]
    assert detect_credential_stuffing(events) == []


def test_second_burst_fires_separately():
    first = [make_event(seconds=i * 10) for i in range(20)]
    second = [make_event(seconds=3600 + i * 10) for i in range(20)]
    assert len(detect_credential_stuffing(first + second)) == 2


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = [make_event(seconds=i * 10, user=f"user{i % 3}")
              for i in range(20)]
    rules = [a["rule"] for a in run_rules(events)]
    assert "credential_stuffing" in rules
    mapping = mitre_for_rule("credential_stuffing")
    assert mapping["technique_id"] == "T1110.004"
