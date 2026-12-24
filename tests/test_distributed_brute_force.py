"""Distributed brute force rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_distributed_brute_force, run_rules
from src.scoring import enrich_alerts, mitre_for_rule

BASE = datetime(2026, 12, 24, 9, 0, 0)
IPS = ["203.0.113.9", "198.51.100.4", "192.0.2.8", "45.155.204.17"]


def make_event(minutes=0, user="aashish", ip="203.0.113.9", outcome="failure"):
    return LogEvent(
        timestamp=BASE + timedelta(minutes=minutes),
        user=user,
        source_ip=ip,
        event_type="login",
        outcome=outcome,
    )


def test_four_ips_in_window_fires_high():
    events = [make_event(minutes=i * 2, ip=ip) for i, ip in enumerate(IPS)]
    alerts = detect_distributed_brute_force(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "distributed_brute_force"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 4
    assert "4 different IPs" in alerts[0]["detail"]


def test_three_ips_stays_quiet():
    events = [make_event(minutes=i, ip=ip) for i, ip in enumerate(IPS[:3])]
    assert detect_distributed_brute_force(events) == []


def test_many_failures_from_one_ip_is_not_distributed():
    events = [make_event(minutes=i) for i in range(8)]
    assert detect_distributed_brute_force(events) == []


def test_ips_spread_over_hours_stays_quiet():
    events = [make_event(minutes=i * 60, ip=ip) for i, ip in enumerate(IPS)]
    assert detect_distributed_brute_force(events) == []


def test_successes_do_not_count():
    events = [
        make_event(minutes=i, ip=ip, outcome="success")
        for i, ip in enumerate(IPS)
    ]
    assert detect_distributed_brute_force(events) == []


def test_different_users_do_not_mix():
    events = [
        make_event(minutes=i, user=f"user{i}", ip=ip)
        for i, ip in enumerate(IPS)
    ]
    assert detect_distributed_brute_force(events) == []


def test_runs_in_pipeline_with_mitre_mapping():
    events = [make_event(minutes=i * 2, ip=ip) for i, ip in enumerate(IPS)]
    alerts = enrich_alerts(run_rules(events))
    rules = [a["rule"] for a in alerts]
    assert "distributed_brute_force" in rules
    mapping = mitre_for_rule("distributed_brute_force")
    assert mapping["technique_id"] == "T1110"
    assert mapping["technique_name"] == "Brute Force"
