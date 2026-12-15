"""Tests for alert scoring and MITRE ATT&CK mapping."""

from src.scoring import (
    enrich_alerts,
    mitre_for_rule,
    score_alert,
    score_band,
    summarise_by_technique,
)


def _alert(rule="brute_force_login", severity="high", user="ash",
           source_ip="203.0.113.9", event_count=1, **extra):
    alert = {
        "rule": rule,
        "severity": severity,
        "user": user,
        "source_ip": source_ip,
        "first_seen": "2026-12-15T02:00:00",
        "last_seen": "2026-12-15T02:04:00",
        "detail": "test alert",
        "event_count": event_count,
    }
    alert.update(extra)
    return alert


def test_brute_force_maps_to_t1110():
    mitre = mitre_for_rule("brute_force_login")
    assert mitre["technique_id"] == "T1110"
    assert mitre["tactic_name"] == "Credential Access"


def test_sudo_failures_map_to_privilege_escalation():
    mitre = mitre_for_rule("repeated_sudo_failures")
    assert mitre["technique_id"] == "T1548.003"
    assert mitre["tactic_id"] == "TA0004"


def test_ml_anomaly_is_unmapped():
    assert mitre_for_rule("ml_anomaly") is None
    assert mitre_for_rule("no_such_rule") is None


def test_score_bands():
    assert score_band(10) == "low"
    assert score_band(50) == "medium"
    assert score_band(70) == "high"
    assert score_band(90) == "critical"


def test_event_count_raises_score_but_is_capped():
    small, _ = score_alert(_alert(event_count=3))
    huge, _ = score_alert(_alert(event_count=500))
    assert small == 82
    assert huge == 90


def test_anomaly_score_adds_to_score():
    plain, _ = score_alert(_alert(rule="ml_anomaly", severity="medium"))
    odd, reasons = score_alert(
        _alert(rule="ml_anomaly", severity="medium", anomaly_score=0.9)
    )
    assert odd > plain
    assert any("anomaly score" in reason for reason in reasons)


def test_enrich_sorts_worst_first_and_corroborates():
    alerts = [
        _alert(rule="off_hours_login", severity="low"),
        _alert(rule="brute_force_login", severity="high", event_count=8),
        _alert(rule="new_source_ip", severity="medium", user="other",
               source_ip="198.51.100.4"),
    ]
    enriched = enrich_alerts(alerts)

    assert enriched[0]["rule"] == "brute_force_login"
    assert enriched[0]["score"] > enriched[-1]["score"]
    # brute force and off-hours share user and IP, so both get the bonus
    assert any("other rule" in r for r in enriched[0]["score_reasons"])
    assert enriched[0]["mitre"]["technique_id"] == "T1110"
    # input is left untouched
    assert "score" not in alerts[0]


def test_summarise_by_technique_counts_unmapped():
    alerts = enrich_alerts([
        _alert(rule="brute_force_login"),
        _alert(rule="off_hours_login", severity="low"),
        _alert(rule="ml_anomaly", severity="medium", anomaly_score=0.8),
    ])
    summary = summarise_by_technique(alerts)
    assert summary["T1110 Brute Force"] == 1
    assert summary["T1078 Valid Accounts"] == 1
    assert summary["Unmapped"] == 1
