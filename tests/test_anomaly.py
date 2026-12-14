"""Anomaly detection tests, including against the simulator's attacks."""

from src.anomaly import FEATURE_NAMES, AnomalyDetector, extract_features
from src.parser import parse_lines
from src.simulator import ATTACKER_IPS, generate_dataset


def load_events(normal_count=300, seed=7):
    return parse_lines(generate_dataset(normal_count=normal_count, seed=seed))


def test_feature_rows_match_events():
    events = load_events(normal_count=50)
    rows = extract_features(events)
    assert len(rows) == len(events)
    assert all(len(row) == len(FEATURE_NAMES) for row in rows)


def test_scores_are_between_zero_and_one():
    events = load_events()
    detector = AnomalyDetector().fit(events)
    scores = detector.score_events(events)
    assert len(scores) == len(events)
    assert all(0 < score <= 1 for score in scores)


def test_attack_events_score_higher_than_normal_traffic():
    events = load_events()
    detector = AnomalyDetector().fit(events)
    scores = detector.score_events(events)
    attack = [s for e, s in zip(events, scores) if e.source_ip in ATTACKER_IPS]
    normal = [s for e, s in zip(events, scores) if e.source_ip not in ATTACKER_IPS]
    assert attack and normal
    assert sum(attack) / len(attack) > sum(normal) / len(normal)


def test_detect_flags_attacker_ips():
    events = load_events()
    alerts = AnomalyDetector(contamination=0.05).detect(events)
    assert alerts
    assert all(a["rule"] == "ml_anomaly" for a in alerts)
    assert any(a["source_ip"] in ATTACKER_IPS for a in alerts)


def test_detect_is_deterministic():
    events = load_events()
    first = AnomalyDetector().detect(events)
    second = AnomalyDetector().detect(events)
    assert first == second


def test_detect_handles_tiny_input():
    events = load_events(normal_count=5)[:5]
    assert AnomalyDetector().detect(events) == []
    assert AnomalyDetector().detect([]) == []
