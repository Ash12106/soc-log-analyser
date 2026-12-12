"""Simulator and parser tests: generated logs parse cleanly and attacks are present."""

from src.parser import parse_line, parse_lines
from src.simulator import generate_dataset


def test_parse_valid_line():
    event = parse_line(
        "2026-12-08T09:00:00 user=aashish src=192.168.1.10 event=login outcome=success"
    )
    assert event is not None
    assert event.user == "aashish"
    assert event.outcome == "success"


def test_parse_malformed_line_returns_none():
    assert parse_line("this is not a log line") is None


def test_dataset_parses_and_contains_attacks():
    lines = generate_dataset(normal_count=100, seed=7)
    events = parse_lines(lines)
    assert len(events) == len(lines)
    failures = [e for e in events if e.outcome == "failure"]
    assert len(failures) >= 12
    sudo_events = [e for e in events if e.event_type == "sudo"]
    assert len(sudo_events) == 5
