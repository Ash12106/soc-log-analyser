"""First sudo use rule tests."""

from datetime import datetime, timedelta

from src.models import LogEvent
from src.rules import detect_first_sudo_use, run_rules
from src.scoring import mitre_for_rule

BASE = datetime(2026, 11, 1, 9, 0, 0)


def make_event(days=0, user="aashish", ip="203.0.113.9",
               outcome="success", event_type="login"):
    return LogEvent(
        timestamp=BASE + timedelta(days=days),
        user=user,
        source_ip=ip,
        event_type=event_type,
        outcome=outcome,
    )


def history(user="aashish"):
    return [make_event(days=d, user=user) for d in (0, 3, 6)]


def test_first_sudo_after_a_week_of_logins_fires():
    events = history() + [make_event(days=8, event_type="sudo")]
    alerts = detect_first_sudo_use(events)
    assert len(alerts) == 1
    assert alerts[0]["rule"] == "first_sudo_use"
    assert alerts[0]["severity"] == "medium"
    assert "after 3 successful logins over 8 days" in alerts[0]["detail"]


def test_too_few_logins_stays_quiet():
    events = [make_event(days=0), make_event(days=8, event_type="sudo")]
    assert detect_first_sudo_use(events) == []


def test_short_history_stays_quiet():
    events = history() + [make_event(days=6, event_type="sudo")]
    assert detect_first_sudo_use(events) == []


def test_second_sudo_does_not_fire_again():
    events = history() + [make_event(days=8, event_type="sudo"),
                          make_event(days=9, event_type="sudo")]
    assert len(detect_first_sudo_use(events)) == 1


def test_earlier_sudo_means_not_first():
    events = [make_event(days=0, event_type="sudo")] + history()
    events.append(make_event(days=8, event_type="sudo"))
    assert detect_first_sudo_use(events) == []


def test_failed_sudo_neither_fires_nor_blocks():
    events = history() + [make_event(days=7, event_type="sudo",
                                     outcome="failure"),
                          make_event(days=8, event_type="sudo")]
    assert len(detect_first_sudo_use(events)) == 1


def test_root_and_other_users_are_independent():
    events = history("root") + [make_event(days=8, user="root",
                                           event_type="sudo")]
    events += history("priya") + [make_event(days=8, user="priya",
                                             event_type="sudo")]
    alerts = detect_first_sudo_use(events)
    assert [a["user"] for a in alerts] == ["priya"]


def test_rule_runs_in_pipeline_and_maps_to_mitre():
    events = history() + [make_event(days=8, event_type="sudo")]
    rules = [a["rule"] for a in run_rules(events)]
    assert "first_sudo_use" in rules
    mapping = mitre_for_rule("first_sudo_use")
    assert mapping["technique_id"] == "T1548.003"
