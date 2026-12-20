"""Incident correlation for scored alerts.

One attack usually trips several rules. A brute-force burst, an
off-hours login and repeated sudo failures from the same user and IP
are one incident, not three separate tickets. This layer groups
alerts that share a user and source IP and sit close together in
time, so an analyst works incidents worst first instead of reading
the same actor three times.
"""

from datetime import datetime, timedelta

from src.scoring import score_band

DEFAULT_WINDOW_MINUTES = 60


def _parse_time(value):
    """Parse an ISO timestamp, returning None when it cannot be read."""
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _alert_span(alert):
    """First and last seen times for an alert, either may be None."""
    first = _parse_time(alert.get("first_seen"))
    last = _parse_time(alert.get("last_seen")) or first
    return first, last


def correlate_alerts(alerts, window_minutes=DEFAULT_WINDOW_MINUTES):
    """Group enriched alerts into incidents.

    Alerts group together when they share a user and source IP and
    the gap between one alert ending and the next starting is within
    window_minutes. Alerts with no readable timestamp stay in their
    own incident rather than being dropped or guessed into a group.

    Returns incidents worst first. Each incident carries its alerts,
    the highest alert score, the rules and MITRE techniques involved,
    and the time span covered.
    """
    window = timedelta(minutes=window_minutes)

    by_actor = {}
    for alert in alerts:
        actor = (alert.get("user"), alert.get("source_ip"))
        by_actor.setdefault(actor, []).append(alert)

    incidents = []
    for (user, source_ip), actor_alerts in by_actor.items():
        timed = []
        untimed = []
        for alert in actor_alerts:
            first, _ = _alert_span(alert)
            if first is None:
                untimed.append(alert)
            else:
                timed.append(alert)
        timed.sort(key=lambda a: _alert_span(a)[0])

        groups = []
        current = []
        current_end = None
        for alert in timed:
            first, last = _alert_span(alert)
            if current and first - current_end > window:
                groups.append(current)
                current = []
                current_end = None
            current.append(alert)
            if current_end is None or last > current_end:
                current_end = last
        if current:
            groups.append(current)
        groups.extend([alert] for alert in untimed)

        for group in groups:
            incidents.append(_build_incident(user, source_ip, group))

    incidents.sort(
        key=lambda i: (-i["score"], i["first_seen"] or "", str(i["user"]))
    )
    for index, incident in enumerate(incidents, start=1):
        incident["id"] = index
    return incidents


def _build_incident(user, source_ip, group):
    """Summarise one group of related alerts as an incident."""
    group = sorted(group, key=lambda a: -a.get("score", 0))
    score = max((a.get("score", 0) for a in group), default=0)

    starts = [s for s in (_alert_span(a)[0] for a in group) if s]
    ends = [e for e in (_alert_span(a)[1] for a in group) if e]

    techniques = []
    seen = set()
    for alert in group:
        mitre = alert.get("mitre")
        if mitre and mitre["technique_id"] not in seen:
            seen.add(mitre["technique_id"])
            techniques.append(
                {
                    "technique_id": mitre["technique_id"],
                    "technique_name": mitre["technique_name"],
                    "tactic_name": mitre["tactic_name"],
                }
            )

    return {
        "user": user,
        "source_ip": source_ip,
        "score": score,
        "score_band": score_band(score),
        "alert_count": len(group),
        "alert_ids": [a["id"] for a in group if "id" in a],
        "rules": sorted({a.get("rule") for a in group if a.get("rule")}),
        "mitre_techniques": techniques,
        "first_seen": min(starts).isoformat() if starts else None,
        "last_seen": max(ends).isoformat() if ends else None,
        "alerts": group,
    }
