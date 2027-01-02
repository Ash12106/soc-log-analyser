"""Alert scoring and MITRE ATT&CK mapping.

The rule engine and the anomaly detector both produce alerts in the same
shape. This layer puts a single 0 to 100 score on each alert so an analyst
can work the worst ones first, and maps each alert to the MITRE ATT&CK
technique it matches.

The score is deliberately simple and explainable. Every alert carries the
reasons that built its score, so the number can be checked rather than
trusted.
"""

from collections import Counter

# Rule name -> MITRE ATT&CK technique. ml_anomaly has no single technique,
# because an anomalous event is unusual, not yet identified as an attack.
MITRE_MAPPING = {
    "brute_force_login": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
    },
    "distributed_brute_force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
    },
    "password_spraying": {
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
    },
    "success_after_failures": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "concurrent_source_ips": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "repeated_sudo_failures": {
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
    },
    "off_hours_login": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "new_source_ip": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "dormant_account_login": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "sudo_success_after_failures": {
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
    },
    "direct_root_login": {
        "technique_id": "T1078.003",
        "technique_name": "Valid Accounts: Local Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "multiple_users_same_ip": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "rapid_login_burst": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
    },
    "sudo_command_burst": {
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
    },
    "credential_stuffing": {
        "technique_id": "T1110.004",
        "technique_name": "Credential Stuffing",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
    },
    "slow_brute_force": {
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
    },
    "first_sudo_use": {
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
    },
    "ml_anomaly": None,
}

SEVERITY_BASE = {
    "low": 30,
    "medium": 55,
    "high": 80,
    "critical": 95,
}

MAX_EVENT_BONUS = 10
MAX_ANOMALY_BONUS = 15
CORROBORATION_BONUS = 10


def mitre_for_rule(rule):
    """MITRE ATT&CK mapping for a rule, or None when there is no match."""
    mapping = MITRE_MAPPING.get(rule)
    return dict(mapping) if mapping else None


def score_band(score):
    """Plain label for a 0 to 100 score."""
    if score >= 85:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def score_alert(alert, corroborating_rules=0):
    """Score one alert from 0 to 100, with the reasons listed.

    corroborating_rules is how many other distinct rules fired for the
    same user and source IP. Two weak signals about the same actor are
    worth more than either one alone.
    """
    reasons = []

    severity = alert.get("severity", "low")
    score = SEVERITY_BASE.get(severity, SEVERITY_BASE["low"])
    reasons.append(f"{severity} severity base {score}")

    event_count = alert.get("event_count", 1)
    if event_count > 1:
        bonus = min(MAX_EVENT_BONUS, event_count - 1)
        score += bonus
        reasons.append(f"{event_count} events in the alert, +{bonus}")

    anomaly_score = alert.get("anomaly_score")
    if anomaly_score is not None:
        bonus = round(MAX_ANOMALY_BONUS * max(0.0, min(1.0, anomaly_score)))
        if bonus:
            score += bonus
            reasons.append(f"anomaly score {anomaly_score:.2f}, +{bonus}")

    if corroborating_rules > 0:
        bonus = min(CORROBORATION_BONUS, CORROBORATION_BONUS * corroborating_rules)
        score += bonus
        reasons.append(
            f"{corroborating_rules} other rule(s) fired for the same "
            f"user and IP, +{bonus}"
        )

    score = max(0, min(100, score))
    return score, reasons


def enrich_alerts(alerts):
    """Add score, score band, reasons and MITRE mapping to each alert.

    Returns a new list sorted by score, worst first. The input alerts
    are not modified.
    """
    alerts = list(alerts)

    rules_by_actor = {}
    for alert in alerts:
        actor = (alert.get("user"), alert.get("source_ip"))
        rules_by_actor.setdefault(actor, set()).add(alert.get("rule"))

    enriched = []
    for alert in alerts:
        actor = (alert.get("user"), alert.get("source_ip"))
        corroborating = len(rules_by_actor[actor] - {alert.get("rule")})
        score, reasons = score_alert(alert, corroborating_rules=corroborating)

        item = dict(alert)
        item["score"] = score
        item["score_band"] = score_band(score)
        item["score_reasons"] = reasons
        item["mitre"] = mitre_for_rule(alert.get("rule"))
        enriched.append(item)

    enriched.sort(key=lambda a: (-a["score"], a.get("first_seen", "")))
    return enriched


def summarise_by_technique(alerts):
    """Count enriched alerts per MITRE technique, for a dashboard summary."""
    counts = Counter()
    for alert in alerts:
        mitre = alert.get("mitre") or mitre_for_rule(alert.get("rule"))
        if mitre:
            key = f"{mitre['technique_id']} {mitre['technique_name']}"
        else:
            key = "Unmapped"
        counts[key] += 1
    return dict(counts.most_common())
