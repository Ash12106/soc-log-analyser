"""Log simulator: normal traffic plus injected attacks, for a guaranteed demo."""

import random
from datetime import datetime, timedelta

USERS = ["aashish", "priya", "rahul", "admin", "svc_backup"]
NORMAL_IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5"]
ATTACKER_IPS = ["45.155.204.17", "185.220.101.4", "103.75.201.9"]


def _line(ts, user, ip, event, outcome):
    return f"{ts.isoformat()} user={user} src={ip} event={event} outcome={outcome}"


def generate_normal(count, start, rng):
    """Generate ordinary login and activity lines during working hours."""
    lines = []
    ts = start
    for _ in range(count):
        ts += timedelta(seconds=rng.randint(20, 600))
        if ts.hour < 8:
            ts = ts.replace(hour=8, minute=rng.randint(0, 59))
        if ts.hour > 20:
            ts = (ts + timedelta(days=1)).replace(hour=8, minute=rng.randint(0, 59))
        user = rng.choice(USERS)
        ip = rng.choice(NORMAL_IPS)
        outcome = "failure" if rng.random() < 0.05 else "success"
        lines.append(_line(ts, user, ip, "login", outcome))
    return lines


def inject_brute_force(start, rng):
    """Inject a brute-force burst: many failures, then one success, from a new IP."""
    user = rng.choice(["admin", "aashish"])
    ip = rng.choice(ATTACKER_IPS)
    lines = []
    ts = start.replace(hour=3, minute=14, second=0)
    for _ in range(12):
        ts += timedelta(seconds=rng.randint(3, 15))
        lines.append(_line(ts, user, ip, "login", "failure"))
    ts += timedelta(seconds=20)
    lines.append(_line(ts, user, ip, "login", "success"))
    return lines


def inject_privilege_escalation(start, rng):
    """Inject repeated sudo failures followed by a success."""
    user = rng.choice(USERS)
    ip = rng.choice(ATTACKER_IPS)
    lines = []
    ts = start.replace(hour=2, minute=47, second=0)
    for _ in range(4):
        ts += timedelta(seconds=rng.randint(10, 60))
        lines.append(_line(ts, user, ip, "sudo", "failure"))
    ts += timedelta(seconds=30)
    lines.append(_line(ts, user, ip, "sudo", "success"))
    return lines


def generate_dataset(normal_count=300, seed=42):
    """Return a shuffled-by-time dataset of normal lines plus injected attacks."""
    rng = random.Random(seed)
    start = datetime(2026, 12, 8, 8, 0, 0)
    lines = generate_normal(normal_count, start, rng)
    lines += inject_brute_force(start + timedelta(days=1), rng)
    lines += inject_privilege_escalation(start + timedelta(days=2), rng)
    lines.sort()
    return lines


if __name__ == "__main__":
    for line in generate_dataset():
        print(line)
