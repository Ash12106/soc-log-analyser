"""Rule engine: known attack patterns over parsed log events.

Each rule looks at the full event list and returns alerts. An alert is a
plain dict so later stages (scoring, the API, the dashboard) can serialise
it without extra work.
"""

from collections import defaultdict
from datetime import timedelta

BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = timedelta(minutes=5)
SUDO_FAILURE_THRESHOLD = 3
SUDO_WINDOW = timedelta(minutes=10)
OFF_HOURS_START = 22
OFF_HOURS_END = 6
PASSWORD_SPRAY_USER_THRESHOLD = 5
PASSWORD_SPRAY_WINDOW = timedelta(minutes=10)
SUCCESS_AFTER_FAILURES_THRESHOLD = 5
SUCCESS_AFTER_FAILURES_WINDOW = timedelta(minutes=30)
CONCURRENT_IP_WINDOW = timedelta(minutes=15)
DISTRIBUTED_BRUTE_FORCE_IP_THRESHOLD = 4
DISTRIBUTED_BRUTE_FORCE_WINDOW = timedelta(minutes=10)
DORMANT_ACCOUNT_GAP = timedelta(days=30)
SUDO_SUCCESS_AFTER_FAILURES_THRESHOLD = 3
SUDO_SUCCESS_AFTER_FAILURES_WINDOW = timedelta(minutes=30)
ROOT_LOGIN_GROUP_WINDOW = timedelta(minutes=15)
SHARED_IP_USER_THRESHOLD = 4
SHARED_IP_WINDOW = timedelta(minutes=15)
LOGIN_BURST_THRESHOLD = 8
LOGIN_BURST_WINDOW = timedelta(minutes=5)
SUDO_BURST_THRESHOLD = 10
SUDO_BURST_WINDOW = timedelta(minutes=5)
CREDENTIAL_STUFFING_THRESHOLD = 20
CREDENTIAL_STUFFING_WINDOW = timedelta(minutes=5)
SLOW_BRUTE_FORCE_THRESHOLD = 10
SLOW_BRUTE_FORCE_WINDOW = timedelta(hours=2)
SLOW_BRUTE_FORCE_MIN_SPAN = timedelta(minutes=30)
FIRST_SUDO_MIN_LOGINS = 3
FIRST_SUDO_MIN_HISTORY = timedelta(days=7)


def _alert(rule, severity, user, source_ip, first_seen, last_seen, detail, events):
    return {
        "rule": rule,
        "severity": severity,
        "user": user,
        "source_ip": source_ip,
        "first_seen": first_seen.isoformat(),
        "last_seen": last_seen.isoformat(),
        "detail": detail,
        "event_count": len(events),
    }


def _bursts(events, window, threshold):
    """Yield (start, end, group) for runs of threshold events inside window."""
    events = sorted(events, key=lambda e: e.timestamp)
    i = 0
    while i < len(events):
        j = i
        while j < len(events) and events[j].timestamp - events[i].timestamp <= window:
            j += 1
        group = events[i:j]
        if len(group) >= threshold:
            yield group
            i = j
        else:
            i += 1


def detect_brute_force(events):
    """Many failed logins for one user from one IP in a short window."""
    failures = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "failure":
            failures[(event.user, event.source_ip)].append(event)

    alerts = []
    for (user, ip), group in failures.items():
        for burst in _bursts(group, BRUTE_FORCE_WINDOW, BRUTE_FORCE_THRESHOLD):
            alerts.append(
                _alert(
                    "brute_force_login",
                    "high",
                    user,
                    ip,
                    burst[0].timestamp,
                    burst[-1].timestamp,
                    f"{len(burst)} failed logins for {user} from {ip} "
                    f"within {int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} minutes",
                    burst,
                )
            )
    return alerts


def detect_sudo_failures(events):
    """Repeated sudo failures, a common sign of privilege escalation attempts."""
    failures = defaultdict(list)
    for event in events:
        if event.event_type == "sudo" and event.outcome == "failure":
            failures[(event.user, event.source_ip)].append(event)

    alerts = []
    for (user, ip), group in failures.items():
        for burst in _bursts(group, SUDO_WINDOW, SUDO_FAILURE_THRESHOLD):
            alerts.append(
                _alert(
                    "repeated_sudo_failures",
                    "medium",
                    user,
                    ip,
                    burst[0].timestamp,
                    burst[-1].timestamp,
                    f"{len(burst)} failed sudo attempts by {user} from {ip}",
                    burst,
                )
            )
    return alerts


def detect_off_hours_login(events):
    """Successful logins late at night, outside normal working hours."""
    alerts = []
    for event in events:
        if event.event_type != "login" or event.outcome != "success":
            continue
        hour = event.timestamp.hour
        if hour >= OFF_HOURS_START or hour < OFF_HOURS_END:
            alerts.append(
                _alert(
                    "off_hours_login",
                    "low",
                    event.user,
                    event.source_ip,
                    event.timestamp,
                    event.timestamp,
                    f"Successful login for {event.user} from {event.source_ip} "
                    f"at {event.timestamp:%H:%M}",
                    [event],
                )
            )
    return alerts


def detect_new_source_ip(events):
    """First successful login for a user from an IP they have not used before.

    The first IP seen for each user is treated as their usual one, so this
    only fires on later logins from a different address.
    """
    known = {}
    alerts = []
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.event_type != "login" or event.outcome != "success":
            continue
        seen = known.setdefault(event.user, set())
        if seen and event.source_ip not in seen:
            alerts.append(
                _alert(
                    "new_source_ip",
                    "medium",
                    event.user,
                    event.source_ip,
                    event.timestamp,
                    event.timestamp,
                    f"{event.user} logged in from a new IP {event.source_ip}",
                    [event],
                )
            )
        seen.add(event.source_ip)
    return alerts


def detect_password_spraying(events):
    """Failed logins against many different users from one source IP.

    Brute force hammers one account, so per-user thresholds catch it.
    Spraying tries a few common passwords across many accounts instead,
    staying under those thresholds. The signal is the spread of users
    from a single address inside a short window.
    """
    failures = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "failure":
            failures[event.source_ip].append(event)

    alerts = []
    for ip, group in failures.items():
        group = sorted(group, key=lambda e: e.timestamp)
        i = 0
        while i < len(group):
            j = i
            while (
                j < len(group)
                and group[j].timestamp - group[i].timestamp
                <= PASSWORD_SPRAY_WINDOW
            ):
                j += 1
            window = group[i:j]
            users = sorted({e.user for e in window})
            if len(users) >= PASSWORD_SPRAY_USER_THRESHOLD:
                alerts.append(
                    _alert(
                        "password_spraying",
                        "high",
                        ",".join(users),
                        ip,
                        window[0].timestamp,
                        window[-1].timestamp,
                        f"{len(window)} failed logins against {len(users)} "
                        f"different users from {ip} within "
                        f"{int(PASSWORD_SPRAY_WINDOW.total_seconds() // 60)} "
                        f"minutes",
                        window,
                    )
                )
                i = j
            else:
                i += 1
    return alerts


def detect_success_after_failures(events):
    """A successful login right after a run of failures for the same account.

    Failed logins on their own may just be an attack that did not work.
    A success from the same address shortly after a burst is the signal
    that matters, because it can mean a guessed or sprayed password
    finally worked. The failures are cleared once an alert fires, so a
    second ordinary login does not repeat the same alert.
    """
    failures = defaultdict(list)
    alerts = []
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.event_type != "login":
            continue
        key = (event.user, event.source_ip)
        if event.outcome == "failure":
            failures[key].append(event)
            continue
        if event.outcome != "success":
            continue
        recent = [
            failure
            for failure in failures[key]
            if event.timestamp - failure.timestamp
            <= SUCCESS_AFTER_FAILURES_WINDOW
        ]
        if len(recent) >= SUCCESS_AFTER_FAILURES_THRESHOLD:
            group = recent + [event]
            alerts.append(
                _alert(
                    "success_after_failures",
                    "critical",
                    event.user,
                    event.source_ip,
                    recent[0].timestamp,
                    event.timestamp,
                    f"Successful login for {event.user} from "
                    f"{event.source_ip} after {len(recent)} failed "
                    f"logins within "
                    f"{int(SUCCESS_AFTER_FAILURES_WINDOW.total_seconds() // 60)} "
                    f"minutes",
                    group,
                )
            )
            failures[key] = []
        else:
            failures[key] = recent
    return alerts


def detect_concurrent_source_ips(events):
    """Successful logins for one user from different IPs close together.

    One person can move networks, but two addresses succeeding within
    minutes is worth a look: it is how a shared or stolen credential
    often shows up. Logins hours apart are ordinary and stay quiet.
    """
    successes = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "success":
            successes[event.user].append(event)

    alerts = []
    for user, group in successes.items():
        group = sorted(group, key=lambda e: e.timestamp)
        i = 0
        while i < len(group):
            j = i
            while (
                j < len(group)
                and group[j].timestamp - group[i].timestamp
                <= CONCURRENT_IP_WINDOW
            ):
                j += 1
            window = group[i:j]
            ips = sorted({e.source_ip for e in window})
            if len(ips) >= 2:
                alerts.append(
                    _alert(
                        "concurrent_source_ips",
                        "high",
                        user,
                        ",".join(ips),
                        window[0].timestamp,
                        window[-1].timestamp,
                        f"{user} logged in from {len(ips)} different IPs "
                        f"({', '.join(ips)}) within "
                        f"{int(CONCURRENT_IP_WINDOW.total_seconds() // 60)} "
                        f"minutes",
                        window,
                    )
                )
                i = j
            else:
                i += 1
    return alerts


def detect_distributed_brute_force(events):
    """Failed logins for one user spread across many source IPs.

    A single-address brute force trips the per-IP rule. Spreading the
    guesses across addresses keeps each address under that threshold,
    so the signal here is one account failing from many places at once.
    """
    failures = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "failure":
            failures[event.user].append(event)

    alerts = []
    for user, group in failures.items():
        group = sorted(group, key=lambda e: e.timestamp)
        i = 0
        while i < len(group):
            j = i
            while (
                j < len(group)
                and group[j].timestamp - group[i].timestamp
                <= DISTRIBUTED_BRUTE_FORCE_WINDOW
            ):
                j += 1
            window = group[i:j]
            ips = sorted({e.source_ip for e in window})
            if len(ips) >= DISTRIBUTED_BRUTE_FORCE_IP_THRESHOLD:
                alerts.append(
                    _alert(
                        "distributed_brute_force",
                        "high",
                        user,
                        ",".join(ips),
                        window[0].timestamp,
                        window[-1].timestamp,
                        f"{len(window)} failed logins for {user} from "
                        f"{len(ips)} different IPs within "
                        f"{int(DISTRIBUTED_BRUTE_FORCE_WINDOW.total_seconds() // 60)} "
                        f"minutes",
                        window,
                    )
                )
                i = j
            else:
                i += 1
    return alerts


def detect_dormant_account_login(events):
    """Successful login after a long gap in that account's activity.

    A dormant account that suddenly signs in is worth a look: the owner
    may have left, or someone may be using credentials nobody watches.
    The first event seen for an account never fires, because there is
    no earlier activity to measure a gap from.
    """
    by_user = defaultdict(list)
    for event in events:
        by_user[event.user].append(event)

    alerts = []
    for user, group in by_user.items():
        group = sorted(group, key=lambda e: e.timestamp)
        for previous, event in zip(group, group[1:]):
            gap = event.timestamp - previous.timestamp
            if (
                event.event_type == "login"
                and event.outcome == "success"
                and gap >= DORMANT_ACCOUNT_GAP
            ):
                alerts.append(
                    _alert(
                        "dormant_account_login",
                        "medium",
                        user,
                        event.source_ip,
                        previous.timestamp,
                        event.timestamp,
                        f"{user} signed in after {gap.days} days without "
                        f"activity, from {event.source_ip}",
                        [previous, event],
                    )
                )
    return alerts


def detect_sudo_success_after_failures(events):
    """A successful sudo right after repeated sudo failures.

    Failed sudo attempts may be a forgotten password. A success from
    the same account and address shortly after a run of failures is
    different: it can mean the password was guessed, and the account
    now has root. The failures are cleared once an alert fires, so a
    later ordinary sudo does not repeat the same alert.
    """
    failures = defaultdict(list)
    alerts = []
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.event_type != "sudo":
            continue
        key = (event.user, event.source_ip)
        if event.outcome == "failure":
            failures[key].append(event)
            continue
        if event.outcome != "success":
            continue
        recent = [
            failure
            for failure in failures[key]
            if event.timestamp - failure.timestamp
            <= SUDO_SUCCESS_AFTER_FAILURES_WINDOW
        ]
        if len(recent) >= SUDO_SUCCESS_AFTER_FAILURES_THRESHOLD:
            group = recent + [event]
            alerts.append(
                _alert(
                    "sudo_success_after_failures",
                    "critical",
                    event.user,
                    event.source_ip,
                    recent[0].timestamp,
                    event.timestamp,
                    f"Successful sudo by {event.user} from "
                    f"{event.source_ip} after {len(recent)} failed "
                    f"sudo attempts within "
                    f"{int(SUDO_SUCCESS_AFTER_FAILURES_WINDOW.total_seconds() // 60)} "
                    f"minutes",
                    group,
                )
            )
            failures[key] = []
        else:
            failures[key] = recent
    return alerts



def detect_direct_root_login(events):
    """A successful login directly as root.

    Normal administration goes through a named account and sudo, so
    the logs show who acted. A direct root sign-in skips that trail,
    and most systems disable it for exactly that reason. Successes
    from the same address within a short window are grouped into one
    alert so a busy session does not flood the queue.
    """
    successes = defaultdict(list)
    for event in events:
        if (
            event.event_type == "login"
            and event.outcome == "success"
            and event.user == "root"
        ):
            successes[event.source_ip].append(event)

    alerts = []
    for ip, group in successes.items():
        group = sorted(group, key=lambda e: e.timestamp)
        current = [group[0]]
        groups = []
        for event in group[1:]:
            if event.timestamp - current[-1].timestamp <= ROOT_LOGIN_GROUP_WINDOW:
                current.append(event)
            else:
                groups.append(current)
                current = [event]
        groups.append(current)
        for session in groups:
            alerts.append(
                _alert(
                    "direct_root_login",
                    "critical",
                    "root",
                    ip,
                    session[0].timestamp,
                    session[-1].timestamp,
                    f"{len(session)} successful direct root "
                    f"login{'s' if len(session) != 1 else ''} from {ip}",
                    session,
                )
            )
    return alerts


def detect_multiple_users_same_ip(events):
    """Successful logins for many different users from one source IP.

    A shared office address can explain a few accounts, but several
    different users succeeding from the same address within minutes
    is worth checking: it is how one host working through stolen or
    shared credentials can look. Failures do not count here, because
    the password spraying rule already covers failed attempts.
    """
    successes = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "success":
            successes[event.source_ip].append(event)

    alerts = []
    for ip, group in successes.items():
        group = sorted(group, key=lambda e: e.timestamp)
        i = 0
        while i < len(group):
            j = i
            while (
                j < len(group)
                and group[j].timestamp - group[i].timestamp <= SHARED_IP_WINDOW
            ):
                j += 1
            window = group[i:j]
            users = sorted({e.user for e in window})
            if len(users) >= SHARED_IP_USER_THRESHOLD:
                alerts.append(
                    _alert(
                        "multiple_users_same_ip",
                        "medium",
                        ",".join(users),
                        ip,
                        window[0].timestamp,
                        window[-1].timestamp,
                        f"{len(users)} different users ({', '.join(users)}) "
                        f"logged in from {ip} within "
                        f"{int(SHARED_IP_WINDOW.total_seconds() // 60)} minutes",
                        window,
                    )
                )
                i = j
            else:
                i += 1
    return alerts


def detect_rapid_login_burst(events):
    """Many successful logins for one user from one IP in minutes.

    A person signs in once and stays signed in. Eight successes for
    the same account from the same address inside five minutes looks
    like automation replaying stolen credentials, or a session being
    reopened again and again. Failures are left to the brute-force
    rules; this only counts successes.
    """
    successes = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "success":
            successes[(event.user, event.source_ip)].append(event)

    alerts = []
    for (user, ip), group in successes.items():
        for burst in _bursts(group, LOGIN_BURST_WINDOW, LOGIN_BURST_THRESHOLD):
            alerts.append(
                _alert(
                    "rapid_login_burst",
                    "medium",
                    user,
                    ip,
                    burst[0].timestamp,
                    burst[-1].timestamp,
                    f"{len(burst)} successful logins for {user} from {ip} "
                    f"within {int(LOGIN_BURST_WINDOW.total_seconds() // 60)} minutes",
                    burst,
                )
            )
    return alerts


def detect_sudo_command_burst(events):
    """Many successful sudo commands by one user in minutes.

    Ordinary administration runs a handful of privileged commands,
    spread out while the person reads the output. Ten successes for
    the same account from the same address inside five minutes looks
    like a script running with root, which is how a compromised
    account often behaves once it has sudo. Failures are left to the
    sudo failure rules; this only counts successes.
    """
    successes = defaultdict(list)
    for event in events:
        if event.event_type == "sudo" and event.outcome == "success":
            successes[(event.user, event.source_ip)].append(event)

    alerts = []
    for (user, ip), group in successes.items():
        for burst in _bursts(group, SUDO_BURST_WINDOW, SUDO_BURST_THRESHOLD):
            alerts.append(
                _alert(
                    "sudo_command_burst",
                    "medium",
                    user,
                    ip,
                    burst[0].timestamp,
                    burst[-1].timestamp,
                    f"{len(burst)} successful sudo commands by {user} "
                    f"from {ip} within "
                    f"{int(SUDO_BURST_WINDOW.total_seconds() // 60)} minutes",
                    burst,
                )
            )
    return alerts


def detect_credential_stuffing(events):
    """A flood of failed logins from one source IP in minutes.

    Password spraying spreads failures thinly across accounts to stay
    under per-user thresholds. Credential stuffing is the opposite
    shape: a tool replaying leaked username and password pairs as fast
    as the service allows, so one address racks up failures far faster
    than a person mistyping a password ever could. The count is per
    address, whatever accounts were tried.
    """
    failures = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "failure":
            failures[event.source_ip].append(event)

    alerts = []
    for ip, group in failures.items():
        for burst in _bursts(
            group, CREDENTIAL_STUFFING_WINDOW, CREDENTIAL_STUFFING_THRESHOLD
        ):
            users = sorted({e.user for e in burst})
            alerts.append(
                _alert(
                    "credential_stuffing",
                    "high",
                    ",".join(users),
                    ip,
                    burst[0].timestamp,
                    burst[-1].timestamp,
                    f"{len(burst)} failed logins against {len(users)} "
                    f"different users from {ip} within "
                    f"{int(CREDENTIAL_STUFFING_WINDOW.total_seconds() // 60)} "
                    f"minutes",
                    burst,
                )
            )
    return alerts


def detect_slow_brute_force(events):
    """Failed logins for one account spread out to dodge burst limits.

    A fast burst trips the brute force rule. Guessing slowly, a few
    tries an hour, stays under that window while still working through
    a password list, so this rule counts failures for one user from
    one address over two hours and only fires when they are spread
    across at least half an hour.
    """
    failures = defaultdict(list)
    for event in events:
        if event.event_type == "login" and event.outcome == "failure":
            failures[(event.user, event.source_ip)].append(event)

    alerts = []
    for (user, ip), group in failures.items():
        group = sorted(group, key=lambda e: e.timestamp)
        i = 0
        while i < len(group):
            j = i
            while (j < len(group)
                   and group[j].timestamp - group[i].timestamp
                   <= SLOW_BRUTE_FORCE_WINDOW):
                j += 1
            window = group[i:j]
            if (len(window) >= SLOW_BRUTE_FORCE_THRESHOLD
                    and window[-1].timestamp - window[0].timestamp
                    >= SLOW_BRUTE_FORCE_MIN_SPAN):
                alerts.append(
                    _alert(
                        "slow_brute_force",
                        "high",
                        user,
                        ip,
                        window[0].timestamp,
                        window[-1].timestamp,
                        f"{len(window)} failed logins for {user} from {ip} "
                        f"spread over "
                        f"{int((window[-1].timestamp - window[0].timestamp).total_seconds() // 60)} "
                        f"minutes",
                        window,
                    )
                )
                i = j
            else:
                i += 1
    return alerts


def detect_first_sudo_use(events):
    """First successful sudo by an account with a login history but no sudo.

    An account that has signed in for a week or more without ever using
    sudo, then runs it successfully, has either changed role or been
    taken over. Requiring earlier logins over several days keeps a new
    account's first day from firing, and only the first success alerts.
    """
    first_login = {}
    login_count = defaultdict(int)
    sudo_seen = set()
    alerts = []
    for event in sorted(events, key=lambda e: e.timestamp):
        if event.event_type == "login" and event.outcome == "success":
            first_login.setdefault(event.user, event.timestamp)
            login_count[event.user] += 1
            continue
        if event.event_type != "sudo" or event.outcome != "success":
            continue
        if event.user == "root" or event.user in sudo_seen:
            sudo_seen.add(event.user)
            continue
        sudo_seen.add(event.user)
        start = first_login.get(event.user)
        if start is None or login_count[event.user] < FIRST_SUDO_MIN_LOGINS:
            continue
        if event.timestamp - start < FIRST_SUDO_MIN_HISTORY:
            continue
        days = (event.timestamp - start).days
        alerts.append(
            _alert(
                "first_sudo_use",
                "medium",
                event.user,
                event.source_ip,
                event.timestamp,
                event.timestamp,
                f"First successful sudo by {event.user} from "
                f"{event.source_ip} after {login_count[event.user]} "
                f"successful logins over {days} days with no earlier sudo",
                [event],
            )
        )
    return alerts


RULES = [
    detect_brute_force,
    detect_distributed_brute_force,
    detect_password_spraying,
    detect_success_after_failures,
    detect_concurrent_source_ips,
    detect_sudo_failures,
    detect_off_hours_login,
    detect_new_source_ip,
    detect_dormant_account_login,
    detect_sudo_success_after_failures,
    detect_direct_root_login,
    detect_multiple_users_same_ip,
    detect_rapid_login_burst,
    detect_sudo_command_burst,
    detect_credential_stuffing,
    detect_slow_brute_force,
    detect_first_sudo_use,
]


def run_rules(events):
    """Run every rule and return alerts sorted by first_seen."""
    alerts = []
    for rule in RULES:
        alerts.extend(rule(events))
    alerts.sort(key=lambda a: a["first_seen"])
    return alerts
