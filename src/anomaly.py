"""ML anomaly detection with an Isolation Forest.

The rule engine catches patterns we already know about. This layer looks
for events that do not fit the shape of the rest of the traffic, so a new
kind of attack still stands out.

An Isolation Forest builds random trees that keep splitting the data at
random points. Ordinary events sit in dense clusters and take many splits
to isolate. Odd events sit apart and get isolated after a few splits.
The shorter the average path across the trees, the more anomalous the
event.

It is implemented here in plain Python so the project runs anywhere
without extra dependencies. The algorithm follows Liu, Ting and Zhou
(2008), "Isolation Forest".
"""

import math
import random
from collections import Counter, defaultdict, deque
from datetime import timedelta

FEATURE_NAMES = [
    "hour_of_day",
    "is_failure",
    "is_sudo",
    "user_event_share",
    "ip_event_share",
    "failures_last_hour_same_ip",
    "events_last_hour_same_user",
    "minutes_since_last_event_same_user",
]

BURST_WINDOW = timedelta(hours=1)


def extract_features(events):
    """Turn events into numeric feature rows, in the order given.

    Burst features only look backwards, so scoring an event never uses
    information from events that happen after it.
    """
    events = list(events)
    total = max(len(events), 1)
    user_counts = Counter(e.user for e in events)
    ip_counts = Counter(e.source_ip for e in events)

    ordered = sorted(range(len(events)), key=lambda i: events[i].timestamp)
    rows = [None] * len(events)
    failures_by_ip = defaultdict(deque)
    events_by_user = defaultdict(deque)
    last_seen_by_user = {}

    for index in ordered:
        event = events[index]
        cutoff = event.timestamp - BURST_WINDOW

        ip_failures = failures_by_ip[event.source_ip]
        while ip_failures and ip_failures[0] < cutoff:
            ip_failures.popleft()
        user_events = events_by_user[event.user]
        while user_events and user_events[0] < cutoff:
            user_events.popleft()

        previous = last_seen_by_user.get(event.user)
        gap_minutes = (
            (event.timestamp - previous).total_seconds() / 60.0
            if previous is not None
            else 24 * 60.0
        )

        rows[index] = [
            event.timestamp.hour + event.timestamp.minute / 60.0,
            1.0 if event.outcome == "failure" else 0.0,
            1.0 if event.event_type == "sudo" else 0.0,
            user_counts[event.user] / total,
            ip_counts[event.source_ip] / total,
            float(len(ip_failures)),
            float(len(user_events)),
            min(gap_minutes, 24 * 60.0),
        ]

        if event.outcome == "failure":
            ip_failures.append(event.timestamp)
        user_events.append(event.timestamp)
        last_seen_by_user[event.user] = event.timestamp

    return rows


def _average_path_length(size):
    """Expected path length for unsuccessful search in a binary tree."""
    if size <= 1:
        return 0.0
    return 2.0 * (math.log(size - 1) + 0.5772156649) - 2.0 * (size - 1) / size


class _Node:
    __slots__ = ("size", "feature", "split", "left", "right")

    def __init__(self, size):
        self.size = size
        self.feature = None
        self.split = None
        self.left = None
        self.right = None


def _build_tree(rows, height, height_limit, rng):
    node = _Node(len(rows))
    if len(rows) <= 1 or height >= height_limit:
        return node

    candidates = []
    for feature in range(len(rows[0])):
        values = [row[feature] for row in rows]
        low, high = min(values), max(values)
        if high > low:
            candidates.append((feature, low, high))
    if not candidates:
        return node

    feature, low, high = rng.choice(candidates)
    split = rng.uniform(low, high)
    left = [row for row in rows if row[feature] < split]
    right = [row for row in rows if row[feature] >= split]
    if not left or not right:
        return node

    node.feature = feature
    node.split = split
    node.left = _build_tree(left, height + 1, height_limit, rng)
    node.right = _build_tree(right, height + 1, height_limit, rng)
    return node


def _path_length(row, node, depth=0):
    if node.feature is None:
        return depth + _average_path_length(node.size)
    branch = node.left if row[node.feature] < node.split else node.right
    return _path_length(row, branch, depth + 1)


class AnomalyDetector:
    """Isolation Forest over log events.

    contamination is the share of events expected to be anomalous. It
    sets the alert threshold from the training scores, the same way
    scikit-learn's IsolationForest does.
    """

    def __init__(self, contamination=0.05, n_trees=100, seed=42):
        if not 0 < contamination < 0.5:
            raise ValueError("contamination must be between 0 and 0.5")
        self.contamination = contamination
        self.n_trees = n_trees
        self.seed = seed
        self.trees = []
        self.sample_size = 0
        self.threshold = None

    def fit(self, events):
        rows = extract_features(events)
        if not rows:
            self.trees = []
            self.sample_size = 0
            self.threshold = None
            return self

        rng = random.Random(self.seed)
        self.sample_size = min(256, len(rows))
        height_limit = math.ceil(math.log2(self.sample_size)) if self.sample_size > 1 else 0
        self.trees = []
        for _ in range(self.n_trees):
            sample = rng.sample(rows, self.sample_size)
            self.trees.append(_build_tree(sample, 0, height_limit, rng))

        scores = sorted(self._score_rows(rows))
        index = max(0, math.ceil((1 - self.contamination) * len(scores)) - 1)
        self.threshold = scores[index]
        return self

    def _score_rows(self, rows):
        if not self.trees or self.sample_size <= 1:
            return [0.0] * len(rows)
        normaliser = _average_path_length(self.sample_size)
        scores = []
        for row in rows:
            mean_path = sum(_path_length(row, tree) for tree in self.trees) / len(self.trees)
            scores.append(2.0 ** (-mean_path / normaliser))
        return scores

    def score_events(self, events):
        """Anomaly score per event, between 0 and 1. Higher is odder."""
        return self._score_rows(extract_features(events))

    def detect(self, events):
        """Fit on the events, then return alerts for the anomalous ones.

        Alerts use the same shape as the rule engine so scoring and the
        dashboard can treat both sources alike.
        """
        events = list(events)
        if len(events) < 10:
            return []
        self.fit(events)
        scores = self.score_events(events)
        alerts = []
        for event, score in zip(events, scores):
            if score < self.threshold:
                continue
            alerts.append(
                {
                    "rule": "ml_anomaly",
                    "severity": "medium",
                    "user": event.user,
                    "source_ip": event.source_ip,
                    "first_seen": event.timestamp.isoformat(),
                    "last_seen": event.timestamp.isoformat(),
                    "detail": (
                        f"Unusual {event.event_type} event for {event.user} "
                        f"from {event.source_ip} (anomaly score {score:.2f})"
                    ),
                    "event_count": 1,
                    "anomaly_score": round(score, 4),
                }
            )
        alerts.sort(key=lambda a: a["first_seen"])
        return alerts
