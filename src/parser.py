"""Parser: raw log lines into LogEvent objects in the common format."""

import re
from datetime import datetime

from src.models import LogEvent

PATTERN = re.compile(
    r"^(?P<ts>\S+) user=(?P<user>\S+) src=(?P<ip>\S+) "
    r"event=(?P<event>\S+) outcome=(?P<outcome>\S+)$"
)


def parse_line(line):
    """Parse one log line, returning a LogEvent or None if it does not match."""
    match = PATTERN.match(line.strip())
    if not match:
        return None
    return LogEvent(
        timestamp=datetime.fromisoformat(match.group("ts")),
        user=match.group("user"),
        source_ip=match.group("ip"),
        event_type=match.group("event"),
        outcome=match.group("outcome"),
        raw=line.strip(),
    )


def parse_lines(lines):
    """Parse many lines, skipping malformed ones."""
    events = []
    for line in lines:
        event = parse_line(line)
        if event is not None:
            events.append(event)
    return events
