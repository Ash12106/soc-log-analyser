"""Common log event model shared by the parser, rule engine and ML layer."""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class LogEvent:
    """One parsed log line in the common format."""

    timestamp: datetime
    user: str
    source_ip: str
    event_type: str
    outcome: str
    raw: str = ""
    metadata: dict = field(default_factory=dict)
