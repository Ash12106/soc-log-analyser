# AI-Assisted SOC Log Analyser with MITRE ATT&CK Alert Mapping

A Security Operations Centre (SOC) log analyser that ingests system and
authentication logs, detects suspicious behaviour, and maps every alert to the
MITRE ATT&CK technique it matches, so an analyst can see what happened and why
it was flagged.

## Current features

- Log simulator that generates realistic normal traffic with injected attack
  patterns, including brute-force login attempts and sudo privilege escalation
- Parser that converts raw log lines into a common event format with timestamp,
  user, source IP, event type, and outcome
- Rule engine that flags brute-force login bursts, repeated sudo failures,
  off-hours logins, and logins from a new source IP

## Roadmap

- ML anomaly detection with Isolation Forest
- Alert scoring with MITRE ATT&CK technique mapping
- FastAPI backend
- Dashboard for reviewing alerts
- Report export

## Tech stack

Python, FastAPI, scikit-learn, MongoDB, React and Next.js.

## Running the tests

```bash
python3 -m pytest
```

## Status

Work in progress. The simulator, parser, and rule engine are in place and
tested. ML detection, scoring, and the dashboard are under development.
