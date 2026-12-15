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
- ML anomaly detection with an Isolation Forest, written in plain Python,
  that scores each event against the shape of the surrounding traffic and
  flags the ones that do not fit
- Alert scoring from 0 to 100 with the reasons behind each score, and
  MITRE ATT&CK technique mapping for every alert, so the worst alerts
  surface first with the technique they match

## Roadmap

- FastAPI backend
- Dashboard for reviewing alerts
- Report export

## Tech stack

Python, FastAPI, MongoDB, React and Next.js.

## Running the tests

```bash
python3 -m pytest
```

## Status

Work in progress. The simulator, parser, rule engine, anomaly detection,
and alert scoring with MITRE ATT&CK mapping are in place and tested. The
API and dashboard are under development.
