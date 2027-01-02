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
- Rule engine that flags brute-force login bursts, password spraying across
  many users from one address, a successful login after a run of failures,
  repeated sudo failures, off-hours logins, logins from a new source IP,
  one account succeeding from different IPs within minutes, and failed
  logins for one account spread across many source IPs, and a sign-in
  after 30 or more days without activity on that account, and a
  successful sudo after repeated sudo failures, direct root
  logins that skip the named-account trail, and several different
  accounts succeeding from one source IP within minutes, one
  account signing in successfully many times within minutes, and
  one account running many successful sudo commands within minutes, and
  a flood of failed logins from one source IP within minutes, and
  failed logins for one account spread over hours to stay under
  burst limits, and an account using sudo successfully for the
  first time after a week or more of logins with no earlier sudo
- ML anomaly detection with an Isolation Forest, written in plain Python,
  that scores each event against the shape of the surrounding traffic and
  flags the ones that do not fit
- Alert scoring from 0 to 100 with the reasons behind each score, and
  MITRE ATT&CK technique mapping for every alert, so the worst alerts
  surface first with the technique they match
- FastAPI backend that runs the full pipeline over posted log lines and
  serves the scored alerts, with filtering by score and rule
- Dashboard page for reviewing the latest analysis, with score band and
  MITRE ATT&CK technique counts and every alert worst first, showing the
  reasons behind each score
- Report export of the latest analysis as JSON for other tools, CSV for a
  spreadsheet, or Markdown for a ticket, worst alerts first in each format
- Command line tool that analyses a log file, stdin, or simulated data and
  prints or saves the report, with a minimum-score filter
- Incident correlation that groups related alerts from the same user and
  source IP within a time window into one incident, worst first, with the
  rules and MITRE ATT&CK techniques involved

## API

```bash
pip install -r requirements.txt
uvicorn src.api:app --reload
```

- `GET /health` service status
- `POST /analyse` body `{"lines": [...], "include_anomalies": true}`,
  returns the summary and scored alerts
- `POST /demo` analyse a simulated dataset with injected attacks
- `GET /alerts?min_score=65&rule=brute_force_login` filter stored alerts
- `GET /alerts/{id}` one alert
- `GET /summary` counts by score band and MITRE technique
- `GET /dashboard` review page for the latest analysis
- `GET /report?format=markdown` download the latest analysis as a report
  (`format` is `json`, `csv` or `markdown`)
- `GET /incidents?window_minutes=60` related alerts grouped into incidents

## Command line

```bash
python3 -m src.cli /path/to/auth.log --min-score 65
python3 -m src.cli --demo --format json -o report.json
cat auth.log | python3 -m src.cli - --format csv
```

## Tech stack

Python, FastAPI, MongoDB, React and Next.js.

## Running the tests

```bash
python3 -m pytest
```

## Status

Work in progress. The simulator, parser, rule engine, anomaly detection,
alert scoring with MITRE ATT&CK mapping, the FastAPI backend, the
dashboard, report export, the command line tool, and incident correlation
are in place and tested.
