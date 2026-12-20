"""FastAPI backend for the SOC log analyser.

The API takes raw log lines, runs them through the parser, rule engine
and anomaly detector, scores the alerts, and keeps the latest result in
memory so a dashboard can page through it. Storage is deliberately
simple for now: one analysis at a time, replaced by the next POST.

Run it with:

    uvicorn src.api:app --reload
"""

from fastapi import FastAPI, HTTPException, Query
from typing import Literal

from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from src.anomaly import AnomalyDetector
from src.correlation import correlate_alerts
from src.dashboard import render_dashboard
from src.parser import parse_lines
from src.report import export_csv, export_json, export_markdown
from src.rules import run_rules
from src.scoring import enrich_alerts, summarise_by_technique
from src.simulator import generate_dataset

MAX_LINES = 10_000

app = FastAPI(
    title="SOC Log Analyser",
    description=(
        "Ingests system and authentication logs, detects suspicious "
        "behaviour, and maps every alert to a MITRE ATT&CK technique."
    ),
    version="0.1.0",
)

# Latest analysis result. Replaced wholesale by each POST /analyse.
_state = {"alerts": [], "events_parsed": 0, "lines_skipped": 0}


class AnalyseRequest(BaseModel):
    lines: list[str] = Field(..., min_length=1, max_length=MAX_LINES)
    include_anomalies: bool = True


def analyse_lines(lines, include_anomalies=True):
    """Run the full pipeline over raw log lines and store the result."""
    events = parse_lines(lines)
    alerts = run_rules(events)
    if include_anomalies:
        alerts += AnomalyDetector().detect(events)

    enriched = enrich_alerts(alerts)
    for index, alert in enumerate(enriched, start=1):
        alert["id"] = index

    _state["alerts"] = enriched
    _state["events_parsed"] = len(events)
    _state["lines_skipped"] = len(lines) - len(events)
    return enriched


def _summary():
    alerts = _state["alerts"]
    bands = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for alert in alerts:
        bands[alert["score_band"]] += 1
    return {
        "events_parsed": _state["events_parsed"],
        "lines_skipped": _state["lines_skipped"],
        "alert_count": len(alerts),
        "score_bands": bands,
        "by_technique": summarise_by_technique(alerts),
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyse")
def analyse(request: AnalyseRequest):
    alerts = analyse_lines(request.lines, request.include_anomalies)
    return {**_summary(), "alerts": alerts}


@app.post("/demo")
def demo():
    """Analyse a simulated dataset with injected attacks."""
    alerts = analyse_lines(generate_dataset())
    return {**_summary(), "alerts": alerts}


@app.get("/alerts")
def list_alerts(
    min_score: int = Query(0, ge=0, le=100),
    rule: str | None = None,
):
    alerts = [a for a in _state["alerts"] if a["score"] >= min_score]
    if rule is not None:
        alerts = [a for a in alerts if a["rule"] == rule]
    return {"alert_count": len(alerts), "alerts": alerts}


@app.get("/alerts/{alert_id}")
def get_alert(alert_id: int):
    for alert in _state["alerts"]:
        if alert["id"] == alert_id:
            return alert
    raise HTTPException(status_code=404, detail="alert not found")


@app.get("/summary")
def summary():
    return _summary()


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    """Review page for the latest analysis, worst alerts first."""
    return render_dashboard(_state["alerts"], _summary())


@app.get("/report")
def report(format: Literal["json", "csv", "markdown"] = "markdown"):
    """Download the latest analysis as a JSON, CSV or Markdown report."""
    if format == "json":
        body = export_json(_state["alerts"], _summary())
        media_type, filename = "application/json", "soc-report.json"
    elif format == "csv":
        body = export_csv(_state["alerts"])
        media_type, filename = "text/csv", "soc-report.csv"
    else:
        body = export_markdown(_state["alerts"], _summary())
        media_type, filename = "text/markdown", "soc-report.md"
    return PlainTextResponse(
        body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/incidents")
def list_incidents(window_minutes: int = Query(60, ge=1, le=1440)):
    """Related alerts grouped into incidents, worst first.

    Alerts from the same user and source IP within the window are one
    incident, so one attack does not arrive as three separate tickets.
    """
    incidents = correlate_alerts(_state["alerts"], window_minutes)
    return {"incident_count": len(incidents), "incidents": incidents}
