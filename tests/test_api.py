"""Tests for the FastAPI backend."""

from fastapi.testclient import TestClient

from src.api import app

client = TestClient(app)


def brute_force_lines(count=6):
    return [
        f"2026-12-09T03:14:{10 + i:02d} user=admin src=45.155.204.17 "
        "event=login outcome=failure"
        for i in range(count)
    ]


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_analyse_flags_brute_force_with_mitre_mapping():
    response = client.post(
        "/analyse",
        json={"lines": brute_force_lines(), "include_anomalies": False},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["events_parsed"] == 6
    assert body["lines_skipped"] == 0

    brute = [a for a in body["alerts"] if a["rule"] == "brute_force_login"]
    assert len(brute) == 1
    assert brute[0]["mitre"]["technique_id"] == "T1110"
    assert brute[0]["score"] >= 80
    assert brute[0]["id"] >= 1


def test_analyse_counts_malformed_lines_as_skipped():
    lines = brute_force_lines() + ["not a log line", ""]
    response = client.post(
        "/analyse", json={"lines": lines, "include_anomalies": False}
    )
    body = response.json()
    assert body["events_parsed"] == 6
    assert body["lines_skipped"] == 2


def test_analyse_rejects_empty_input():
    response = client.post("/analyse", json={"lines": []})
    assert response.status_code == 422


def test_alerts_can_be_filtered_by_score_and_rule():
    client.post(
        "/analyse",
        json={"lines": brute_force_lines(), "include_anomalies": False},
    )
    high = client.get("/alerts", params={"min_score": 80}).json()
    assert high["alert_count"] >= 1
    assert all(a["score"] >= 80 for a in high["alerts"])

    filtered = client.get(
        "/alerts", params={"rule": "brute_force_login"}
    ).json()
    assert filtered["alert_count"] == 1

    none = client.get("/alerts", params={"rule": "ml_anomaly"}).json()
    assert none["alert_count"] == 0


def test_get_alert_by_id_and_missing_id():
    body = client.post(
        "/analyse",
        json={"lines": brute_force_lines(), "include_anomalies": False},
    ).json()
    alert_id = body["alerts"][0]["id"]

    found = client.get(f"/alerts/{alert_id}")
    assert found.status_code == 200
    assert found.json()["id"] == alert_id

    missing = client.get("/alerts/99999")
    assert missing.status_code == 404


def test_summary_reports_bands_and_techniques():
    client.post(
        "/analyse",
        json={"lines": brute_force_lines(), "include_anomalies": False},
    )
    body = client.get("/summary").json()
    assert body["alert_count"] >= 1
    assert sum(body["score_bands"].values()) == body["alert_count"]
    assert any("T1110" in key for key in body["by_technique"])


def test_demo_dataset_produces_alerts():
    response = client.post("/demo")
    assert response.status_code == 200
    body = response.json()
    assert body["events_parsed"] > 300
    assert body["alert_count"] >= 1
    rules = {a["rule"] for a in body["alerts"]}
    assert "brute_force_login" in rules
