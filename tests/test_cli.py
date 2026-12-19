import io
import json

import pytest

from src.cli import analyse_lines, main
from src.simulator import generate_dataset


def test_analyse_lines_scores_and_numbers_alerts():
    alerts, summary = analyse_lines(generate_dataset())
    assert summary["events_parsed"] > 0
    assert summary["alert_count"] == len(alerts)
    assert [a["id"] for a in alerts] == list(range(1, len(alerts) + 1))
    assert all("score" in a and "mitre" in a for a in alerts)


def test_demo_markdown_to_stdout():
    out = io.StringIO()
    assert main(["--demo"], stdout=out) == 0
    assert "SOC" in out.getvalue() or "alert" in out.getvalue().lower()


def test_stdin_json_output():
    lines = "\n".join(generate_dataset())
    out = io.StringIO()
    assert main(["-", "--format", "json"], stdin=io.StringIO(lines), stdout=out) == 0
    data = json.loads(out.getvalue())
    assert data["summary"]["events_parsed"] > 0


def test_min_score_filters_alerts():
    out = io.StringIO()
    assert main(["--demo", "--format", "json", "--min-score", "100"], stdout=out) == 0
    data = json.loads(out.getvalue())
    assert all(a["score"] >= 100 for a in data["alerts"])


def test_missing_file_returns_error_code(tmp_path):
    assert main([str(tmp_path / "nope.log")]) == 2


def test_output_file(tmp_path):
    target = tmp_path / "report.md"
    assert main(["--demo", "-o", str(target)]) == 0
    assert target.read_text(encoding="utf-8").strip()


def test_rejects_file_and_demo_together():
    with pytest.raises(SystemExit):
        main(["--demo", "x.log"])


def test_rejects_out_of_range_min_score():
    with pytest.raises(SystemExit):
        main(["--demo", "--min-score", "101"])
