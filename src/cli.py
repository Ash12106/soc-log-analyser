"""Command line entry point for analysing a log file without the API.

Examples:
    python3 -m src.cli /var/log/auth-export.log
    python3 -m src.cli --demo --format markdown
    python3 -m src.cli access.log --min-score 65 --format csv -o alerts.csv
"""

import argparse
import sys

from src.anomaly import AnomalyDetector
from src.parser import parse_lines
from src.report import export_csv, export_json, export_markdown
from src.rules import run_rules
from src.scoring import enrich_alerts, summarise_by_technique
from src.simulator import generate_dataset


def analyse_lines(lines, include_anomalies=True):
    """Run the detection pipeline over raw lines. Returns (alerts, summary)."""
    events = parse_lines(lines)
    alerts = run_rules(events)
    if include_anomalies:
        alerts += AnomalyDetector().detect(events)
    enriched = enrich_alerts(alerts)
    for index, alert in enumerate(enriched, start=1):
        alert["id"] = index
    bands = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for alert in enriched:
        bands[alert["score_band"]] += 1
    summary = {
        "events_parsed": len(events),
        "lines_skipped": len(lines) - len(events),
        "alert_count": len(enriched),
        "score_bands": bands,
        "by_technique": summarise_by_technique(enriched),
    }
    return enriched, summary


def render(alerts, summary, output_format):
    if output_format == "json":
        return export_json(alerts, summary)
    if output_format == "csv":
        return export_csv(alerts)
    return export_markdown(alerts, summary)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="soc-log-analyser",
        description="Analyse authentication logs and report scored alerts.",
    )
    parser.add_argument("logfile", nargs="?", help="log file to analyse, or - for stdin")
    parser.add_argument("--demo", action="store_true", help="analyse simulated data instead of a file")
    parser.add_argument("--format", choices=["markdown", "json", "csv"], default="markdown")
    parser.add_argument("--min-score", type=int, default=0, help="only report alerts at or above this score (0-100)")
    parser.add_argument("--no-anomalies", action="store_true", help="skip ML anomaly detection")
    parser.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    return parser


def main(argv=None, stdin=None, stdout=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 0 <= args.min_score <= 100:
        parser.error("--min-score must be between 0 and 100")
    if args.demo and args.logfile:
        parser.error("use either a log file or --demo, not both")
    if not args.demo and not args.logfile:
        parser.error("give a log file, - for stdin, or --demo")

    if args.demo:
        lines = generate_dataset()
    elif args.logfile == "-":
        lines = (stdin or sys.stdin).read().splitlines()
    else:
        try:
            with open(args.logfile, encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError as exc:
            print(f"cannot read {args.logfile}: {exc.strerror or exc}", file=sys.stderr)
            return 2

    alerts, summary = analyse_lines(lines, include_anomalies=not args.no_anomalies)
    if args.min_score:
        alerts = [a for a in alerts if a["score"] >= args.min_score]
        summary = {**summary, "alert_count": len(alerts)}
    report = render(alerts, summary, args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(report)
    else:
        print(report, file=stdout or sys.stdout, end="" if report.endswith("\n") else "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
