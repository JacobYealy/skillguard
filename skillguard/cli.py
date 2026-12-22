"""CLI for local, non-executing skill intake and review receipts."""
import argparse
import json
import sys
from pathlib import Path

from skillguard.intake import inspect, record_review, review_matches
from skillguard.evidence import assess
from skillguard.catalog import load_catalog, recommend, prepare_scan
from skillguard.review import build_brief, record_decision, decision_matches


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("inspect", help="Inventory a staged skill directory")
    scan.add_argument("path", type=Path)
    evidence = commands.add_parser("assess", help="Evaluate two operator-staged scanner reports")
    evidence.add_argument("path", type=Path)
    evidence.add_argument("evidence_dir", type=Path)
    review = commands.add_parser("record-review", help="Record a human review, not an install")
    review.add_argument("path", type=Path)
    review.add_argument("--report-sha256", required=True)
    review.add_argument("--reviewer", required=True)
    verify = commands.add_parser("verify-review", help="Check a local receipt against current bytes")
    verify.add_argument("path", type=Path)
    verify.add_argument("receipt", type=Path)
    discover = commands.add_parser("recommend", help="Rank curated catalog metadata only")
    discover.add_argument("catalog", type=Path)
    discover.add_argument("goal")

    def selection_fields(command):
        command.add_argument("catalog", type=Path)
        command.add_argument("candidate_id")
        command.add_argument("path", type=Path)
        command.add_argument("--role", required=True)

    plan = commands.add_parser("scan-plan", help="Bind a staged candidate to a manual inspection plan")
    selection_fields(plan)
    brief = commands.add_parser("review-brief", help="Build a bounded human review overview")
    selection_fields(brief)
    brief.add_argument("evidence_dir", type=Path)
    decision = commands.add_parser("record-decision", help="Record a local review decision only")
    selection_fields(decision)
    decision.add_argument("evidence_dir", type=Path)
    decision.add_argument("--brief-sha256", required=True)
    decision.add_argument("--reviewer", required=True)
    decision.add_argument("--decision", required=True, choices=["approve_for_further_review", "reject", "defer"])
    match = commands.add_parser("verify-decision", help="Recompute and compare a local decision")
    selection_fields(match)
    match.add_argument("evidence_dir", type=Path)
    match.add_argument("receipt", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "recommend":
            print(json.dumps({"recommendations": recommend(load_catalog(args.catalog), args.goal),
                              "installation_authorized": False}, indent=2))
            return 0
        if args.command in {"scan-plan", "review-brief", "record-decision", "verify-decision"}:
            catalog = load_catalog(args.catalog)
            selection = (catalog, args.candidate_id, args.path, args.role)
            if args.command == "scan-plan":
                result = prepare_scan(*selection)
            elif args.command == "review-brief":
                result = build_brief(*selection, args.evidence_dir)
            elif args.command == "record-decision":
                result = record_decision(*selection, args.evidence_dir, args.brief_sha256,
                                         args.reviewer, args.decision)
            else:
                with args.receipt.open("r", encoding="utf-8") as source:
                    raw = source.read(16385)
                if len(raw) > 16384:
                    raise ValueError("Receipt too large")
                valid = decision_matches(*selection, args.evidence_dir, json.loads(raw))
                print(json.dumps({"evidence_matches": valid, "installation_authorized": False}))
                return 0 if valid else 2
            print(json.dumps(result, indent=2))
            return 2 if result.get("disposition") == "BLOCKED" else 0
        if args.command == "inspect":
            report = inspect(args.path)
            print(json.dumps(report, indent=2))
            return 2 if report["disposition"] == "BLOCKED" else 0
        if args.command == "assess":
            report = assess(args.path, args.evidence_dir)
            print(json.dumps(report, indent=2))
            return 2 if report["disposition"] == "BLOCKED" else 0
        if args.command == "record-review":
            print(json.dumps(record_review(args.path, args.report_sha256, args.reviewer), indent=2))
            return 0
        with args.receipt.open("r", encoding="utf-8") as source:
            raw = source.read(16385)
        if len(raw) > 16384:
            raise ValueError("Receipt too large")
        receipt = json.loads(raw)
        valid = review_matches(args.path, receipt)
        print(json.dumps({"evidence_matches": valid, "installation_authorized": False}))
        return 0 if valid else 2
    except (ValueError, OSError, RecursionError):
        # Do not echo untrusted content or path details from a parsing failure.
        print("SkillGuard could not complete the requested operation.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
