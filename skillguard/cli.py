"""CLI for local, non-executing skill intake and review receipts."""
import argparse
import json
import sys
from pathlib import Path

from skillguard.intake import inspect, record_review, review_matches
from skillguard.evidence import assess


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
    args = parser.parse_args(argv)
    try:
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
    except (ValueError, OSError):
        # Do not echo untrusted content or path details from a parsing failure.
        print("SkillGuard could not complete the requested operation.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
