"""Disposable, synthetic end-to-end review and assignment demonstration."""
import hashlib
import json
import secrets
import tempfile
from pathlib import Path

from skillguard.assignment import AssignmentRegistry
from skillguard.catalog import load_catalog
from skillguard.evidence import SCHEMA, SCANNERS
from skillguard.intake import inspect
from skillguard.review import build_brief

ROLE = "marketing-agent"
CANDIDATE = "fixture-marketing"
REVIEWER = "demo-reviewer"


def fixture(root: Path):
    """Produce inert local inputs, explicitly not reports from real scanner runs."""
    candidate = root / "candidate"
    evidence = root / "evidence"
    candidate.mkdir()
    evidence.mkdir()
    (candidate / "SKILL.md").write_text("Fictional marketing plan fixture. No tools.")
    intake = inspect(candidate)
    catalog = root / "catalog.json"
    catalog.write_text(json.dumps({"schema": "skillguard-catalog-v1", "candidates": [{
        "id": CANDIDATE, "title": "Example marketing plan", "description": "Private draft fixture",
        "tags": ["marketing"], "declared_capabilities": ["read"],
        "source": {"kind": "local-fixture", "label": "synthetic-demo", "revision": "v1"},
        "artifact_sha256": intake["artifact_sha256"],
    }]}))
    manifest = {
        "schema": SCHEMA, "artifact_sha256": intake["artifact_sha256"],
        "intake_report_sha256": intake["report_sha256"], "files": intake["files"],
        "scanners": {},
    }
    for name, (driver, version) in SCANNERS.items():
        raw = json.dumps({"version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": driver, "version": version}},
            "invocations": [{"executionSuccessful": True}], "results": [],
        }]}).encode()
        (evidence / (name + ".sarif")).write_bytes(raw)
        manifest["scanners"][name] = {
            "version": version, "mode": "static_only", "coverage_complete": True,
            "exit_code": 0, "sarif_sha256": hashlib.sha256(raw).hexdigest(),
        }
    (evidence / "manifest.json").write_text(json.dumps(manifest))

    def current():
        return build_brief(load_catalog(catalog), CANDIDATE, candidate, ROLE, evidence)

    return current, candidate, evidence, catalog


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="skillguard-assignment-demo-") as directory:
        root = Path(directory)
        current, _, _, _ = fixture(root)
        registry = AssignmentRegistry(root / "registry.sqlite", secrets.token_bytes(32),
                                      {REVIEWER: frozenset({ROLE})})
        brief = current()
        print("SYNTHETIC FIXTURES ONLY — no real vendor scan ran; no installation is possible.")
        print(json.dumps(brief, indent=2))
        try:
            consent = input("Type REVIEW to record a simulated assignment, or anything else to stop: ")
        except EOFError:
            consent = ""
        if consent != "REVIEW":
            print("Stopped without recording an assignment.")
            return 0
        token = registry.issue_for_review(current, brief["brief_sha256"], trusted_reviewer=REVIEWER)
        print(registry.assign(token, current))
        print(registry.status(ROLE, CANDIDATE, current))
        print(registry.revoke(ROLE, CANDIDATE, trusted_reviewer=REVIEWER))
        print(registry.status(ROLE, CANDIDATE, current))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
