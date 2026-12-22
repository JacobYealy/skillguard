"""Assessment-bound local review briefs. These records never authorize activation."""
from pathlib import Path

from skillguard.catalog import prepare_scan
from skillguard.evidence import assess
from skillguard.intake import digest


def build_brief(catalog, candidate_id, staged: Path, role, evidence_dir: Path):
    plan = prepare_scan(catalog, candidate_id, staged, role)
    blockers = list(plan["blockers"])
    assessment = None
    if not blockers:
        assessment = assess(staged, evidence_dir)
        if (assessment["artifact_sha256"] != plan["artifact_sha256"]
                or assessment["intake_report_sha256"] != plan["intake_report_sha256"]):
            blockers.append("candidate_changed_since_preflight")
        blockers.extend(assessment["blockers"])
    brief = {
        "schema": "skillguard-review-brief-v1",
        "candidate": plan["candidate"],
        "catalog_sha256": plan["catalog_sha256"],
        "plan_sha256": plan["plan_sha256"],
        "artifact_sha256": plan["artifact_sha256"],
        "intake_report_sha256": plan["intake_report_sha256"],
        "destination_role": role,
        "declared_capabilities_unverified": plan["candidate"]["declared_capabilities"],
        "scanner_assessment": assessment,
        "blockers": blockers,
        "disposition": "BLOCKED" if blockers else "MANUAL_REVIEW_REQUIRED",
        "installation_authorized": False,
        "limitations": [
            "Review concerns the exact artifact, destination and imported assessment.",
            "Source credibility, capability enforcement and scanner provenance remain unverified.",
            "A local decision is not an authenticated approval or permission to install.",
        ],
    }
    brief["brief_sha256"] = digest(brief)
    return brief


def record_decision(catalog, candidate_id, staged: Path, role, evidence_dir: Path,
                    expected_brief: str, reviewer: str, decision: str):
    brief = build_brief(catalog, candidate_id, staged, role, evidence_dir)
    if brief["brief_sha256"] != expected_brief:
        raise ValueError("Brief changed; review again")
    if decision not in {"approve_for_further_review", "reject", "defer"}:
        raise ValueError("Unknown review decision")
    if decision == "approve_for_further_review" and brief["disposition"] != "MANUAL_REVIEW_REQUIRED":
        raise ValueError("A blocked assessment cannot be approved")
    if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 100:
        raise ValueError("Reviewer label required")
    assessment = brief["scanner_assessment"]
    result = {
        "schema": "skillguard-assessment-review-v1",
        "brief_sha256": brief["brief_sha256"],
        "artifact_sha256": brief["artifact_sha256"],
        "assessment_sha256": assessment["assessment_sha256"] if assessment else None,
        "destination_role": role,
        "reviewer_label": reviewer,
        "decision": decision,
        "installation_authorized": False,
        "limitations": "Local unauthenticated decision record; not an installation grant.",
    }
    return result


def decision_matches(catalog, candidate_id, staged: Path, role, evidence_dir: Path, receipt):
    if not isinstance(receipt, dict):
        return False
    try:
        expected = record_decision(catalog, candidate_id, staged, role, evidence_dir,
                                   receipt.get("brief_sha256"), receipt.get("reviewer_label"),
                                   receipt.get("decision"))
    except ValueError:
        return False
    return receipt == expected
