import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from skillguard.catalog import load_catalog, recommend, prepare_scan
from skillguard.evidence import SCHEMA, SCANNERS
from skillguard.intake import inspect
from skillguard.review import build_brief, record_decision, decision_matches


class CatalogReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.candidate = root / "candidate"
        self.candidate.mkdir()
        (self.candidate / "SKILL.md").write_text("Draft a synthetic marketing plan.")
        self.evidence = root / "evidence"
        self.evidence.mkdir()
        intake = inspect(self.candidate)
        self.catalog_path = root / "catalog.json"
        self.catalog_doc = {"schema": "skillguard-catalog-v1", "candidates": [
            {"id": "marketing", "title": "Marketing", "description": "Draft marketing plan",
             "tags": ["marketing"], "declared_capabilities": ["read"],
             "source": {"kind": "local-fixture", "label": "example", "revision": "v1"},
             "artifact_sha256": intake["artifact_sha256"]},
            {"id": "research", "title": "Research", "description": "Summarize research",
             "tags": ["research"], "declared_capabilities": ["read"],
             "source": {"kind": "local-fixture", "label": "example", "revision": "v1"},
             "artifact_sha256": "0" * 64},
        ]}
        self.save_catalog()
        self.manifest = {
            "schema": SCHEMA, "artifact_sha256": intake["artifact_sha256"],
            "intake_report_sha256": intake["report_sha256"], "files": intake["files"],
            "scanners": {},
        }
        for scanner, (driver, version) in SCANNERS.items():
            payload = json.dumps({"version": "2.1.0", "runs": [{
                "tool": {"driver": {"name": driver, "version": version}},
                "invocations": [{"executionSuccessful": True}], "results": [],
            }]}).encode()
            (self.evidence / (scanner + ".sarif")).write_bytes(payload)
            self.manifest["scanners"][scanner] = {
                "version": version, "mode": "static_only", "coverage_complete": True,
                "exit_code": 0, "sarif_sha256": hashlib.sha256(payload).hexdigest(),
            }
        self.save_manifest()

    def save_catalog(self):
        self.catalog_path.write_text(json.dumps(self.catalog_doc))

    def save_manifest(self):
        (self.evidence / "manifest.json").write_text(json.dumps(self.manifest))

    def catalog(self):
        return load_catalog(self.catalog_path)

    def args(self, role="marketing-agent"):
        return (self.catalog(), "marketing", self.candidate, role, self.evidence)

    def brief(self):
        return build_brief(*self.args())

    def receipt(self):
        return record_decision(*self.args(), self.brief()["brief_sha256"], "operator",
                               "approve_for_further_review")

    def test_recommendation_is_relevance_only(self):
        result = recommend(self.catalog(), "marketing plan")
        self.assertEqual(result[0]["candidate"]["id"], "marketing")
        self.assertEqual(result[0]["security_state"], "UNASSESSED")
        self.assertEqual(recommend(self.catalog(), "nothing-related"), [])

    def test_preflight_never_executes_or_authorizes(self):
        plan = prepare_scan(*self.args()[:-1])
        self.assertEqual(plan["execution_status"], "not_run")
        self.assertEqual(plan["disposition"], "READY_FOR_MANUAL_INSPECTION")
        self.assertFalse(plan["installation_authorized"])
        self.assertEqual(set(plan["required_scanners"]), {"cisco", "nvidia"})

    def test_different_artifact_blocks_even_if_catalog_relevant(self):
        (self.candidate / "SKILL.md").write_text("Updated fixture")
        self.assertEqual(prepare_scan(*self.args()[:-1])["disposition"], "BLOCKED")

    def test_duplicate_entry_and_mutable_github_ref_rejected(self):
        self.catalog_doc["candidates"].append(self.catalog_doc["candidates"][0])
        self.save_catalog()
        with self.assertRaises(ValueError):
            self.catalog()
        self.catalog_doc["candidates"].pop()
        self.catalog_doc["candidates"][0]["source"] = {
            "kind": "github", "repository": "example/skill", "revision": "main",
        }
        self.save_catalog()
        with self.assertRaises(ValueError):
            self.catalog()

    def test_brief_binds_two_reports_destination_and_artifact(self):
        brief = self.brief()
        self.assertEqual(brief["disposition"], "MANUAL_REVIEW_REQUIRED")
        self.assertFalse(brief["installation_authorized"])
        self.assertEqual(len(brief["scanner_assessment"]["scanner_evidence"]), 2)
        decision = self.receipt()
        self.assertTrue(decision_matches(*self.args(), decision))
        self.assertFalse(decision["installation_authorized"])
        self.assertFalse(decision_matches(*self.args("other-agent"), decision))

    def test_permission_capability_changes_require_new_decision(self):
        receipt = self.receipt()
        self.catalog_doc["candidates"][0]["declared_capabilities"] = ["read", "write"]
        self.save_catalog()
        self.assertFalse(decision_matches(*self.args(), receipt))

    def test_missing_evidence_blocks_approval_but_can_record_rejection(self):
        (self.evidence / "cisco.sarif").unlink()
        brief = self.brief()
        self.assertEqual(brief["disposition"], "BLOCKED")
        with self.assertRaises(ValueError):
            record_decision(*self.args(), brief["brief_sha256"], "operator",
                            "approve_for_further_review")
        rejection = record_decision(*self.args(), brief["brief_sha256"], "operator", "reject")
        self.assertEqual(rejection["decision"], "reject")
        self.assertFalse(rejection["installation_authorized"])

    def test_report_change_invalidates_earlier_decision(self):
        receipt = self.receipt()
        doc = self.evidence / "nvidia.sarif"
        updated = doc.read_bytes() + b" "
        doc.write_bytes(updated)
        self.manifest["scanners"]["nvidia"]["sarif_sha256"] = hashlib.sha256(updated).hexdigest()
        self.save_manifest()
        self.assertFalse(decision_matches(*self.args(), receipt))


if __name__ == "__main__":
    unittest.main()
