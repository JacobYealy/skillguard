import contextlib
import io
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from skillguard.cli import main
from skillguard.evidence import SCANNERS, SCHEMA, assess
from skillguard.intake import inspect


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.candidate = root / "candidate"
        self.evidence = root / "evidence"
        self.candidate.mkdir()
        self.evidence.mkdir()
        (self.candidate / "SKILL.md").write_text("Synthetic marketing plan.")
        intake = inspect(self.candidate)
        self.manifest = {
            "schema": SCHEMA,
            "artifact_sha256": intake["artifact_sha256"],
            "intake_report_sha256": intake["report_sha256"],
            "files": intake["files"],
            "scanners": {},
        }
        for key, (driver, version) in SCANNERS.items():
            self.manifest["scanners"][key] = {
                "version": version, "mode": "static_only",
                "coverage_complete": True, "exit_code": 0,
            }
            self.save_report(key, {"version": "2.1.0", "runs": [{
                "tool": {"driver": {"name": driver, "version": version}},
                "invocations": [{"executionSuccessful": True}],
                "results": [],
            }]})

    def save_manifest(self):
        (self.evidence / "manifest.json").write_text(json.dumps(self.manifest))

    def save_report(self, name, body):
        data = json.dumps(body).encode()
        (self.evidence / (name + ".sarif")).write_bytes(data)
        self.manifest["scanners"][name]["sarif_sha256"] = hashlib.sha256(data).hexdigest()
        self.save_manifest()

    def report(self, name):
        return json.loads((self.evidence / (name + ".sarif")).read_text())

    def check(self):
        return assess(self.candidate, self.evidence)

    def test_two_complete_imports_still_require_review(self):
        result = self.check()
        self.assertEqual(result["disposition"], "MANUAL_REVIEW_REQUIRED")
        self.assertFalse(result["installation_authorized"])
        self.assertTrue(all(x["status"] == "imported" for x in result["scanner_evidence"]))
        self.assertEqual(result, self.check())

    def test_cli_exit_status_tracks_disposition(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["assess", str(self.candidate), str(self.evidence)]), 0)
        self.assertFalse(json.loads(output.getvalue())["installation_authorized"])
        (self.evidence / "nvidia.sarif").unlink()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["assess", str(self.candidate), str(self.evidence)]), 2)

    def test_missing_report_blocks(self):
        (self.evidence / "nvidia.sarif").unlink()
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_failed_scanner_blocks_even_with_no_findings(self):
        self.manifest["scanners"]["cisco"]["exit_code"] = 2
        self.save_manifest()
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_partial_coverage_blocks(self):
        self.manifest["scanners"]["nvidia"]["coverage_complete"] = False
        self.save_manifest()
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_finding_in_either_scanner_blocks(self):
        doc = self.report("cisco")
        doc["runs"][0]["results"] = [{"ruleId": "synthetic-finding", "level": "error"}]
        self.save_report("cisco", doc)
        result = self.check()
        self.assertEqual(result["disposition"], "BLOCKED")
        self.assertIn("high_or_critical_finding", result["blockers"])

    def test_more_severe_vendor_label_wins(self):
        doc = self.report("nvidia")
        doc["runs"][0]["results"] = [{"ruleId": "synthetic-finding", "level": "note",
                                     "properties": {"severity": "CRITICAL"}}]
        self.save_report("nvidia", doc)
        self.assertEqual(self.check()["findings"][0]["severity"], "critical")
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_report_text_not_copied(self):
        doc = self.report("cisco")
        doc["runs"][0]["results"] = [{"ruleId": "fixture", "level": "warning",
                                      "message": {"text": "UNTRUSTED REPORT CONTENT"}}]
        self.save_report("cisco", doc)
        result = self.check()
        self.assertNotIn("UNTRUSTED REPORT CONTENT", json.dumps(result))
        self.assertEqual(result["disposition"], "MANUAL_REVIEW_REQUIRED")

    def test_wrong_tool_identity_blocks(self):
        doc = self.report("cisco")
        doc["runs"][0]["tool"]["driver"]["name"] = "another-scanner"
        self.save_report("cisco", doc)
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_candidate_change_blocks(self):
        (self.candidate / "SKILL.md").write_text("Updated synthetic marketing plan.")
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_changed_sarif_bytes_blocks(self):
        with (self.evidence / "nvidia.sarif").open("ab") as stream:
            stream.write(b" ")
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_incomplete_invocation_blocks(self):
        doc = self.report("nvidia")
        doc["runs"][0]["invocations"][0]["executionSuccessful"] = False
        self.save_report("nvidia", doc)
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_malformed_or_unknown_severity_blocks(self):
        doc = self.report("cisco")
        doc["runs"][0]["results"] = [{"ruleId": "fixture", "level": "warning",
                                     "properties": {"severity": "unknown"}}]
        self.save_report("cisco", doc)
        self.assertEqual(self.check()["disposition"], "BLOCKED")

    def test_suppression_does_not_make_high_finding_safe(self):
        doc = self.report("nvidia")
        doc["runs"][0]["results"] = [{"ruleId": "fixture", "level": "error",
                                     "suppressions": [{"kind": "external"}]}]
        self.save_report("nvidia", doc)
        self.assertEqual(self.check()["disposition"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
