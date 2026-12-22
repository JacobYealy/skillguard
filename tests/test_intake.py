import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from skillguard.intake import inspect, record_review, review_matches, MAX_FILE, MAX_ENTRIES
from skillguard.cli import main


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "candidate"
        self.root.mkdir()
        (self.root / "SKILL.md").write_text("---\nname: example\n---\nDraft a plan.\n")

    def test_text_remains_manual_review(self):
        first = inspect(self.root)
        self.assertEqual(first["disposition"], "MANUAL_REVIEW_REQUIRED")
        self.assertEqual(first["coverage"]["malware_analysis"], "not_run")
        self.assertEqual(first, inspect(self.root))

    def test_every_nested_file_is_hashed(self):
        folder = self.root / "references"
        folder.mkdir()
        (folder / "guide.txt").write_text("Synthetic reference")
        report = inspect(self.root)
        self.assertEqual([f["path"] for f in report["files"]],
                         ["SKILL.md", "references/guide.txt"])

    def test_changed_bytes_invalidate_review(self):
        report = inspect(self.root)
        receipt = record_review(self.root, report["report_sha256"], "operator")
        self.assertFalse(receipt["installation_authorized"])
        self.assertTrue(review_matches(self.root, receipt))
        (self.root / "SKILL.md").write_text("Changed synthetic instructions")
        self.assertFalse(review_matches(self.root, receipt))
        with self.assertRaises(ValueError):
            record_review(self.root, report["report_sha256"], "operator")

    def test_unsupported_file_blocks_review(self):
        (self.root / "helper.py").write_text("# inert synthetic placeholder\n")
        report = inspect(self.root)
        self.assertEqual(report["disposition"], "BLOCKED")
        with self.assertRaises(ValueError):
            record_review(self.root, report["report_sha256"], "operator")

    def test_link_is_not_followed(self):
        other = Path(self.temp.name) / "outside.txt"
        other.write_text("Outside fixture")
        (self.root / "link.txt").symlink_to(other)
        report = inspect(self.root)
        self.assertEqual(report["disposition"], "BLOCKED")
        self.assertNotIn("link.txt", [f["path"] for f in report["files"]])

    def test_hard_link_is_blocked(self):
        other = Path(self.temp.name) / "outside.txt"
        other.write_text("Outside fixture")
        os.link(other, self.root / "link.txt")
        report = inspect(self.root)
        self.assertEqual(report["disposition"], "BLOCKED")
        self.assertNotIn("link.txt", [f["path"] for f in report["files"]])

    def test_root_symlink_is_blocked(self):
        alias = Path(self.temp.name) / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.assertEqual(inspect(alias)["disposition"], "BLOCKED")

    def test_missing_manifest_blocks(self):
        (self.root / "SKILL.md").unlink()
        self.assertEqual(inspect(self.root)["disposition"], "BLOCKED")

    def test_oversized_file_blocks(self):
        (self.root / "large.txt").write_bytes(b"A" * (MAX_FILE + 1))
        self.assertEqual(inspect(self.root)["disposition"], "BLOCKED")

    def test_binary_text_blocks(self):
        (self.root / "binary.txt").write_bytes(b"\x00")
        self.assertEqual(inspect(self.root)["disposition"], "BLOCKED")

    def test_executable_bit_change_blocks(self):
        report = inspect(self.root)
        receipt = record_review(self.root, report["report_sha256"], "operator")
        (self.root / "SKILL.md").chmod(0o755)
        self.assertEqual(inspect(self.root)["disposition"], "BLOCKED")
        self.assertFalse(review_matches(self.root, receipt))

    def test_entry_limit_blocks(self):
        for i in range(MAX_ENTRIES):
            (self.root / f"source-{i}.txt").touch()
        self.assertEqual(inspect(self.root)["disposition"], "BLOCKED")

    def test_cli_review_flow(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(main(["inspect", str(self.root)]), 0)
        report = json.loads(buffer.getvalue())
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(main(["record-review", str(self.root),
                                   "--report-sha256", report["report_sha256"],
                                   "--reviewer", "fixture-operator"]), 0)
        receipt = Path(self.temp.name) / "receipt.json"
        receipt.write_text(buffer.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["verify-review", str(self.root), str(receipt)]), 0)
            (self.root / "extra.txt").write_text("New fixture")
            self.assertEqual(main(["verify-review", str(self.root), str(receipt)]), 2)


if __name__ == "__main__":
    unittest.main()
