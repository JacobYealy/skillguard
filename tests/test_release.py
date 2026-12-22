import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from scripts.check_release import verify


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name) / "candidate.tar"
        self.digest = Path(self.temp.name) / "sha256.txt"

    def create_archive(self, extra=None):
        with tarfile.open(self.archive, "w") as archive:
            for name in ["skillguard/evidence.py", "skillguard/intake.py",
                         "tests/test_evidence.py", "tests/test_intake.py"]:
                content = b"# synthetic fixture"
                item = tarfile.TarInfo(name)
                item.size = len(content)
                archive.addfile(item, io.BytesIO(content))
            if extra:
                archive.addfile(extra)
        self.digest.write_text(hashlib.sha256(self.archive.read_bytes()).hexdigest())

    def test_exact_candidate_passes_structure_and_digest(self):
        self.create_archive()
        verify(self.archive, self.digest)

    def test_hash_mismatch_blocks(self):
        self.create_archive()
        self.digest.write_text("0" * 64)
        with self.assertRaises(ValueError):
            verify(self.archive, self.digest)

    def test_link_member_blocks_even_with_matching_hash(self):
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "skillguard/intake.py"
        self.create_archive(link)
        with self.assertRaises(ValueError):
            verify(self.archive, self.digest)
