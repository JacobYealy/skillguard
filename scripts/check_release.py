"""Verify a trusted CI source bundle and its exact digest before delivery."""
import hashlib
import sys
import tarfile
import tempfile
from pathlib import Path

MAX_ARCHIVE = 8 * 1024 * 1024
MAX_MEMBERS = 256


def verify(bundle: Path, hash_path: Path) -> None:
    if bundle.stat().st_size > MAX_ARCHIVE:
        raise ValueError("Archive exceeds release limit")
    expected = hash_path.read_text(encoding="ascii").strip()
    if hashlib.sha256(bundle.read_bytes()).hexdigest() != expected:
        raise ValueError("Archive digest mismatch")
    with tempfile.TemporaryDirectory(prefix="skillguard-ci-") as tmp:
        root = Path(tmp)
        total = 0
        seen = set()
        with tarfile.open(bundle, "r:") as archive:
            for index, member in enumerate(archive):
                path = Path(member.name)
                if (index >= MAX_MEMBERS or path.is_absolute()
                        or ".." in path.parts or path in seen
                        or not (member.isfile() or member.isdir())):
                    raise ValueError("Unexpected archive member")
                seen.add(path)
                total += member.size
                if total > MAX_ARCHIVE:
                    raise ValueError("Expanded archive exceeds limit")
                destination = root / path
                if member.isdir():
                    destination.mkdir(parents=True, exist_ok=True)
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError("Missing archived file")
                with source, destination.open("xb") as out:
                    out.write(source.read(MAX_ARCHIVE + 1))
        # The release verifier runs on the same trusted checkout; the workflow
        # separately tests unpacked candidate bytes in a clean runner directory.
        required = ["skillguard/evidence.py", "skillguard/intake.py",
                    "tests/test_evidence.py", "tests/test_intake.py"]
        if any(not (root / path).is_file() for path in required):
            raise ValueError("Incomplete source archive")


if __name__ == "__main__":
    verify(Path(sys.argv[1]), Path(sys.argv[2]))
    print("Source archive digest and bounded structure confirmed.")
