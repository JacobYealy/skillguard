"""Bounded read-only intake; never imports, executes or activates candidate files."""
import hashlib
import json
import os
import stat
from pathlib import Path

SCHEMA = "skillguard-intake-v1"
MAX_ENTRIES = 128
MAX_DEPTH = 8
MAX_FILE = 256 * 1024
MAX_TOTAL = 1024 * 1024
TEXT_TYPES = {".md", ".txt"}


def digest(value):
    data = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def inspect(root: Path) -> dict:
    """Inspect a local directory selected by the operator; treat its bytes as data."""
    files = []
    findings = []
    entries = 0
    total = 0
    manifest_seen = False

    def flag(path, code, severity="block"):
        findings.append({"path": path, "code": code, "severity": severity})

    def visit(directory_fd, prefix="", depth=0):
        nonlocal entries, total, manifest_seen
        if depth > MAX_DEPTH:
            flag(prefix, "depth_limit")
            return
        # Do not materialize an unbounded directory listing.
        with os.scandir(directory_fd) as iterator:
            for entry in iterator:
                entries += 1
                path = f"{prefix}/{entry.name}" if prefix else entry.name
                if entries > MAX_ENTRIES:
                    flag(prefix or ".", "entry_limit")
                    return
                try:
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):
                        flag(path, "symbolic_link")
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                        dir_fd=directory_fd)
                        try:
                            visit(child, path, depth + 1)
                        finally:
                            os.close(child)
                        if entries > MAX_ENTRIES:
                            return
                        continue
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        flag(path, "unsupported_file_type")
                        continue
                    if info.st_size > MAX_FILE or total + info.st_size > MAX_TOTAL:
                        flag(path, "byte_limit")
                        continue
                    fd = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=directory_fd)
                    with os.fdopen(fd, "rb") as stream:
                        first = os.fstat(stream.fileno())
                        if not stat.S_ISREG(first.st_mode) or first.st_nlink != 1:
                            flag(path, "unsupported_file_type")
                            continue
                        if first.st_size > MAX_FILE or total + first.st_size > MAX_TOTAL:
                            flag(path, "byte_limit")
                            continue
                        data = stream.read(min(MAX_FILE, MAX_TOTAL - total) + 1)
                        last = os.fstat(stream.fileno())
                    if len(data) > MAX_FILE or total + len(data) > MAX_TOTAL:
                        flag(path, "byte_limit")
                        continue
                    if (first.st_size != len(data) or first.st_size != last.st_size
                            or first.st_mtime_ns != last.st_mtime_ns
                            or first.st_ctime_ns != last.st_ctime_ns):
                        flag(path, "file_changed_during_read")
                        continue
                    total += len(data)
                    executable = bool(first.st_mode & 0o111)
                    files.append({"path": path, "size": len(data), "executable": executable,
                                  "sha256": hashlib.sha256(data).hexdigest()})
                    if executable or Path(path).suffix.lower() not in TEXT_TYPES:
                        flag(path, "outside_text_only_intake")
                        continue
                    try:
                        text = data.decode("utf-8")
                    except UnicodeDecodeError:
                        flag(path, "not_utf8_text")
                        continue
                    if "\x00" in text:
                        flag(path, "not_plain_text")
                        continue
                    if path == "SKILL.md":
                        manifest_seen = bool(text.strip())
                except OSError:
                    flag(path, "read_failed")

    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW"):
        flag(".", "unsupported_platform")
    else:
        try:
            root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                visit(root_fd)
            finally:
                os.close(root_fd)
        except OSError:
            flag(".", "bundle_unavailable")

    if not manifest_seen:
        flag("SKILL.md", "missing_or_empty_manifest")
    files.sort(key=lambda item: item["path"])
    findings.sort(key=lambda item: (item["path"], item["code"]))
    report = {
        "schema": SCHEMA,
        "artifact_sha256": digest(files),
        "files": files,
        "findings": findings,
        "coverage": {
            "inventory": "incomplete_or_unsupported" if findings else "bounded_text_inventory",
            "semantic_analysis": "not_run",
            "malware_analysis": "not_run",
            "dependencies": "not_evaluated",
        },
        "disposition": "BLOCKED" if findings else "MANUAL_REVIEW_REQUIRED",
        "limitations": [
            "This is a text-only intake policy, not a malware safety determination.",
            "Skill instructions and requested capabilities need independent human review.",
            "No candidate content was executed or installed.",
        ],
    }
    report["report_sha256"] = digest(report)
    return report


def record_review(root: Path, expected_report: str, reviewer: str) -> dict:
    """Record a local operator's review of the exact current report; never install."""
    report = inspect(root)
    if report["disposition"] != "MANUAL_REVIEW_REQUIRED":
        raise ValueError("Bundle is blocked by intake policy")
    if report["report_sha256"] != expected_report:
        raise ValueError("Report changed; inspect again before reviewing")
    if not reviewer.strip() or len(reviewer) > 100:
        raise ValueError("A bounded reviewer label is required")
    receipt = {
        "schema": "skillguard-review-v1",
        "artifact_sha256": report["artifact_sha256"],
        "report_sha256": report["report_sha256"],
        "reviewer_label": reviewer,
        "decision": "review_recorded",
        "installation_authorized": False,
        "limitations": "Local, unauthenticated demonstration receipt. Not a security attestation.",
    }
    return receipt


def review_matches(root: Path, receipt: dict) -> bool:
    """Check that the captured evidence still matches; not proof of reviewer identity."""
    report = inspect(root)
    return (
        isinstance(receipt, dict)
        and receipt.get("schema") == "skillguard-review-v1"
        and receipt.get("decision") == "review_recorded"
        and receipt.get("installation_authorized") is False
        and report["disposition"] == "MANUAL_REVIEW_REQUIRED"
        and receipt.get("artifact_sha256") == report["artifact_sha256"]
        and receipt.get("report_sha256") == report["report_sha256"]
    )
