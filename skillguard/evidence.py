"""Read-only adapters for operator-staged scanner evidence (SARIF 2.1.0).

Never launch a scanner or execute a candidate. Report provenance is asserted by
the trusted local operator, not cryptographically authenticated by this lab.
"""
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from skillguard.intake import digest, inspect

SCHEMA = "skillguard-evidence-v1"
# Explicit compatibility pins; these are not security endorsements.
SCANNERS = {
    "cisco": ("skill-scanner", "2.3.3"),
    "nvidia": ("skillspector", "2.13.8"),
}
REPORT_LIMIT = 1024 * 1024
MAX_RESULTS = 256
ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
LEVEL = {"note": "low", "warning": "medium", "error": "high"}


class EvidenceError(ValueError):
    pass


def _unique_pairs(pairs):
    output = {}
    for name, value in pairs:
        if name in output:
            raise EvidenceError("duplicate_json_key")
        output[name] = value
    return output


def _read_json(directory_fd, name, limit=REPORT_LIMIT):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise EvidenceError("invalid_evidence_file")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if (len(data) > limit or info.st_size != len(data)
            or (info.st_mtime_ns, info.st_ctime_ns, info.st_size)
            != (after.st_mtime_ns, after.st_ctime_ns, after.st_size)):
        raise EvidenceError("evidence_changed_or_oversize")
    return (json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs),
            hashlib.sha256(data).hexdigest())


def _severity(result, rules):
    options = []
    level = result.get("level")
    if level is not None:
        if level not in LEVEL:
            raise EvidenceError("unrecognized_result_level")
        options.append(LEVEL[level])
    for props in (result.get("properties", {}), rules.get(result["ruleId"], {})):
        if "severity" in props:
            severity = props["severity"]
            if not isinstance(severity, str) or severity.casefold() not in ORDER:
                raise EvidenceError("unrecognized_severity")
            options.append(severity.casefold())
    if not options:
        raise EvidenceError("missing_severity")
    return max(options, key=ORDER.__getitem__)


def normalize_sarif(scanner, document):
    """Accept a narrow, version-checked SARIF profile; preserve conservative severity."""
    expected_name, expected_version = SCANNERS[scanner]
    if document["version"] != "2.1.0" or len(document["runs"]) != 1:
        raise EvidenceError("unsupported_sarif_profile")
    run = document["runs"][0]
    driver = run["tool"]["driver"]
    if (driver["name"].casefold() != expected_name
            or driver["version"] != expected_version
            or ("semanticVersion" in driver and driver["semanticVersion"] != expected_version)):
        raise EvidenceError("unexpected_scanner_or_version")
    if "invocations" in run:
        invocations = run["invocations"]
        if not isinstance(invocations, list) or not invocations:
            raise EvidenceError("unknown_invocation_status")
        if any(item.get("executionSuccessful") is not True for item in invocations):
            raise EvidenceError("scanner_execution_incomplete")
        for invocation in invocations:
            for key in ("toolExecutionNotifications", "toolConfigurationNotifications"):
                if any(note.get("level") in {"warning", "error"}
                       for note in invocation.get(key, [])):
                    raise EvidenceError("scanner_reported_diagnostic")
    results = run["results"]
    if not isinstance(results, list) or len(results) > MAX_RESULTS:
        raise EvidenceError("invalid_result_count")
    rules = {}
    descriptors = driver.get("rules", [])
    if not isinstance(descriptors, list) or len(descriptors) > 1024:
        raise EvidenceError("invalid_rule_inventory")
    for rule in descriptors:
        rule_id = rule["id"]
        if rule_id in rules:
            raise EvidenceError("duplicate_rule_id")
        rules[rule_id] = rule.get("properties", {})
    normalized = []
    for index, result in enumerate(results):
        if result.get("kind", "fail") not in {"fail", "review"}:
            raise EvidenceError("unsupported_result_kind")
        rule_id = result["ruleId"]
        if not isinstance(rule_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", rule_id):
            raise EvidenceError("invalid_rule_id")
        # Do not honor vendor suppression flags or copy arbitrary report text
        # into the assistant's instruction context. Raw evidence stays local.
        normalized.append({"scanner": scanner, "run_index": 0, "result_index": index,
                           "rule_id": rule_id, "severity": _severity(result, rules)})
    return normalized


def assess(candidate: Path, evidence_dir: Path) -> dict:
    """Assess offline evidence. No candidate activation, even with two clean reports."""
    intake = inspect(candidate)
    findings = []
    scanners = []
    blockers = []
    if intake["disposition"] != "MANUAL_REVIEW_REQUIRED":
        blockers.append("intake_blocked")
    if not blockers:
        try:
            fd = os.open(evidence_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                manifest, manifest_sha = _read_json(fd, "manifest.json")
                if (manifest.get("schema") != SCHEMA
                        or manifest.get("artifact_sha256") != intake["artifact_sha256"]
                        or manifest.get("intake_report_sha256") != intake["report_sha256"]
                        or manifest.get("files") != intake["files"]):
                    raise EvidenceError("artifact_or_intake_mismatch")
                receipts = manifest["scanners"]
                if not isinstance(receipts, dict) or set(receipts) != set(SCANNERS):
                    raise EvidenceError("required_scanner_missing_or_extra")
                for name, (_, version) in SCANNERS.items():
                    try:
                        receipt = receipts[name]
                        if (receipt.get("version") != version
                                or receipt.get("mode") != "static_only"
                                or receipt.get("coverage_complete") is not True
                                or type(receipt.get("exit_code")) is not int
                                or receipt["exit_code"] != 0):
                            raise EvidenceError("scanner_not_complete")
                        doc, raw_sha = _read_json(fd, name + ".sarif")
                        if raw_sha != receipt.get("sarif_sha256"):
                            raise EvidenceError("report_bytes_mismatch")
                        findings.extend(normalize_sarif(name, doc))
                        scanners.append({"scanner": name, "version": version, "status": "imported",
                                         "sarif_sha256": raw_sha, "manifest_sha256": manifest_sha,
                                         "provenance": "operator_asserted_unverified"})
                    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                        blockers.append(name + "_evidence_invalid_or_incomplete")
                        scanners.append({"scanner": name, "version": version, "status": "incomplete"})
            finally:
                os.close(fd)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            blockers.append("evidence_manifest_invalid_or_incomplete")
    if any(ORDER[item["severity"]] >= ORDER["high"] for item in findings):
        blockers.append("high_or_critical_finding")
    # Recheck candidate bytes after evidence parsing. Does not promise an atomic
    # snapshot against a hostile live filesystem.
    if inspect(candidate)["report_sha256"] != intake["report_sha256"]:
        blockers.append("candidate_changed")
    assessment = {
        "schema": SCHEMA,
        "artifact_sha256": intake["artifact_sha256"],
        "intake_report_sha256": intake["report_sha256"],
        "scanner_evidence": scanners,
        "findings": findings,
        "blockers": blockers,
        "disposition": "BLOCKED" if blockers else "MANUAL_REVIEW_REQUIRED",
        "installation_authorized": False,
        "limitations": [
            "Evidence was imported, not independently executed or authenticated.",
            "No scan proves absence of malicious behavior; semantic analysis is not run.",
            "The scanner reports are operator-asserted and not signed attestations.",
        ],
    }
    assessment["assessment_sha256"] = digest(assessment)
    return assessment
