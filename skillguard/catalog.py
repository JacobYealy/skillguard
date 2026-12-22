"""Curated, offline candidate metadata and a read-only scan-plan preflight."""
import json
import re
from pathlib import Path

from skillguard.evidence import SCANNERS
from skillguard.intake import digest, inspect

CATALOG_SCHEMA = "skillguard-catalog-v1"
MAX_CATALOG = 65536
CAPABILITIES = {"read", "write", "network", "shell", "unknown"}


def _bounded_text(value, size):
    if not isinstance(value, str) or not value.strip() or len(value) > size:
        raise ValueError("Invalid catalog text")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("Invalid catalog text")
    return value


def _identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value):
        raise ValueError("Invalid identifier")
    return value


def _hash(value, size):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{" + str(size) + "}", value):
        raise ValueError("Expected immutable digest")
    return value


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate catalog field")
        result[key] = value
    return result


def load_catalog(path: Path) -> dict:
    """Load metadata supplied by the operator; never discover URLs or read skill files."""
    with path.open("rb") as source:
        data = source.read(MAX_CATALOG + 1)
    if len(data) > MAX_CATALOG:
        raise ValueError("Catalog too large")
    raw = json.loads(data, object_pairs_hook=_unique_pairs)
    if not isinstance(raw, dict) or raw.get("schema") != CATALOG_SCHEMA:
        raise ValueError("Unknown catalog schema")
    entries = raw.get("candidates")
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid candidate list")
    validated = []
    seen = set()
    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("Invalid entry")
        key = _identifier(item.get("id"))
        if key in seen:
            raise ValueError("Duplicate candidate")
        seen.add(key)
        tags = item.get("tags")
        caps = item.get("declared_capabilities")
        if not isinstance(tags, list) or not 1 <= len(tags) <= 12:
            raise ValueError("Invalid tags")
        if (not isinstance(caps, list) or not caps
                or any(not isinstance(cap, str) or cap not in CAPABILITIES for cap in caps)):
            raise ValueError("Invalid capabilities")
        source = item.get("source")
        if not isinstance(source, dict):
            raise ValueError("Invalid source")
        kind = source.get("kind")
        if kind == "local-fixture":
            identity = {"kind": kind, "label": _bounded_text(source.get("label"), 100),
                        "revision": _bounded_text(source.get("revision"), 48)}
        elif kind == "github":
            repo = source.get("repository")
            if not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
                raise ValueError("Expected owner/repository")
            if any(part in {".", ".."} for part in repo.split("/")):
                raise ValueError("Invalid repository")
            identity = {"kind": kind, "repository": repo,
                        "revision": _hash(source.get("revision"), 40)}
        else:
            raise ValueError("Unsupported source")
        validated.append({
            "id": key,
            "title": _bounded_text(item.get("title"), 100),
            "description": _bounded_text(item.get("description"), 350),
            "tags": sorted({_bounded_text(tag, 40) for tag in tags}),
            "declared_capabilities": sorted(set(caps)),
            "source": identity,
            "artifact_sha256": _hash(item.get("artifact_sha256"), 64),
        })
    return {"schema": CATALOG_SCHEMA, "candidates": sorted(validated, key=lambda x: x["id"])}


def _tokens(text):
    return set(re.findall(r"[a-z0-9]+", text.casefold()))


def recommend(catalog: dict, goal: str) -> list[dict]:
    """Rank only relevance. Catalog presence and rank are never security evidence."""
    goal_words = _tokens(_bounded_text(goal, 256))
    ranked = []
    for entry in catalog["candidates"]:
        category = _tokens(" ".join(entry["tags"]))
        text = _tokens(entry["title"] + " " + entry["description"])
        score = 3 * len(goal_words & category) + len(goal_words & text)
        if score:
            ranked.append({"candidate": entry, "relevance_score": score,
                           "security_state": "UNASSESSED"})
    return sorted(ranked, key=lambda item: (-item["relevance_score"], item["candidate"]["id"]))[:5]


def prepare_scan(catalog: dict, candidate_id: str, staged: Path, role: str) -> dict:
    """Bind an explicitly selected catalog entry to the operator's staged folder."""
    role = _identifier(role)
    candidates = [entry for entry in catalog["candidates"] if entry["id"] == candidate_id]
    if len(candidates) != 1:
        raise ValueError("Select a known catalog candidate")
    candidate = candidates[0]
    intake = inspect(staged)
    blockers = []
    if intake["disposition"] != "MANUAL_REVIEW_REQUIRED":
        blockers.append("intake_blocked")
    if intake["artifact_sha256"] != candidate["artifact_sha256"]:
        blockers.append("catalog_artifact_mismatch")
    plan = {
        "schema": "skillguard-scan-plan-v1",
        "catalog_sha256": digest(catalog),
        "candidate": candidate,
        "destination_role": role,
        "artifact_sha256": intake["artifact_sha256"],
        "intake_report_sha256": intake["report_sha256"],
        "files": intake["files"],
        "required_scanners": {name: {"version": ver, "mode": "static_only"}
                              for name, (_, ver) in SCANNERS.items()},
        "blockers": blockers,
        "disposition": "BLOCKED" if blockers else "READY_FOR_MANUAL_INSPECTION",
        "execution_status": "not_run",
        "installation_authorized": False,
        "limitations": ["Source and capabilities are operator-supplied, not verified by catalog rank.",
                        "Run any native scanner only in an independently prepared isolated environment."],
    }
    plan["plan_sha256"] = digest(plan)
    return plan
