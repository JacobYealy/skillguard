"""Trusted-host simulation of approval and assignment, never real activation.

The host owns the review callback, role policy, SQLite database and HMAC key.
Only the host may call issue_for_review or revoke. No model-facing signing API.
"""
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from skillguard.intake import digest

TTL_SECONDS = 120
SCHEMA = "skillguard-simulated-assignment-v1"


class AssignmentDenied(ValueError):
    """The mock assignment is not permitted."""


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _is_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


class AssignmentRegistry:
    """Persistent mock records; no candidate bytes are copied, loaded or executed."""

    def __init__(self, database: Path, key: bytes, reviewer_roles: dict, *, clock=time.time):
        if not isinstance(key, bytes) or len(key) < 32:
            raise ValueError("A host-managed key of at least 32 bytes is required")
        self._database = database
        self._key = key
        # This mapping is controlled by the trusted host, never the candidate.
        self._reviewer_roles = reviewer_roles
        self._clock = clock
        with self._connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS registry (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1), id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS used_approvals (
                    nonce TEXT PRIMARY KEY
                );
                CREATE TABLE IF NOT EXISTS assignments (
                    role TEXT NOT NULL, candidate_id TEXT NOT NULL,
                    receipt TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(role, candidate_id)
                );
            """)
            db.execute("INSERT OR IGNORE INTO registry VALUES (1, ?)", (secrets.token_hex(16),))
            self._registry = db.execute("SELECT id FROM registry WHERE singleton = 1").fetchone()[0]

    @contextmanager
    def _connection(self):
        db = sqlite3.connect(self._database, timeout=5)
        try:
            with db:
                yield db
        finally:
            db.close()

    def _allows(self, reviewer, role):
        return role in self._reviewer_roles.get(reviewer, frozenset())

    def _sign(self, payload):
        return hmac.new(self._key, (SCHEMA + ":" + _json(payload)).encode("utf-8"),
                        hashlib.sha256).hexdigest()

    @staticmethod
    def _subject(brief):
        """Require a freshly computed review brief, never accept a stale display copy."""
        if (brief.get("schema") != "skillguard-review-brief-v1"
                or brief.get("disposition") != "MANUAL_REVIEW_REQUIRED"
                or brief.get("blockers") != []
                or brief.get("installation_authorized") is not False):
            raise AssignmentDenied("brief_blocked_or_incomplete")
        assessment = brief.get("scanner_assessment")
        if (not isinstance(assessment, dict)
                or assessment.get("disposition") != "MANUAL_REVIEW_REQUIRED"
                or assessment.get("blockers") != []
                or assessment.get("installation_authorized") is not False):
            raise AssignmentDenied("assessment_blocked_or_incomplete")
        if (not _is_hash(assessment.get("assessment_sha256"))
                or digest({k: v for k, v in assessment.items() if k != "assessment_sha256"})
                != assessment["assessment_sha256"]
                or not _is_hash(brief.get("brief_sha256"))
                or digest({k: v for k, v in brief.items() if k != "brief_sha256"})
                != brief["brief_sha256"]):
            raise AssignmentDenied("evidence_digest_invalid")
        if (not _is_hash(brief.get("artifact_sha256"))
                or assessment.get("artifact_sha256") != brief["artifact_sha256"]
                or assessment.get("intake_report_sha256") != brief.get("intake_report_sha256")):
            raise AssignmentDenied("artifact_mismatch")
        candidate = brief["candidate"]["id"]
        role = brief["destination_role"]
        if not all(isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value)
                   for value in (candidate, role)):
            raise AssignmentDenied("subject_invalid")
        return {
            "candidate_id": candidate,
            "role": role,
            "brief_sha256": brief["brief_sha256"],
            "artifact_sha256": brief["artifact_sha256"],
            "assessment_sha256": assessment["assessment_sha256"],
        }

    def _load_subject(self, load_brief):
        try:
            return self._subject(load_brief())
        except (KeyError, TypeError, AttributeError, OSError, ValueError) as exc:
            raise AssignmentDenied("current_review_unavailable") from exc

    def issue_for_review(self, load_brief, expected_brief, *, trusted_reviewer):
        """Call only after a trusted human reviews the exact brief and opts in."""
        subject = self._load_subject(load_brief)
        if subject["brief_sha256"] != expected_brief:
            raise AssignmentDenied("review_changed")
        if not self._allows(trusted_reviewer, subject["role"]):
            raise AssignmentDenied("reviewer_not_authorized")
        now = int(self._clock())
        payload = {
            "schema": SCHEMA, "registry": self._registry,
            "nonce": secrets.token_hex(16), "reviewer": trusted_reviewer,
            "issued_at": now, "expires_at": now + TTL_SECONDS,
            "purpose": "simulate_assignment", "installation_authorized": False, **subject,
        }
        return {"payload": payload, "mac": self._sign(payload)}

    def _verified_payload(self, token):
        try:
            payload = token["payload"]
            signature = token["mac"]
            if not isinstance(payload, dict) or not _is_hash(signature):
                raise AssignmentDenied("approval_invalid")
            if not hmac.compare_digest(signature, self._sign(payload)):
                raise AssignmentDenied("approval_invalid")
            if (payload["schema"] != SCHEMA or payload["registry"] != self._registry
                    or payload["purpose"] != "simulate_assignment"
                    or payload["installation_authorized"] is not False):
                raise AssignmentDenied("approval_out_of_scope")
            if not self._allows(payload["reviewer"], payload["role"]):
                raise AssignmentDenied("reviewer_not_authorized")
            return payload
        except (KeyError, TypeError, AttributeError) as exc:
            raise AssignmentDenied("approval_invalid") from exc

    def assign(self, token, load_brief):
        """Consume a valid approval atomically, recording only a simulated assignment."""
        approval = self._verified_payload(token)
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(self._clock())
            if not approval["issued_at"] <= now < approval["expires_at"]:
                raise AssignmentDenied("approval_expired")
            subject = self._load_subject(load_brief)
            if any(approval.get(key) != value for key, value in subject.items()):
                raise AssignmentDenied("review_or_role_changed")
            # Check again after recomputing evidence, before committing.
            if not self._allows(approval["reviewer"], approval["role"]):
                raise AssignmentDenied("reviewer_not_authorized")
            if int(self._clock()) >= approval["expires_at"]:
                raise AssignmentDenied("approval_expired")
            if db.execute("SELECT 1 FROM used_approvals WHERE nonce=?", (approval["nonce"],)).fetchone():
                raise AssignmentDenied("approval_already_used")
            row = db.execute("SELECT revoked FROM assignments WHERE role=? AND candidate_id=?",
                             (approval["role"], approval["candidate_id"])).fetchone()
            if row and row[0] == 0:
                raise AssignmentDenied("assignment_exists_revoke_first")
            db.execute("INSERT INTO used_approvals VALUES (?)", (approval["nonce"],))
            db.execute("""INSERT INTO assignments(role,candidate_id,receipt,revoked)
                          VALUES (?,?,?,0)
                          ON CONFLICT(role,candidate_id) DO UPDATE SET receipt=excluded.receipt,revoked=0""",
                       (approval["role"], approval["candidate_id"], _json(token)))
        return {"status": "simulated_assignment_recorded", "installation_authorized": False}

    def withdraw_approval(self, token, *, trusted_reviewer):
        approval = self._verified_payload(token)
        if trusted_reviewer != approval["reviewer"]:
            raise AssignmentDenied("reviewer_not_authorized")
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO used_approvals VALUES (?)", (approval["nonce"],))
        return {"status": "approval_withdrawn_or_already_consumed", "installation_authorized": False}

    def status(self, role, candidate_id, load_brief):
        """A stale or revoked record is not eligible, even in this mock registry."""
        with self._connection() as db:
            row = db.execute("SELECT receipt,revoked FROM assignments WHERE role=? AND candidate_id=?",
                             (role, candidate_id)).fetchone()
        status = "no_assignment"
        if row:
            if row[1]:
                status = "revoked"
            else:
                try:
                    approval = self._verified_payload(json.loads(row[0]))
                    subject = self._load_subject(load_brief)
                    status = ("simulated_assignment_current"
                              if subject["role"] == role and subject["candidate_id"] == candidate_id
                              and all(approval.get(key) == value for key, value in subject.items())
                              else "review_required")
                except (AssignmentDenied, ValueError):
                    status = "review_required"
        return {"status": status, "installation_authorized": False}

    def revoke(self, role, candidate_id, *, trusted_reviewer):
        """Trusted operator revocation, not a model-callable action."""
        if not self._allows(trusted_reviewer, role):
            raise AssignmentDenied("reviewer_not_authorized")
        with self._connection() as db:
            changed = db.execute("UPDATE assignments SET revoked=1 WHERE role=? AND candidate_id=? AND revoked=0",
                                 (role, candidate_id)).rowcount
        return {"status": "revoked" if changed else "no_active_assignment",
                "installation_authorized": False}
