import copy
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from skillguard.assignment import AssignmentRegistry, AssignmentDenied, TTL_SECONDS
from skillguard.assignment_demo import CANDIDATE, REVIEWER, ROLE, fixture


class AssignmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.current, self.candidate, self.evidence, self.catalog = fixture(self.root)
        self.roles = {REVIEWER: frozenset({ROLE}), "other": frozenset({"research-agent"})}
        self.key = secrets.token_bytes(32)
        self.now = 10000
        self.database = self.root / "registry.sqlite"
        self.registry = AssignmentRegistry(self.database, self.key, self.roles, clock=lambda: self.now)

    def issue(self):
        return self.registry.issue_for_review(self.current, self.current()["brief_sha256"],
                                              trusted_reviewer=REVIEWER)

    def test_review_assignment_revoke_no_install(self):
        token = self.issue()
        assignment = self.registry.assign(token, self.current)
        self.assertEqual(assignment["status"], "simulated_assignment_recorded")
        self.assertFalse(assignment["installation_authorized"])
        self.assertEqual(self.registry.status(ROLE, CANDIDATE, self.current)["status"],
                         "simulated_assignment_current")
        self.registry.revoke(ROLE, CANDIDATE, trusted_reviewer=REVIEWER)
        self.assertEqual(self.registry.status(ROLE, CANDIDATE, self.current)["status"], "revoked")
        with self.assertRaises(AssignmentDenied):
            self.registry.assign(token, self.current)

    def test_tampering_is_denied(self):
        token = self.issue()
        changed = copy.deepcopy(token)
        changed["payload"]["role"] = "research-agent"
        with self.assertRaises(AssignmentDenied):
            self.registry.assign(changed, self.current)

    def test_reviewer_role_scope(self):
        with self.assertRaises(AssignmentDenied):
            self.registry.issue_for_review(self.current, self.current()["brief_sha256"],
                                            trusted_reviewer="other")

    def test_expiry(self):
        token = self.issue()
        self.now += TTL_SECONDS
        with self.assertRaises(AssignmentDenied):
            self.registry.assign(token, self.current)

    def test_candidate_change_blocks_after_issue(self):
        token = self.issue()
        (self.candidate / "SKILL.md").write_text("Changed fixture")
        with self.assertRaises(AssignmentDenied):
            self.registry.assign(token, self.current)

    def test_source_evidence_loss_requires_review_after_assignment(self):
        self.registry.assign(self.issue(), self.current)
        (self.evidence / "nvidia.sarif").unlink()
        self.assertEqual(self.registry.status(ROLE, CANDIDATE, self.current)["status"],
                         "review_required")

    def test_role_policy_revocation_requires_review(self):
        self.registry.assign(self.issue(), self.current)
        self.roles[REVIEWER] = frozenset()
        self.assertEqual(self.registry.status(ROLE, CANDIDATE, self.current)["status"],
                         "review_required")

    def test_approval_withdrawal_blocks_use(self):
        token = self.issue()
        self.registry.withdraw_approval(token, trusted_reviewer=REVIEWER)
        with self.assertRaises(AssignmentDenied):
            self.registry.assign(token, self.current)

    def test_different_registry_cannot_use_token(self):
        token = self.issue()
        other = AssignmentRegistry(self.root / "other.sqlite", self.key, self.roles,
                                   clock=lambda: self.now)
        with self.assertRaises(AssignmentDenied):
            other.assign(token, self.current)

    def test_replay_after_reopening_same_registry(self):
        token = self.issue()
        self.registry.assign(token, self.current)
        reopened = AssignmentRegistry(self.database, self.key, self.roles, clock=lambda: self.now)
        with self.assertRaises(AssignmentDenied):
            reopened.assign(token, self.current)

    def test_concurrent_consumption_exactly_one(self):
        token = self.issue()

        def consume():
            try:
                self.registry.assign(token, self.current)
                return True
            except AssignmentDenied:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(lambda _: consume(), range(2))), 1)

    def test_blocked_assessment_cannot_be_issued(self):
        (self.evidence / "cisco.sarif").unlink()
        with self.assertRaises(AssignmentDenied):
            self.issue()


if __name__ == "__main__":
    unittest.main()
