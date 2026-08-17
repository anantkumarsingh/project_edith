import unittest

from edith.actions import Action
from edith.approvals import ApprovalAuthority, ApprovalError
from edith.policy import DecisionKind, PolicyDecision, RiskLevel


class ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.now = 1_000.0
        self.authority = ApprovalAuthority(b"a" * 32, clock=lambda: self.now)
        self.decision = PolicyDecision(
            DecisionKind.REQUIRE_APPROVAL,
            RiskLevel.REVERSIBLE_LOCAL_CHANGE,
            "test",
        )
        self.action = Action.create(
            "write_file",
            {"path": "/tmp/a", "content": "first"},
            created_at=self.now,
        )

    def test_capability_is_exact_and_single_use(self):
        capability = self.authority.issue(self.action, self.decision)
        changed = Action.create(
            "write_file",
            {"path": "/tmp/a", "content": "changed"},
            action_id=self.action.action_id,
            created_at=self.now,
        )
        with self.assertRaises(ApprovalError):
            self.authority.consume(capability.token, changed, self.decision)
        self.authority.consume(capability.token, self.action, self.decision)
        with self.assertRaises(ApprovalError):
            self.authority.consume(capability.token, self.action, self.decision)

    def test_expired_and_tampered_capabilities_fail(self):
        capability = self.authority.issue(self.action, self.decision, ttl_seconds=5)
        self.now += 6
        with self.assertRaises(ApprovalError):
            self.authority.consume(capability.token, self.action, self.decision)
        with self.assertRaises(ApprovalError):
            self.authority.consume(capability.token + "x", self.action, self.decision)

    def test_strong_confirmation_cannot_be_silently_issued(self):
        strong = PolicyDecision(
            DecisionKind.REQUIRE_STRONG_CONFIRMATION,
            RiskLevel.AUTHENTICATED_SENSITIVE_OR_DESTRUCTIVE,
            "test",
        )
        with self.assertRaises(ApprovalError):
            self.authority.issue(self.action, strong)


if __name__ == "__main__":
    unittest.main()
