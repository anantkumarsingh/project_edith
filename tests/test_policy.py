import tempfile
import unittest
from pathlib import Path

from edith.actions import Action
from edith.policy import DecisionKind, PolicyConfig, PolicyEngine


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.policy = PolicyEngine(PolicyConfig.for_workspace(self.root))

    def tearDown(self):
        self.temp.cleanup()

    def test_allows_scoped_read_and_requires_write_approval(self):
        read = Action.create("read_file", {"path": str(self.root / "a.txt")})
        write = Action.create("write_file", {"path": str(self.root / "a.txt"), "content": "x"})
        self.assertIs(self.policy.evaluate(read).decision, DecisionKind.ALLOW)
        self.assertIs(self.policy.evaluate(write).decision, DecisionKind.REQUIRE_APPROVAL)

    def test_denies_scope_escape_and_sensitive_paths(self):
        outside = Action.create("read_file", {"path": "/etc/passwd"})
        sensitive = Action.create("read_file", {"path": str(self.root / ".env")})
        traversal = Action.create("read_file", {"path": str(self.root / ".." / "escape")})
        for action in (outside, sensitive, traversal):
            self.assertIs(self.policy.evaluate(action).decision, DecisionKind.DENY)

    def test_denies_network_and_shell_bridge(self):
        network = Action.create("network_request", {"url": "https://example.com", "method": "GET"})
        shell = Action.create("run_command", {"command": ["sh", "-c", "echo unsafe"], "cwd": str(self.root)})
        self.assertIs(self.policy.evaluate(network).decision, DecisionKind.DENY)
        self.assertIs(self.policy.evaluate(shell).decision, DecisionKind.DENY)

    def test_external_side_effect_requires_strong_confirmation(self):
        send = Action.create("send_message", {"recipient": "person", "message": "hello"})
        self.assertIs(
            self.policy.evaluate(send).decision,
            DecisionKind.REQUIRE_STRONG_CONFIRMATION,
        )


if __name__ == "__main__":
    unittest.main()
