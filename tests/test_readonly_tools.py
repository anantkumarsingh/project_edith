import subprocess
import tempfile
import unittest
from pathlib import Path

from edith.actions import Action
from edith.approvals import ApprovalAuthority
from edith.audit import AuditLog
from edith.config import ToolLimits
from edith.orchestrator import Orchestrator
from edith.policy import PolicyConfig, PolicyEngine
from edith.scope import PathScope
from edith.tools import ReadOnlyToolBroker, ToolError


class ReadOnlyToolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        (self.root / "docs").mkdir()
        (self.root / "docs" / "notes.txt").write_text(
            "first line\napproval is required\nlast line\n", encoding="utf-8"
        )
        self.broker = ReadOnlyToolBroker(
            PathScope((self.root,)),
            ToolLimits(max_file_bytes=1_024, max_search_results=10, max_search_files=50),
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_reads_lists_and_searches_within_scope(self):
        read = self.broker.execute(
            Action.create("read_file", {"path": str(self.root / "docs" / "notes.txt")})
        )
        self.assertIn("approval is required", read.output["content"])
        listing = self.broker.execute(
            Action.create("list_directory", {"path": str(self.root / "docs")})
        )
        self.assertEqual(listing.output["entries"][0]["name"], "notes.txt")
        search = self.broker.execute(
            Action.create(
                "search_text",
                {"path": str(self.root), "query": "APPROVAL", "max_results": 5},
            )
        )
        self.assertEqual(len(search.output["matches"]), 1)
        self.assertEqual(search.output["matches"][0]["line"], 2)

    def test_denies_outside_sensitive_binary_and_oversized_files(self):
        (self.root / ".env").write_text("SECRET=value", encoding="utf-8")
        (self.root / "binary.bin").write_bytes(b"hello\x00world")
        (self.root / "large.txt").write_text("x" * 1_025, encoding="utf-8")
        targets = [Path("/etc/passwd"), self.root / ".env", self.root / "binary.bin", self.root / "large.txt"]
        for target in targets:
            with self.subTest(target=target):
                with self.assertRaises(ToolError):
                    self.broker.execute(Action.create("read_file", {"path": str(target)}))

    def test_fixed_git_inspection_and_audit_do_not_log_file_contents(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        status = self.broker.execute(Action.create("git_status", {"path": str(self.root)}))
        self.assertIn("notes.txt", status.output["status"])

        secret_text = "private-value-that-must-not-enter-audit"
        secret_path = self.root / "docs" / "private.txt"
        secret_path.write_text(secret_text, encoding="utf-8")
        audit_path = self.root / "state" / "audit.jsonl"
        orchestrator = Orchestrator(
            PolicyEngine(PolicyConfig.for_workspace(self.root)),
            ApprovalAuthority(b"c" * 32),
            AuditLog(audit_path),
            self.broker,
        )
        result = orchestrator.execute(Action.create("read_file", {"path": str(secret_path)}))
        self.assertEqual(result.output["content"], secret_text)
        self.assertNotIn(secret_text, audit_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
