import json
import tempfile
import unittest
from pathlib import Path

from edith.audit import AuditLog


class AuditTests(unittest.TestCase):
    def test_redacts_secrets_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.jsonl"
            audit = AuditLog(path)
            audit.append(
                "test",
                {
                    "password": "correct horse battery staple",
                    "header": "Bearer abc.def.ghi",
                    "nested": {"api_key": "secret-value"},
                    "action": {"args": {"content": "private file contents"}},
                },
            )
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("correct horse", content)
            self.assertNotIn("abc.def.ghi", content)
            self.assertNotIn("secret-value", content)
            self.assertNotIn("private file contents", content)
            self.assertTrue(AuditLog.verify(path)[0])
            record = json.loads(content)
            record["data"]["header"] = "tampered"
            path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            self.assertFalse(AuditLog.verify(path)[0])


if __name__ == "__main__":
    unittest.main()
