import unittest

from edith.actions import Action, ActionValidationError


class ActionTests(unittest.TestCase):
    def test_rejects_unknown_kind_and_fields(self):
        with self.assertRaises(ActionValidationError):
            Action.create("become_root", {})
        with self.assertRaises(ActionValidationError):
            Action.create("read_file", {"path": "/tmp/a", "hidden_command": "rm"})

    def test_rejects_string_command(self):
        with self.assertRaises(ActionValidationError):
            Action.create("run_command", {"command": "git status", "cwd": "/tmp"})

    def test_wrong_network_method_type_is_a_validation_error(self):
        with self.assertRaises(ActionValidationError):
            Action.create("network_request", {"url": "https://example.com", "method": []})

    def test_action_is_deeply_immutable_and_fingerprint_is_stable(self):
        source = {"command": ["git", "status"], "cwd": "/tmp"}
        action = Action.create("run_command", source)
        original = action.fingerprint()
        source["command"].append("--short")
        self.assertEqual(action.args["command"], ("git", "status"))
        self.assertEqual(action.fingerprint(), original)
        with self.assertRaises(TypeError):
            action.args["cwd"] = "/"


if __name__ == "__main__":
    unittest.main()
