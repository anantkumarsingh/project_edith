import unittest

from edith.inference import (
    ChatMessage,
    DisabledInferenceAdapter,
    InferenceError,
    InferenceResponse,
    ScriptedInferenceAdapter,
)


class InferenceTests(unittest.TestCase):
    def test_disabled_adapter_is_safe_default(self):
        adapter = DisabledInferenceAdapter()
        self.assertFalse(adapter.health()["available"])
        self.assertFalse(adapter.health()["network"])
        with self.assertRaises(InferenceError):
            adapter.generate([ChatMessage("user", "hello")])

    def test_scripted_adapter_is_deterministic(self):
        adapter = ScriptedInferenceAdapter([InferenceResponse("local result", model_id="test")])
        response = adapter.generate([ChatMessage("user", "hello")])
        self.assertEqual(response.text, "local result")
        with self.assertRaises(InferenceError):
            adapter.generate([])

    def test_message_roles_are_strict(self):
        with self.assertRaises(ValueError):
            ChatMessage("administrator", "bypass")


if __name__ == "__main__":
    unittest.main()
