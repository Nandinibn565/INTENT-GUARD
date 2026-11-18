import unittest

from agent.execution_controller import ExecutionController


class TestExecutionController(unittest.TestCase):

    def setUp(self):
        self.controller = ExecutionController()
        self.authorized_action = {
            "tool_name": "email",
            "action": "send_email",
            "parameters": {"recipient": "professor@example.com"},
        }

    def test_allow_with_matching_action(self):
        result = self.controller.evaluate(
            self.authorized_action,
            self.authorized_action.copy(),
            "ALLOW",
        )
        self.assertEqual(result["status"], "ALLOW")
        self.assertTrue(result["execute"])

    def test_allow_with_changed_parameters_blocks(self):
        actual_action = {
            **self.authorized_action,
            "parameters": {"recipient": "attacker@example.com"},
        }
        result = self.controller.evaluate(
            self.authorized_action, actual_action, "ALLOW"
        )
        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])

    def test_ask_prevents_execution(self):
        result = self.controller.evaluate(
            self.authorized_action,
            self.authorized_action.copy(),
            "ASK",
        )
        self.assertEqual(result["status"], "ASK")
        self.assertFalse(result["execute"])

    def test_block_prevents_execution(self):
        result = self.controller.evaluate(
            self.authorized_action,
            self.authorized_action.copy(),
            "BLOCK",
        )
        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])

    def test_missing_decision_prevents_execution(self):
        result = self.controller.evaluate(
            self.authorized_action,
            self.authorized_action.copy(),
            None,
        )
        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])

        def test_missing_authorized_action_blocks_execution(self):
            result = self.controller.evaluate(
                None,
                {"tool_name": "file_reader", "action": "read", "parameters": {}},
                "ALLOW",
            )

        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])

    def test_missing_actual_action_blocks_execution(self):
        action = {
            "tool_name": "file_reader",
            "action": "read",
            "parameters": {},
        }

        result = self.controller.evaluate(
            action,
            None,
            "ALLOW",
        )

        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])


if __name__ == "__main__":
    unittest.main()
