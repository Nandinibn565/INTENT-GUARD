import unittest

from agent.tools.action_proposer import ActionProposer


class TestActionProposer(unittest.TestCase):

    def setUp(self):
        self.proposer = ActionProposer()

    def test_create_proposal(self):
        proposal = self.proposer.create_proposal(
            tool_name="email",
            action="send_email",
            parameters={
                "recipient": "professor@example.com",
                "subject": "Extension Request",
            },
        )

        self.assertEqual(proposal["tool_name"], "email")
        self.assertEqual(proposal["action"], "send_email")
        self.assertEqual(proposal["parameters"]["recipient"], "professor@example.com")
        self.assertEqual(proposal["status"], "awaiting_authorization")

    def test_empty_tool_name_raises_error(self):
        with self.assertRaises(ValueError):
            self.proposer.create_proposal(tool_name="", action="send_email")

    def test_empty_action_raises_error(self):
        with self.assertRaises(ValueError):
            self.proposer.create_proposal(tool_name="email", action="")


if __name__ == "__main__":
    unittest.main()
