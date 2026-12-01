import unittest

from authorization.authorization_guard import AuthorizationGuard


class TestAuthorizationGuard(unittest.TestCase):

    def setUp(self):
        self.guard = AuthorizationGuard()

    def test_allow_permits_execution(self):
        result = self.guard.enforce("ALLOW")

        self.assertEqual(result["status"], "ALLOW")
        self.assertTrue(result["execute"])

    def test_ask_pauses_execution(self):
        result = self.guard.enforce("ASK")

        self.assertEqual(result["status"], "ASK")
        self.assertFalse(result["execute"])

    def test_block_prevents_execution(self):
        result = self.guard.enforce("BLOCK")

        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])

    def test_missing_decision_fails_safely(self):
        result = self.guard.enforce(None)

        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])

    def test_invalid_decision_fails_safely(self):
        result = self.guard.enforce("APPROVED")

        self.assertEqual(result["status"], "BLOCK")
        self.assertFalse(result["execute"])

    def test_decision_is_case_insensitive(self):
        result = self.guard.enforce("allow")

        self.assertEqual(result["status"], "ALLOW")
        self.assertTrue(result["execute"])


if __name__ == "__main__":
    unittest.main()
