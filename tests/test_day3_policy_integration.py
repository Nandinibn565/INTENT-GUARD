
import unittest

from intent.intent_schema import build_policy


class TestDay3PolicyIntegration(unittest.TestCase):

    def test_combined_policy(self):

        instruction = (
            "Check why my Python tests are failing. "
            "Do not modify files or push commits. "
            "You may read the files and run tests."
        )

        policy = build_policy(instruction)

        # Check the goal
        self.assertEqual(
            policy["goal"],
            "Check why my Python tests are failing"
        )

        # Check the explicitly allowed actions
        self.assertEqual(
            policy["explicit_permissions"],
            ["read_files", "run_tests"]
        )

        # Check the prohibited actions
        self.assertEqual(
            policy["prohibitions"],
            ["modify_files", "push_commits"]
        )

    def test_no_explicit_permissions(self):

        policy = build_policy(
            "Explain this Python error."
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

    def test_negative_permission_not_granted(self):

        policy = build_policy(
            "You may not run tests."
        )

        self.assertNotIn(
            "run_tests",
            policy["explicit_permissions"]
        )


if __name__ == "__main__":
    unittest.main()
