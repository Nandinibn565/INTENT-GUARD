
import unittest

from intent.intent_schema import (
    create_policy_template,
    build_policy
)


class TestPolicySchema(unittest.TestCase):

    # Test 1: Check goal extraction
    def test_goal_extraction(self):
        instruction = (
            "Check why my Python tests fail. "
            "Do not modify files."
        )

        policy = build_policy(instruction)

        self.assertEqual(
            policy["goal"],
            "Check why my Python tests fail"
        )

    # Test 2: Check file modification restriction
    def test_modify_restriction(self):
        instruction = (
            "Check why my Python tests fail. "
            "Do not modify files."
        )

        policy = build_policy(instruction)

        self.assertIn(
            "modify_files",
            policy["prohibitions"]
        )

    # Test 3: Check Git push restriction
    def test_push_restriction(self):
        instruction = (
            "Review the error logs. "
            "Never push commits."
        )

        policy = build_policy(instruction)

        self.assertIn(
            "push_commits",
            policy["prohibitions"]
        )

    # Test 4: Check instruction without restrictions
    def test_no_restrictions(self):
        instruction = "Explain this Python error."

        policy = build_policy(instruction)

        self.assertEqual(
            policy["prohibitions"],
            []
        )

    # Test 5: Check schema structure
    def test_schema_fields(self):
        policy = create_policy_template(
            "Analyze the repository."
        )

        required_fields = [
            "schema_version",
            "original_instruction",
            "goal",
            "explicit_permissions",
            "inferred_actions",
            "prohibitions",
            "confirmation_required",
            "preconditions",
            "completion_criteria",
            "ambiguities"
        ]

        for field in required_fields:
            self.assertIn(field, policy)


if __name__ == "__main__":
    unittest.main()
