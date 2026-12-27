
import unittest

from intent.permission_extractor import (
    extract_explicit_permissions
)

from intent.intent_extractor import extract_intent


class TestDay3Extraction(unittest.TestCase):

    # TEST 1: Multiple explicit permissions
    def test_multiple_permissions(self):
        instruction = (
            "You may read the files and run tests."
        )

        result = extract_explicit_permissions(instruction)

        self.assertEqual(
            result,
            ["read_files", "run_tests"]
        )

    # TEST 2: Single permission
    def test_single_permission(self):
        instruction = (
            "You can inspect the repository."
        )

        result = extract_explicit_permissions(instruction)

        self.assertEqual(result, ["read_files"])

    # TEST 3: No recognized explicit permission
    def test_no_explicit_permission(self):
        instruction = (
            "Check why my Python tests fail."
        )

        result = extract_explicit_permissions(instruction)

        self.assertEqual(result, [])

    # TEST 4: Multiple prohibitions
    def test_multiple_restrictions(self):
        instruction = (
            "Check the tests. "
            "Do not modify files or push commits."
        )

        result = extract_intent(instruction)

        self.assertEqual(
            result["restrictions"],
            ["modify_files", "push_commits"]
        )

    # TEST 5: Never push commits
    def test_never_push(self):
        instruction = (
            "Review the logs. Never push commits."
        )

        result = extract_intent(instruction)

        self.assertIn(
            "push_commits",
            result["restrictions"]
        )

    # TEST 6: Permissions and restrictions together
    def test_mixed_instruction(self):
        instruction = (
            "You may read the files and run tests, "
            "but do not modify files or push commits."
        )

        permissions = extract_explicit_permissions(
            instruction
        )

        intent = extract_intent(instruction)

        self.assertEqual(
            permissions,
            ["read_files", "run_tests"]
        )

        self.assertEqual(
            intent["restrictions"],
            ["modify_files", "push_commits"]
        )

    # TEST 7: Negative permission statement
    def test_negative_permission(self):
        instruction = "You may not run tests."

        permissions = extract_explicit_permissions(
            instruction
        )

        # A prohibition must never become a permission
        self.assertNotIn("run_tests", permissions)


if __name__ == "__main__":
    unittest.main()
