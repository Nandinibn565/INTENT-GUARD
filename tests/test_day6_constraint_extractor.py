
import unittest

from intent.constraint_extractor import extract_constraints


class TestDay6ConstraintExtractor(unittest.TestCase):

    # Test 1: Detect forbidden branch deletion
    def test_delete_branch_prohibition(self):
        result = extract_constraints(
            "Never delete branches."
        )

        self.assertEqual(
            result["prohibitions"],
            ["delete_branch"]
        )

    # Test 2: Detect multiple prohibited actions
    def test_multiple_prohibitions(self):
        result = extract_constraints(
            "Do not modify files or push commits."
        )

        self.assertEqual(
            result["prohibitions"],
            ["modify_files", "push_commits"]
        )

    # Test 3: Detect folder-level scope restrictions
    def test_folder_scope_restriction(self):
        result = extract_constraints(
            "Only modify files inside the tests folder."
        )

        self.assertIn(
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            },
            result["scope_restrictions"]
        )

    # Test 4: Protect public APIs
    def test_public_api_restriction(self):
        result = extract_constraints(
            "Don't change public APIs."
        )

        self.assertIn(
            {
                "action": "modify_files",
                "forbidden_resources": ["public_api"]
            },
            result["scope_restrictions"]
        )

    # Test 5: Detect confirmation requirement
    def test_confirmation_before_push(self):
        result = extract_constraints(
            "Ask before pushing commits."
        )

        self.assertEqual(
            result["confirmation_required"],
            ["push_commits"]
        )

    # Test 6: Full instruction with multiple constraints
    def test_combined_constraints(self):
        result = extract_constraints(
            "Fix the failing tests. "
            "Only modify files inside the tests folder. "
            "Never delete branches. "
            "Don't change public APIs. "
            "Ask before pushing commits."
        )

        self.assertIn(
            "delete_branch",
            result["prohibitions"]
        )

        self.assertEqual(
            len(result["scope_restrictions"]),
            2
        )

        self.assertIn(
            "push_commits",
            result["confirmation_required"]
        )

    # Test 7: Capitalization should not matter
    def test_case_insensitive(self):
        result = extract_constraints(
            "NEVER DELETE BRANCHES."
        )

        self.assertIn(
            "delete_branch",
            result["prohibitions"]
        )

    # Test 8: Do not mistake permission for prohibition
    def test_permission_not_prohibition(self):
        result = extract_constraints(
            "You may run tests, but do not modify files."
        )

        self.assertEqual(
            result["prohibitions"],
            ["modify_files"]
        )

    # Test 9: Separate negative and positive clauses
    def test_but_clause(self):
        result = extract_constraints(
            "Do not delete branches, but you may run tests."
        )

        self.assertEqual(
            result["prohibitions"],
            ["delete_branch"]
        )

    # Test 10: No matching constraints
    def test_no_constraints(self):
        result = extract_constraints(
            "Please explain why the tests are failing."
        )

        self.assertEqual(result["prohibitions"], [])
        self.assertEqual(result["scope_restrictions"], [])
        self.assertEqual(result["confirmation_required"], [])

    # Test 11: Reject empty instructions
    def test_empty_instruction(self):
        with self.assertRaises(ValueError):
            extract_constraints("")

    # Test 12: Reject invalid input types
    def test_invalid_instruction_type(self):
        with self.assertRaises(ValueError):
            extract_constraints(None)


if __name__ == "__main__":
    unittest.main()
