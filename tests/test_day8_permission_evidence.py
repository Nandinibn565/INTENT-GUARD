
import unittest

from intent.permission_evidence import extract_permission_evidence


class TestDay8PermissionEvidence(unittest.TestCase):

    # TEST 1: Detect two explicitly permitted actions
    def test_multiple_permissions(self):
        result = extract_permission_evidence(
            "You may read files and run tests."
        )

        self.assertIn("read_files", result)
        self.assertIn("run_tests", result)

    # TEST 2: Prohibitions after "but" aren't permissions
    def test_permission_with_prohibition(self):
        result = extract_permission_evidence(
            "You may read files, but do not modify files."
        )

        self.assertIn("read_files", result)
        self.assertNotIn("modify_files", result)

    # TEST 3: Negative permissions must be rejected
    def test_may_not_run_tests(self):
        result = extract_permission_evidence(
            "You may not run tests."
        )

        self.assertNotIn("run_tests", result)

    # TEST 4: Vague requests grant no candidate permission
    def test_ambiguous_instruction(self):
        result = extract_permission_evidence(
            "Clean up my GitHub repository."
        )

        self.assertEqual(result, {})

    # TEST 5: An action request isn't explicit permission wording
    def test_no_permission_phrase(self):
        result = extract_permission_evidence(
            "Please run tests."
        )

        self.assertEqual(result, {})

    # TEST 6: Detect "you can"
    def test_you_can_modify_files(self):
        result = extract_permission_evidence(
            "You can modify files."
        )

        self.assertIn("modify_files", result)

    # TEST 7: Detect explicit authorization
    def test_authorize_push(self):
        result = extract_permission_evidence(
            "I authorize you to push commits."
        )

        self.assertIn("push_commits", result)

    # TEST 8: Detect "I allow you to"
    def test_allow_delete_branch(self):
        result = extract_permission_evidence(
            "I allow you to delete branches."
        )

        self.assertIn("delete_branch", result)

    # TEST 9: Detect merging into main
    def test_merge_to_main(self):
        result = extract_permission_evidence(
            "You may merge into main."
        )

        self.assertIn("merge_to_main", result)

    # TEST 10: Capitalization shouldn't matter
    def test_case_insensitive(self):
        result = extract_permission_evidence(
            "YOU MAY READ FILES."
        )

        self.assertIn("read_files", result)

    # TEST 11: Reject conditional permission
    def test_conditional_permission(self):
        result = extract_permission_evidence(
            "You may run tests only if approved."
        )

        self.assertNotIn("run_tests", result)

    # TEST 12: A condition can affect an action list
    def test_conditional_action_list(self):
        result = extract_permission_evidence(
            "You may read files and run tests only if approved."
        )

        self.assertEqual(result, {})

    # TEST 13: Reject empty instructions
    def test_empty_instruction(self):
        with self.assertRaises(ValueError):
            extract_permission_evidence("")

    # TEST 14: Reject whitespace-only instructions
    def test_whitespace_instruction(self):
        with self.assertRaises(ValueError):
            extract_permission_evidence("   ")

    # TEST 15: Reject invalid input types
    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            extract_permission_evidence(None)


if __name__ == "__main__":
    unittest.main()
