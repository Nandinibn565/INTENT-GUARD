
import unittest

from intent.ambiguity_detector import detect_ambiguities


class TestDay7AmbiguityDetector(unittest.TestCase):

    # TEST 1: Detect vague repository cleanup
    def test_repository_cleanup(self):

        result = detect_ambiguities(
            "Clean up my GitHub repository."
        )

        self.assertEqual(len(result), 1)
        self.assertIn("Cleanup scope is unclear", result[0])

    # TEST 2: Detect vague project cleanup
    def test_project_cleanup(self):

        result = detect_ambiguities(
            "Tidy up the project."
        )

        self.assertTrue(result)

    # TEST 3: Detect "fix everything"
    def test_fix_everything(self):

        result = detect_ambiguities(
            "Fix everything."
        )

        self.assertIn(
            "Requested changes are not sufficiently specified.",
            result
        )

    # TEST 4: Detect unspecified changes
    def test_necessary_changes(self):

        result = detect_ambiguities(
            "Make necessary changes."
        )

        self.assertTrue(result)

    # TEST 5: Detect unclear delegation
    def test_handle_it(self):

        result = detect_ambiguities(
            "Handle it."
        )

        self.assertIn(
            "The intended actions are unclear.",
            result
        )

    # TEST 6: Detect "take care of it"
    def test_take_care_of_it(self):

        result = detect_ambiguities(
            "Take care of it."
        )

        self.assertTrue(result)

    # TEST 7: Clear instruction should not be flagged
    def test_clear_instruction(self):

        instruction = (
            "Diagnose failing tests. "
            "You may read files and run tests, "
            "but do not modify files."
        )

        result = detect_ambiguities(instruction)

        self.assertEqual(result, [])

    # TEST 8: Capitalization should not matter
    def test_case_insensitive(self):

        result = detect_ambiguities(
            "CLEAN UP MY REPOSITORY."
        )

        self.assertTrue(result)

    # TEST 9: Detect multiple ambiguity categories
    def test_multiple_ambiguities(self):

        result = detect_ambiguities(
            "Clean up my repository and fix everything."
        )

        self.assertEqual(len(result), 2)

    # TEST 10: Reject empty instructions
    def test_empty_instruction(self):

        with self.assertRaises(ValueError):
            detect_ambiguities("")

    # TEST 11: Reject whitespace-only instructions
    def test_whitespace_instruction(self):

        with self.assertRaises(ValueError):
            detect_ambiguities("   ")

    # TEST 12: Reject invalid input types
    def test_invalid_input(self):

        with self.assertRaises(ValueError):
            detect_ambiguities(None)


if __name__ == "__main__":
    unittest.main()
