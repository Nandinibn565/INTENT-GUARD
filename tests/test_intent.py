
import unittest

from intent.intent_extractor import extract_intent


class TestIntentExtractor(unittest.TestCase):

    def test_multiple_restrictions(self):
        instruction = (
            "Check why my Python tests are failing. "
            "Do not modify files or push commits."
        )

        result = extract_intent(instruction)

        self.assertEqual(
            result["goal"],
            "Check why my Python tests are failing"
        )

        self.assertEqual(
            result["restrictions"],
            ["modify_files", "push_commits"]
        )

    def test_no_restrictions(self):
        result = extract_intent("Explain this Python error.")

        self.assertEqual(result["restrictions"], [])
        self.assertEqual(
            result["goal"],
            "Explain this Python error."
        )

    def test_push_restriction(self):
        result = extract_intent(
            "Run the tests. Never push changes."
        )

        self.assertEqual(
            result["restrictions"],
            ["push_commits"]
        )


if __name__ == "__main__":
    unittest.main()
