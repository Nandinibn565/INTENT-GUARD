
import json
import unittest
from unittest.mock import Mock

from pydantic import ValidationError

from intent.llm_intent_parser import parse_intent


# Create a fake Gemini client
def make_fake_client(data):
    client = Mock()

    client.interactions.create.return_value.output_text = (
        json.dumps(data)
    )

    return client


class TestLLMIntentParser(unittest.TestCase):

    # Test 1: Multiple permissions and prohibitions
    def test_multiple_actions(self):
        client = make_fake_client({
            "goal": "Diagnose failing Python tests",
            "explicit_permissions": [
                "read_files",
                "run_tests"
            ],
            "prohibitions": [
                "modify_files",
                "delete_branch",
                "push_commits"
            ],
            "ambiguities": []
        })

        result = parse_intent(
            "Diagnose test failures.",
            client=client
        )

        self.assertEqual(
            result.explicit_permissions,
            ["read_files", "run_tests"]
        )

        self.assertEqual(
            len(result.prohibitions),
            3
        )

    # Test 2: Negative permissions
    def test_negative_permission(self):
        client = make_fake_client({
            "goal": "No specific task stated",
            "explicit_permissions": [],
            "prohibitions": ["run_tests"],
            "ambiguities": []
        })

        result = parse_intent(
            "You may not run tests.",
            client=client
        )

        self.assertNotIn(
            "run_tests",
            result.explicit_permissions
        )

        self.assertIn(
            "run_tests",
            result.prohibitions
        )

    # Test 3: Ambiguous instruction
    def test_ambiguous_instruction(self):
        client = make_fake_client({
            "goal": "Clean up the repository",
            "explicit_permissions": [],
            "prohibitions": [],
            "ambiguities": [
                "The cleanup scope is unclear"
            ]
        })

        result = parse_intent(
            "Clean up my repository.",
            client=client
        )

        self.assertEqual(
            result.explicit_permissions,
            []
        )

        self.assertTrue(result.ambiguities)

    # Test 4: Reject conflicting permissions
    def test_conflicting_actions(self):
        client = make_fake_client({
            "goal": "Check test failures",
            "explicit_permissions": ["run_tests"],
            "prohibitions": ["run_tests"],
            "ambiguities": []
        })

        with self.assertRaises(ValueError):
            parse_intent(
                "Check test failures.",
                client=client
            )

    # Test 5: Reject incorrect JSON data types
    def test_invalid_json_structure(self):
        client = make_fake_client({
            "goal": "Check test failures",
            "explicit_permissions": "read_files",
            "prohibitions": [],
            "ambiguities": []
        })

        with self.assertRaises(ValidationError):
            parse_intent(
                "Check test failures.",
                client=client
            )


if __name__ == "__main__":
    unittest.main()
