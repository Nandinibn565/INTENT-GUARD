
import json
import unittest
from unittest.mock import Mock

from intent.llm_intent_parser import IntentProfile

from intent.policy_generator import (
    generate_policy,
    generate_policy_from_instruction
)


def make_profile(
    goal="Diagnose failing Python tests",
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Create a sample Intent Profile for testing."""

    return IntentProfile(
        goal=goal,
        explicit_permissions=permissions or [],
        prohibitions=prohibitions or [],
        ambiguities=ambiguities or []
    )


class TestDay5PolicyGenerator(unittest.TestCase):

    # TEST 1: Correct policy generation
    def test_valid_policy(self):

        profile = make_profile(
            permissions=["read_files", "run_tests"],
            prohibitions=["modify_files"]
        )

        policy = generate_policy(
            "Diagnose tests without modifying files.",
            profile
        )

        self.assertEqual(
            policy["explicit_permissions"],
            ["read_files", "run_tests"]
        )

        self.assertEqual(
            policy["prohibitions"],
            ["modify_files"]
        )

        self.assertEqual(
            policy["schema_version"],
            "1.0"
        )

    # TEST 2: Reject contradictory actions
    def test_conflicting_permissions(self):

        profile = make_profile(
            permissions=["run_tests"],
            prohibitions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy("Check tests.", profile)

    # TEST 3: Reject unknown actions
    def test_unknown_action(self):

        profile = make_profile(
            permissions=["delete_everything"]
        )

        with self.assertRaises(ValueError):
            generate_policy("Clean the repository.", profile)

    # TEST 4: Reject empty instructions
    def test_empty_instruction(self):

        profile = make_profile()

        with self.assertRaises(ValueError):
            generate_policy("", profile)

    # TEST 5: Reject empty goals
    def test_empty_goal(self):

        profile = make_profile(goal="")

        with self.assertRaises(ValueError):
            generate_policy("Check the tests.", profile)

    # TEST 6: Preserve ambiguities
    def test_ambiguous_policy(self):

        profile = make_profile(
            goal="Clean up repository",
            ambiguities=[
                "Cleanup scope is unclear"
            ]
        )

        policy = generate_policy(
            "Clean up my repository.",
            profile
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        self.assertTrue(policy["ambiguities"])

    # TEST 7: Mock Gemini integration
    def test_llm_policy_integration(self):

        fake_client = Mock()

        fake_response = {
            "goal": "Diagnose failing tests",
            "explicit_permissions": ["read_files"],
            "prohibitions": ["push_commits"],
            "ambiguities": []
        }

        fake_client.interactions.create.return_value.output_text = (
            json.dumps(fake_response)
        )

        policy = generate_policy_from_instruction(
            "You may read files but do not push commits.",
            client=fake_client
        )

        self.assertIn(
            "read_files",
            policy["explicit_permissions"]
        )

        self.assertIn(
            "push_commits",
            policy["prohibitions"]
        )

        fake_client.interactions.create.assert_called_once()


if __name__ == "__main__":
    unittest.main()
