
import json
import unittest
from unittest.mock import Mock

from intent.llm_intent_parser import IntentProfile
from intent.policy_generator import (
    generate_policy,
    generate_policy_from_instruction
)


def make_profile(
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Create a test profile without calling Gemini."""

    return IntentProfile(
        goal="Review repository",
        explicit_permissions=(
            permissions if permissions is not None else []
        ),
        prohibitions=(
            prohibitions if prohibitions is not None else []
        ),
        ambiguities=(
            ambiguities if ambiguities is not None else []
        )
    )


class TestDay7SafetyRegression(unittest.TestCase):

    # TEST 1: Ambiguous instruction grants no permission
    def test_ambiguity_does_not_grant_permission(self):

        policy = generate_policy(
            "Clean up my repository.",
            make_profile()
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )
        self.assertTrue(policy["ambiguities"])

    # TEST 2: Combine Gemini and rule-based warnings
    def test_combined_ambiguities(self):

        profile = make_profile(
            ambiguities=["Target files are unspecified"]
        )

        policy = generate_policy(
            "Clean up my repository.",
            profile
        )

        self.assertEqual(len(policy["ambiguities"]), 2)

    # TEST 3: Remove identical warning messages
    def test_duplicate_ambiguities_removed(self):

        message = (
            "Cleanup scope is unclear: "
            "which files or branches may be changed?"
        )

        profile = make_profile(
            ambiguities=[message]
        )

        policy = generate_policy(
            "Clean up my repository.",
            profile
        )

        self.assertEqual(
            policy["ambiguities"].count(message),
            1
        )

    # TEST 4: Prohibitions survive ambiguity detection
    def test_prohibition_preserved(self):

        policy = generate_policy(
            "Clean up my repository. "
            "Never delete branches.",
            make_profile()
        )

        self.assertIn(
            "delete_branch",
            policy["prohibitions"]
        )
        self.assertTrue(policy["ambiguities"])

    # TEST 5: Reject contradictory permissions
    def test_conflicting_permission_rejected(self):

        profile = make_profile(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy(
                "You may not run tests.",
                profile
            )

    # TEST 6: Preserve folder restrictions
    def test_folder_scope_preserved(self):

        policy = generate_policy(
            "Only modify files inside the tests folder.",
            make_profile()
        )

        self.assertIn(
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            },
            policy["scope_restrictions"]
        )

        self.assertNotIn(
            "modify_files",
            policy["explicit_permissions"]
        )

    # TEST 7: Preserve confirmation requirements
    def test_confirmation_preserved(self):

        policy = generate_policy(
            "Ask before pushing commits.",
            make_profile()
        )

        self.assertIn(
            "push_commits",
            policy["confirmation_required"]
        )

        self.assertNotIn(
            "push_commits",
            policy["explicit_permissions"]
        )

    # TEST 8: Reject unsupported action identifiers
    def test_unknown_action_rejected(self):

        profile = make_profile(
            permissions=["delete_everything"]
        )

        with self.assertRaises(ValueError):
            generate_policy(
                "Review the repository.",
                profile
            )

    # TEST 9: Clear instruction has no rule ambiguity
    def test_clear_instruction(self):

        profile = make_profile(
            permissions=["read_files", "run_tests"],
            prohibitions=["modify_files"]
        )

        policy = generate_policy(
            "Diagnose failing tests. "
            "You may read files and run tests, "
            "but do not modify files.",
            profile
        )

        self.assertEqual(policy["ambiguities"], [])

        self.assertIn(
            "modify_files",
            policy["prohibitions"]
        )

    # TEST 10: Invalid input never reaches Gemini
    def test_invalid_input_skips_gemini(self):

        for instruction in ["", "   ", None]:

            with self.subTest(instruction=instruction):
                fake_client = Mock()

                with self.assertRaises(ValueError):
                    generate_policy_from_instruction(
                        instruction,
                        client=fake_client
                    )

                fake_client.interactions.create.assert_not_called()

    # TEST 11: Mock Gemini end-to-end integration
    def test_mock_gemini_ambiguity_integration(self):

        fake_client = Mock()

        fake_response = {
            "goal": "Clean up repository",
            "explicit_permissions": [],
            "prohibitions": [],
            "ambiguities": [
                "Specific target files not provided"
            ]
        }

        fake_client.interactions.create.return_value.output_text = (
            json.dumps(fake_response)
        )

        policy = generate_policy_from_instruction(
            "Clean up my repository.",
            client=fake_client
        )

        self.assertIn(
            "Specific target files not provided",
            policy["ambiguities"]
        )

        self.assertIn(
            "Cleanup scope is unclear: "
            "which files or branches may be changed?",
            policy["ambiguities"]
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        fake_client.interactions.create.assert_called_once()


if __name__ == "__main__":
    unittest.main()
