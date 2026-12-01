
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
    """Build a test Intent Profile without calling Gemini."""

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


class TestDay6SafetyRegression(unittest.TestCase):

    # TEST 1: Explicit restriction is preserved
    def test_branch_deletion_is_prohibited(self):

        policy = generate_policy(
            "Never delete branches.",
            make_profile()
        )

        self.assertIn(
            "delete_branch",
            policy["prohibitions"]
        )

    # TEST 2: A prohibited action cannot also be permitted
    def test_conflicting_llm_permission_rejected(self):

        profile = make_profile(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy(
                "You may not run tests.",
                profile
            )

    # TEST 3: Multiple restrictions must be preserved
    def test_multiple_prohibitions(self):

        policy = generate_policy(
            "Do not modify files or push commits.",
            make_profile()
        )

        self.assertIn(
            "modify_files",
            policy["prohibitions"]
        )

        self.assertIn(
            "push_commits",
            policy["prohibitions"]
        )

    # TEST 4: Folder restriction does not grant permission
    def test_scope_does_not_grant_permission(self):

        policy = generate_policy(
            "Only modify files inside the tests folder.",
            make_profile()
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        self.assertIn(
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            },
            policy["scope_restrictions"]
        )

    # TEST 5: Confirmation does not grant permission
    def test_confirmation_is_not_permission(self):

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

    # TEST 6: Authorized action can still need confirmation
    def test_permission_with_confirmation(self):

        profile = make_profile(
            permissions=["push_commits"]
        )

        policy = generate_policy(
            "You may push commits, but ask before pushing commits.",
            profile
        )

        self.assertIn(
            "push_commits",
            policy["explicit_permissions"]
        )

        self.assertIn(
            "push_commits",
            policy["confirmation_required"]
        )

    # TEST 7: Public API restriction must be preserved
    def test_public_api_protection(self):

        policy = generate_policy(
            "Don't change public APIs.",
            make_profile()
        )

        self.assertIn(
            {
                "action": "modify_files",
                "forbidden_resources": ["public_api"]
            },
            policy["scope_restrictions"]
        )

    # TEST 8: Duplicate restrictions are removed
    def test_duplicate_prohibition_removed(self):

        policy = generate_policy(
            "Never delete branches. Do not delete branches.",
            make_profile()
        )

        self.assertEqual(
            policy["prohibitions"].count("delete_branch"),
            1
        )

    # TEST 9: Unsupported actions are rejected
    def test_unknown_action_rejected(self):

        profile = make_profile(
            permissions=["delete_everything"]
        )

        with self.assertRaises(ValueError):
            generate_policy(
                "Review repository.",
                profile
            )

    # TEST 10: Empty instruction never reaches Gemini
    def test_empty_instruction_skips_gemini(self):

        fake_client = Mock()

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "   ",
                client=fake_client
            )

        fake_client.interactions.create.assert_not_called()

    # TEST 11: Non-text instruction never reaches Gemini
    def test_invalid_type_skips_gemini(self):

        fake_client = Mock()

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                None,
                client=fake_client
            )

        fake_client.interactions.create.assert_not_called()

    # TEST 12: Ambiguity is preserved
    def test_ambiguity_does_not_grant_permission(self):

        profile = make_profile(
            ambiguities=["Cleanup scope is unclear"]
        )

        policy = generate_policy(
            "Clean up my repository.",
            profile
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        self.assertIn(
            "Cleanup scope is unclear",
            policy["ambiguities"]
        )


if __name__ == "__main__":
    unittest.main()
