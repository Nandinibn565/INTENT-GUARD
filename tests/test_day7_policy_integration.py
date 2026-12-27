
import unittest

from intent.llm_intent_parser import IntentProfile
from intent.policy_generator import generate_policy


class TestDay7PolicyIntegration(unittest.TestCase):

    def make_profile(
        self,
        permissions=None,
        prohibitions=None,
        ambiguities=None
    ):
        return IntentProfile(
            goal="Review repository",
            explicit_permissions=permissions or [],
            prohibitions=prohibitions or [],
            ambiguities=ambiguities or []
        )

    # Test 1: Rule-based ambiguity is integrated
    def test_rule_based_ambiguity(self):

        profile = self.make_profile()

        policy = generate_policy(
            "Clean up my repository.",
            profile
        )

        self.assertTrue(policy["ambiguities"])

        self.assertIn(
            "Cleanup scope is unclear: which files or branches may be changed?",
            policy["ambiguities"]
        )

    # Test 2: Gemini ambiguities are preserved
    def test_llm_ambiguity_preserved(self):

        profile = self.make_profile(
            ambiguities=["Target files are unspecified"]
        )

        policy = generate_policy(
            "Review repository files.",
            profile
        )

        self.assertIn(
            "Target files are unspecified",
            policy["ambiguities"]
        )

    # Test 3: Gemini and rule-based ambiguities combine
    def test_combined_ambiguities(self):

        profile = self.make_profile(
            ambiguities=["Target files are unspecified"]
        )

        policy = generate_policy(
            "Clean up my repository.",
            profile
        )

        self.assertEqual(
            len(policy["ambiguities"]),
            2
        )

    # Test 4: Exact duplicates are removed
    def test_duplicate_ambiguities_removed(self):

        message = (
            "Cleanup scope is unclear: "
            "which files or branches may be changed?"
        )

        profile = self.make_profile(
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

    # Test 5: Clear instruction produces no ambiguity
    def test_clear_instruction(self):

        profile = self.make_profile(
            permissions=["read_files", "run_tests"],
            prohibitions=["modify_files"]
        )

        instruction = (
            "Diagnose failing tests. "
            "You may read files and run tests, "
            "but do not modify files."
        )

        policy = generate_policy(
            instruction,
            profile
        )

        self.assertEqual(
            policy["ambiguities"],
            []
        )

    # Test 6: Ambiguity does not grant permissions
    def test_ambiguity_does_not_grant_permission(self):

        profile = self.make_profile()

        policy = generate_policy(
            "Clean up my repository.",
            profile
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        self.assertTrue(
            policy["ambiguities"]
        )

    # Test 7: Existing constraints remain intact
    def test_constraints_preserved(self):

        profile = self.make_profile()

        policy = generate_policy(
            "Clean up my repository. "
            "Never delete branches. "
            "Ask before pushing commits.",
            profile
        )

        self.assertIn(
            "delete_branch",
            policy["prohibitions"]
        )

        self.assertIn(
            "push_commits",
            policy["confirmation_required"]
        )

        self.assertTrue(
            policy["ambiguities"]
        )


if __name__ == "__main__":
    unittest.main()
