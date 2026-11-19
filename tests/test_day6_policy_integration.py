
import unittest

from intent.constraint_extractor import extract_constraints
from intent.llm_intent_parser import IntentProfile
from intent.policy_generator import generate_policy


class TestDay6PolicyIntegration(unittest.TestCase):

    def make_profile(
        self,
        permissions=None,
        prohibitions=None
    ):
        return IntentProfile(
            goal="Review repository",
            explicit_permissions=permissions or [],
            prohibitions=prohibitions or [],
            ambiguities=[]
        )

    # Test 1: Recognize "may not"
    def test_may_not_run_tests(self):
        result = extract_constraints(
            "You may not run tests."
        )

        self.assertIn(
            "run_tests",
            result["prohibitions"]
        )

    # Test 2: Recognize "cannot"
    def test_cannot_push_commits(self):
        result = extract_constraints(
            "You cannot push commits."
        )

        self.assertIn(
            "push_commits",
            result["prohibitions"]
        )

    # Test 3: Merge all extracted constraints
    def test_constraints_integrated_into_policy(self):
        instruction = (
            "Review the repository. "
            "Never delete branches. "
            "Only modify files inside the tests folder. "
            "Don't change public APIs. "
            "Ask before pushing commits."
        )

        profile = self.make_profile(
            permissions=["read_files"]
        )

        policy = generate_policy(
            instruction,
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

        self.assertEqual(
            len(policy["scope_restrictions"]),
            2
        )

    # Test 4: Reject a conflicting LLM permission
    def test_conflicting_llm_permission(self):
        profile = self.make_profile(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy(
                "You may not run tests.",
                profile
            )

    # Test 5: A scope restriction grants no permission
    def test_scope_does_not_grant_permission(self):
        profile = self.make_profile()

        policy = generate_policy(
            "Only modify files inside the tests folder.",
            profile
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        self.assertEqual(
            policy["scope_restrictions"][0]["allowed_paths"],
            ["tests/"]
        )

    # Test 6: Confirmation is kept separately
    def test_confirmation_still_required(self):
        profile = self.make_profile(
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


if __name__ == "__main__":
    unittest.main()
