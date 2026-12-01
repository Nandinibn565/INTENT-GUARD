
import unittest

from intent.intent_schema import create_policy_template
from intent.policy_review import review_policy


def make_policy():
    """
    Create a valid sample policy for testing.
    """

    policy = create_policy_template(
        "Review the repository."
    )

    policy["goal"] = "Review repository"

    return policy


class TestDay9PolicyReview(unittest.TestCase):

    # TEST 1: A valid policy produces a review report
    def test_valid_policy(self):

        policy = make_policy()

        report = review_policy(policy)

        self.assertEqual(
            report["authorization_decision"],
            "NOT_EVALUATED"
        )

        self.assertEqual(
            report["conflicting_actions"],
            []
        )

        self.assertEqual(
            report["review_reasons"],
            []
        )

    # TEST 2: Detect unresolved ambiguities
    def test_ambiguity_detection(self):

        policy = make_policy()

        policy["ambiguities"] = [
            "Target files are unspecified"
        ]

        report = review_policy(policy)

        self.assertTrue(
            report["requires_clarification"]
        )

        self.assertIn(
            "Unresolved ambiguities require clarification",
            report["review_reasons"]
        )

    # TEST 3: Detect confirmation requirements
    def test_confirmation_required(self):

        policy = make_policy()

        policy["confirmation_required"] = [
            "push_commits"
        ]

        report = review_policy(policy)

        self.assertTrue(
            report["requires_confirmation"]
        )

    # TEST 4: Detect scope restrictions
    def test_scope_restrictions(self):

        policy = make_policy()

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            }
        ]

        report = review_policy(policy)

        self.assertTrue(
            report["has_scope_restrictions"]
        )

    # TEST 5: Detect conflicting actions
    def test_conflicting_permissions(self):

        policy = make_policy()

        policy["explicit_permissions"] = [
            "run_tests"
        ]

        policy["prohibitions"] = [
            "run_tests"
        ]

        report = review_policy(policy)

        self.assertEqual(
            report["conflicting_actions"],
            ["run_tests"]
        )

        self.assertIn(
            "Conflicting permissions and prohibitions detected",
            report["review_reasons"]
        )

    # TEST 6: Detect multiple review conditions
    def test_combined_review_conditions(self):

        policy = make_policy()

        policy["ambiguities"] = [
            "Cleanup scope is unclear"
        ]

        policy["confirmation_required"] = [
            "push_commits"
        ]

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            }
        ]

        report = review_policy(policy)

        self.assertTrue(
            report["requires_clarification"]
        )

        self.assertTrue(
            report["requires_confirmation"]
        )

        self.assertTrue(
            report["has_scope_restrictions"]
        )

        self.assertEqual(
            len(report["review_reasons"]),
            3
        )

    # TEST 7: Reject empty instructions
    def test_empty_instruction(self):

        policy = make_policy()

        policy["original_instruction"] = ""

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 8: Reject empty goals
    def test_empty_goal(self):

        policy = make_policy()

        policy["goal"] = ""

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 9: Reject missing required fields
    def test_missing_field(self):

        policy = make_policy()

        del policy["prohibitions"]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 10: Reject invalid policy types
    def test_invalid_policy_type(self):

        with self.assertRaises(ValueError):
            review_policy("invalid policy")

    # TEST 11: Reject incorrectly typed lists
    def test_invalid_list_field(self):

        policy = make_policy()

        policy["confirmation_required"] = (
            "push_commits"
        )

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 12: Reject invalid permission items
    def test_invalid_permission_item(self):

        policy = make_policy()

        policy["explicit_permissions"] = [
            None
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 13: Reject invalid scope entries
    def test_invalid_scope_restriction(self):

        policy = make_policy()

        policy["scope_restrictions"] = [
            "tests/"
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 14: Review module never authorizes actions
    def test_no_authorization_decision(self):

        policy = make_policy()

        policy["explicit_permissions"] = [
            "read_files"
        ]

        report = review_policy(policy)

        self.assertEqual(
            report["authorization_decision"],
            "NOT_EVALUATED"
        )


if __name__ == "__main__":
    unittest.main()
