
import copy
import unittest

from intent.intent_schema import create_policy_template
from intent.policy_explainer import explain_policy


def make_policy():
    """Create a sample policy for explanation tests."""

    instruction = (
        "You may read files and run tests, "
        "but do not push commits. "
        "Ask before pushing commits."
    )

    policy = create_policy_template(instruction)

    policy["goal"] = "Review repository"

    policy["explicit_permissions"] = [
        "read_files",
        "run_tests"
    ]

    policy["prohibitions"] = [
        "push_commits"
    ]

    policy["confirmation_required"] = [
        "push_commits"
    ]

    return policy


def make_simple_policy():
    """Create a policy without warnings."""

    policy = create_policy_template(
        "You may read files."
    )

    policy["goal"] = "Review repository"

    policy["explicit_permissions"] = [
        "read_files"
    ]

    return policy


def find_action(explanation, action):
    """Find an explanation for an action."""

    for item in explanation["action_explanations"]:
        if item["action"] == action:
            return item

    return None


class TestDay12PolicyExplainer(unittest.TestCase):

    # TEST 1: Verify explanation structure
    def test_01_explanation_structure(self):
        explanation = explain_policy(make_policy())

        self.assertIn("goal", explanation)
        self.assertIn("action_explanations", explanation)
        self.assertIn("warnings", explanation)
        self.assertIn(
            "requires_human_attention",
            explanation
        )

        self.assertEqual(
            len(explanation["action_explanations"]),
            3
        )

    # TEST 2: Verify readable action labels
    def test_02_action_labels(self):
        explanation = explain_policy(make_policy())

        read_action = find_action(
            explanation, "read_files"
        )

        push_action = find_action(
            explanation, "push_commits"
        )

        self.assertEqual(
            read_action["label"],
            "Read files"
        )

        self.assertEqual(
            push_action["label"],
            "Push commits"
        )

    # TEST 3: Explain explicit permission claims
    def test_03_permission_explanation(self):
        explanation = explain_policy(make_policy())

        action = find_action(
            explanation, "read_files"
        )

        self.assertIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

    # TEST 4: Explain candidate evidence
    def test_04_permission_evidence(self):
        explanation = explain_policy(make_policy())

        action = find_action(
            explanation, "run_tests"
        )

        self.assertIn(
            "Candidate permission evidence found",
            action["reasons"]
        )

        self.assertIn(
            "run tests",
            action["candidate_evidence"]
        )

    # TEST 5: Explain prohibited actions
    def test_05_prohibition_explanation(self):
        explanation = explain_policy(make_policy())

        action = find_action(
            explanation, "push_commits"
        )

        self.assertIn(
            "Action is prohibited by the policy",
            action["reasons"]
        )

    # TEST 6: Explain confirmation requirements
    def test_06_confirmation_explanation(self):
        explanation = explain_policy(make_policy())

        action = find_action(
            explanation, "push_commits"
        )

        self.assertIn(
            "User confirmation is required",
            action["reasons"]
        )

        self.assertIn(
            "Some actions require user confirmation",
            explanation["warnings"]
        )

        self.assertTrue(
            explanation["requires_human_attention"]
        )

    # TEST 7: Warn about missing evidence
    def test_07_missing_permission_evidence(self):
        policy = make_policy()

        policy["explicit_permissions"].append(
            "delete_branch"
        )

        explanation = explain_policy(policy)

        action = find_action(
            explanation, "delete_branch"
        )

        self.assertIn(
            "Claimed permission lacks candidate evidence",
            action["reasons"]
        )

        self.assertIn(
            "Some permission claims lack candidate evidence",
            explanation["warnings"]
        )

    # TEST 8: Detect conflicting permission claims
    def test_08_conflicting_permissions(self):
        policy = make_policy()

        policy["explicit_permissions"].append(
            "push_commits"
        )

        explanation = explain_policy(policy)

        self.assertIn(
            "Conflicting permissions and prohibitions detected",
            explanation["warnings"]
        )

        action = find_action(
            explanation, "push_commits"
        )

        self.assertIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

        self.assertIn(
            "Action is prohibited by the policy",
            action["reasons"]
        )

    # TEST 9: Explain unresolved ambiguities
    def test_09_ambiguity_warning(self):
        policy = make_policy()

        policy["ambiguities"] = [
            "Target files are unspecified"
        ]

        explanation = explain_policy(policy)

        self.assertIn(
            "The instruction contains unresolved ambiguities",
            explanation["warnings"]
        )

    # TEST 10: Explain scope restrictions
    def test_10_scope_warning(self):
        policy = make_policy()

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            }
        ]

        explanation = explain_policy(policy)

        self.assertIn(
            "Scope restrictions require runtime enforcement",
            explanation["warnings"]
        )

    # TEST 11: Handle policies without warnings
    def test_11_no_warnings(self):
        explanation = explain_policy(
            make_simple_policy()
        )

        self.assertEqual(
            explanation["warnings"],
            []
        )

        self.assertFalse(
            explanation["requires_human_attention"]
        )

    # TEST 12: Never issue an authorization decision
    def test_12_no_authorization_decision(self):
        explanation = explain_policy(make_policy())

        self.assertEqual(
            explanation["authorization_decision"],
            "NOT_EVALUATED"
        )

        simple = explain_policy(
            make_simple_policy()
        )

        self.assertEqual(
            simple["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 13: Do not modify the original policy
    def test_13_no_policy_mutation(self):
        policy = make_policy()

        original = copy.deepcopy(policy)

        explain_policy(policy)

        self.assertEqual(policy, original)

    # TEST 14: Reject incorrect policy types
    def test_14_invalid_policy_type(self):
        with self.assertRaises(ValueError):
            explain_policy("not a policy")

    # TEST 15: Reject unsupported schema versions
    def test_15_invalid_schema_version(self):
        policy = make_policy()

        policy["schema_version"] = "2.0"

        with self.assertRaises(ValueError):
            explain_policy(policy)

    # TEST 16: Reject unsupported actions
    def test_16_unknown_action(self):
        policy = make_policy()

        policy["explicit_permissions"] = [
            "delete_everything"
        ]

        with self.assertRaises(ValueError):
            explain_policy(policy)

    # TEST 17: Reject unsafe scope paths
    def test_17_invalid_scope_path(self):
        policy = make_policy()

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["../secrets/"]
            }
        ]

        with self.assertRaises(ValueError):
            explain_policy(policy)

    # TEST 18: Evidence must not create permission
    def test_18_evidence_not_authorization(self):
        policy = make_simple_policy()

        policy["explicit_permissions"] = []

        explanation = explain_policy(policy)

        action = find_action(
            explanation, "read_files"
        )

        self.assertIsNotNone(action)

        self.assertIn(
            "Candidate permission evidence found",
            action["reasons"]
        )

        self.assertNotIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

        self.assertEqual(
            explanation["authorization_decision"],
            "NOT_EVALUATED"
        )


if __name__ == "__main__":
    unittest.main()
