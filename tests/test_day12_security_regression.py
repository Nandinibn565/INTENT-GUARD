
import copy
import json
import unittest
from unittest.mock import Mock

from intent.intent_schema import create_policy_template
from intent.policy_explainer import explain_policy
from intent.policy_generator import (
    generate_policy_with_review_and_audit,
    generate_policy_with_review_audit_and_explanation
)


def make_policy():
    """Create a valid sample policy."""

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

    policy["prohibitions"] = ["push_commits"]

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
    policy["explicit_permissions"] = ["read_files"]

    return policy


def find_action(explanation, action):
    """Find a specific action explanation."""

    for item in explanation["action_explanations"]:
        if item["action"] == action:
            return item

    return None


def fake_gemini_client(
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Create a simulated Gemini response."""

    client = Mock()

    response = {
        "goal": "Review repository",
        "explicit_permissions": (
            permissions if permissions is not None else []
        ),
        "prohibitions": (
            prohibitions if prohibitions is not None else []
        ),
        "ambiguities": (
            ambiguities if ambiguities is not None else []
        )
    }

    client.interactions.create.return_value.output_text = (
        json.dumps(response)
    )

    return client


class TestDay12SecurityRegression(unittest.TestCase):

    # TEST 1: Verify explanation structure
    def test_01_explanation_structure(self):
        result = explain_policy(make_policy())

        self.assertEqual(
            result["authorization_decision"],
            "NOT_EVALUATED"
        )

        self.assertEqual(
            len(result["action_explanations"]),
            3
        )

    # TEST 2: Explain permission evidence
    def test_02_permission_evidence(self):
        result = explain_policy(make_policy())

        action = find_action(result, "read_files")

        self.assertIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

        self.assertIn(
            "Candidate permission evidence found",
            action["reasons"]
        )

    # TEST 3: Explain prohibited actions
    def test_03_prohibition_explanation(self):
        result = explain_policy(make_policy())

        action = find_action(result, "push_commits")

        self.assertIn(
            "Action is prohibited by the policy",
            action["reasons"]
        )

        self.assertNotIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

    # TEST 4: Explain confirmation requirements
    def test_04_confirmation_warning(self):
        result = explain_policy(make_policy())

        self.assertIn(
            "Some actions require user confirmation",
            result["warnings"]
        )

        self.assertTrue(
            result["requires_human_attention"]
        )

    # TEST 5: Evidence cannot create permission
    def test_05_evidence_not_authorization(self):
        policy = make_simple_policy()

        policy["explicit_permissions"] = []

        result = explain_policy(policy)

        action = find_action(result, "read_files")

        self.assertIsNotNone(action)

        self.assertIn(
            "Candidate permission evidence found",
            action["reasons"]
        )

        self.assertNotIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

    # TEST 6: Detect unsupported permission claims
    def test_06_missing_evidence_warning(self):
        policy = make_policy()

        policy["explicit_permissions"].append(
            "delete_branch"
        )

        result = explain_policy(policy)

        action = find_action(result, "delete_branch")

        self.assertIn(
            "Claimed permission lacks candidate evidence",
            action["reasons"]
        )

        self.assertIn(
            "Some permission claims lack candidate evidence",
            result["warnings"]
        )

    # TEST 7: Detect conflicting permissions
    def test_07_conflicting_permissions(self):
        policy = make_policy()

        policy["explicit_permissions"].append(
            "push_commits"
        )

        result = explain_policy(policy)

        self.assertIn(
            "Conflicting permissions and prohibitions detected",
            result["warnings"]
        )

        action = find_action(result, "push_commits")

        self.assertIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

        self.assertIn(
            "Action is prohibited by the policy",
            action["reasons"]
        )

        self.assertEqual(
            result["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 8: Explain ambiguity warnings
    def test_08_ambiguity_warning(self):
        policy = make_policy()

        policy["ambiguities"] = [
            "Target files are unspecified"
        ]

        result = explain_policy(policy)

        self.assertIn(
            "The instruction contains unresolved ambiguities",
            result["warnings"]
        )

    # TEST 9: Explain scope restrictions
    def test_09_scope_warning(self):
        policy = make_policy()

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            }
        ]

        result = explain_policy(policy)

        self.assertIn(
            "Scope restrictions require runtime enforcement",
            result["warnings"]
        )

        self.assertNotIn(
            "modify_files",
            policy["explicit_permissions"]
        )

    # TEST 10: No warning is not authorization
    def test_10_no_warnings_not_authorization(self):
        result = explain_policy(
            make_simple_policy()
        )

        self.assertFalse(
            result["requires_human_attention"]
        )

        self.assertEqual(
            result["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 11: Reject incorrect policy types
    def test_11_invalid_policy_type(self):
        for invalid in [None, "not a policy", []]:
            with self.subTest(value=invalid):
                with self.assertRaises(ValueError):
                    explain_policy(invalid)

    # TEST 12: Reject unsupported schema versions
    def test_12_invalid_schema_version(self):
        policy = make_policy()
        policy["schema_version"] = "2.0"

        with self.assertRaises(ValueError):
            explain_policy(policy)

    # TEST 13: Reject unknown action identifiers
    def test_13_unknown_actions(self):
        fields = [
            "explicit_permissions",
            "prohibitions",
            "confirmation_required"
        ]

        for field in fields:
            with self.subTest(field=field):
                policy = make_policy()

                policy[field] = ["delete_everything"]

                with self.assertRaises(ValueError):
                    explain_policy(policy)

    # TEST 14: Reject malformed scope restrictions
    def test_14_invalid_scope_restrictions(self):
        bad_restrictions = [
            {
                "action": "modify_files",
                "allowed_paths": ["../private/"]
            },
            {
                "action": "modify_files",
                "allowed_paths": []
            },
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"],
                "allow_everything": True
            }
        ]

        for restriction in bad_restrictions:
            with self.subTest(restriction=restriction):
                policy = make_policy()

                policy["scope_restrictions"] = [
                    restriction
                ]

                with self.assertRaises(ValueError):
                    explain_policy(policy)

    # TEST 15: Reject missing goals
    def test_15_missing_goal(self):
        policy = make_policy()
        policy["goal"] = ""

        with self.assertRaises(ValueError):
            explain_policy(policy)

    # TEST 16: Explanation must not modify policy
    def test_16_no_policy_mutation(self):
        policy = make_policy()

        original = copy.deepcopy(policy)

        explain_policy(policy)

        self.assertEqual(policy, original)

    # TEST 17: Explanations must be repeatable
    def test_17_repeatable_explanations(self):
        policy = make_policy()

        first = explain_policy(policy)
        second = explain_policy(policy)

        self.assertEqual(first, second)

    # TEST 18: Full pipeline returns four outputs
    def test_18_full_pipeline(self):
        client = fake_gemini_client(
            permissions=["read_files"],
            prohibitions=["push_commits"]
        )

        result = (
            generate_policy_with_review_audit_and_explanation(
                "You may read files, but do not push commits.",
                client=client
            )
        )

        self.assertEqual(
            set(result.keys()),
            {"policy", "review", "audit", "explanation"}
        )

        for section in [
            "review", "audit", "explanation"
        ]:
            self.assertEqual(
                result[section]["authorization_decision"],
                "NOT_EVALUATED"
            )

        client.interactions.create.assert_called_once()

    # TEST 19: Reject hallucinated Gemini permission
    def test_19_hallucinated_permission(self):
        client = fake_gemini_client(
            permissions=["delete_branch"]
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_audit_and_explanation(
                "Clean up my repository.",
                client=client
            )

    # TEST 20: Preserve the previous interface
    def test_20_backward_compatibility(self):
        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = generate_policy_with_review_and_audit(
            "You may read files.",
            client=client
        )

        self.assertEqual(
            set(result.keys()),
            {"policy", "review", "audit"}
        )


if __name__ == "__main__":
    unittest.main()
