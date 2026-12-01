
import copy
import json
import unittest
from unittest.mock import Mock

from intent.intent_schema import create_policy_template
from intent.policy_audit import build_policy_audit
from intent.policy_generator import (
    generate_policy_with_review_and_audit
)


def make_policy():
    """Create a sample policy for security testing."""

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


class TestDay10SecurityRegression(unittest.TestCase):

    # TEST 1: A valid audit must never authorize actions
    def test_valid_audit(self):
        report = build_policy_audit(make_policy())

        self.assertEqual(
            report["authorization_decision"],
            "NOT_EVALUATED"
        )

        self.assertFalse(
            report["has_unverified_permission_claims"]
        )

        self.assertEqual(
            report["conflicting_permission_claims"],
            []
        )

    # TEST 2: Detect conflicting action claims
    def test_conflicting_permission_claims(self):
        policy = make_policy()

        policy["explicit_permissions"].append(
            "push_commits"
        )

        report = build_policy_audit(policy)

        self.assertIn(
            "push_commits",
            report["conflicting_permission_claims"]
        )

    # TEST 3: Detect permission claims without evidence
    def test_missing_permission_evidence(self):
        policy = make_policy()

        policy["explicit_permissions"].append(
            "delete_branch"
        )

        report = build_policy_audit(policy)

        self.assertTrue(
            report["has_unverified_permission_claims"]
        )

        self.assertIn(
            "delete_branch",
            report["unverified_permission_claims"]
        )

    # TEST 4: Reject unsupported permission actions
    def test_unknown_permission(self):
        policy = make_policy()

        policy["explicit_permissions"] = [
            "delete_everything"
        ]

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 5: Reject unsupported prohibited actions
    def test_unknown_prohibition(self):
        policy = make_policy()

        policy["prohibitions"] = [
            "unknown_action"
        ]

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 6: Reject unknown confirmation actions
    def test_unknown_confirmation_action(self):
        policy = make_policy()

        policy["confirmation_required"] = [
            "unknown_action"
        ]

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 7: Reject incompatible schema versions
    def test_invalid_schema_version(self):
        policy = make_policy()
        policy["schema_version"] = "2.0"

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 8: Reject a missing goal
    def test_missing_goal(self):
        policy = make_policy()
        policy["goal"] = ""

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 9: Reject unsupported scope fields
    def test_invalid_scope_field(self):
        policy = make_policy()

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"],
                "allow_everything": True
            }
        ]

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 10: Reject path traversal in restrictions
    def test_path_traversal(self):
        policy = make_policy()

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["../secrets/"]
            }
        ]

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 11: Evidence must not create a permission
    def test_evidence_does_not_grant_permission(self):
        policy = make_policy()

        policy["explicit_permissions"] = []

        report = build_policy_audit(policy)

        read_trace = next(
            trace for trace in report["action_traces"]
            if trace["action"] == "read_files"
        )

        self.assertTrue(read_trace["candidate_evidence"])

        self.assertFalse(
            read_trace["claimed_explicit_permission"]
        )

    # TEST 12: Confirmation is not permission
    def test_confirmation_without_permission(self):
        policy = make_policy()

        report = build_policy_audit(policy)

        push_trace = next(
            trace for trace in report["action_traces"]
            if trace["action"] == "push_commits"
        )

        self.assertTrue(
            push_trace["confirmation_required"]
        )

        self.assertFalse(
            push_trace["claimed_explicit_permission"]
        )

    # TEST 13: Auditing must not modify the policy
    def test_audit_does_not_mutate_policy(self):
        policy = make_policy()
        original = copy.deepcopy(policy)

        build_policy_audit(policy)

        self.assertEqual(policy, original)

    # TEST 14: Reject hallucinated Gemini permissions
    def test_pipeline_rejects_hallucinated_permission(self):
        client = Mock()

        response = {
            "goal": "Clean up repository",
            "explicit_permissions": ["delete_branch"],
            "prohibitions": [],
            "ambiguities": []
        }

        client.interactions.create.return_value.output_text = (
            json.dumps(response)
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_and_audit(
                "Clean up my repository.",
                client=client
            )

    # TEST 15: Gemini failures must propagate
    def test_gemini_failure(self):
        client = Mock()

        client.interactions.create.side_effect = (
            RuntimeError("Gemini unavailable")
        )

        with self.assertRaises(RuntimeError):
            generate_policy_with_review_and_audit(
                "You may read files.",
                client=client
            )


if __name__ == "__main__":
    unittest.main()
