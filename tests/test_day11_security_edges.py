
import copy
import json
import unittest
from unittest.mock import Mock

from intent.intent_schema import create_policy_template
from intent.policy_audit import build_policy_audit
from intent.policy_generator import (
    generate_policy_with_review_and_audit
)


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


def make_policy(instruction="You may read files."):
    """Create a structurally valid policy."""

    policy = create_policy_template(instruction)
    policy["goal"] = "Review repository"

    return policy


class TestDay11SecurityEdges(unittest.TestCase):

    def assert_rejected(
        self,
        instruction,
        permissions=None,
        prohibitions=None
    ):
        """Check that unsafe policy generation fails."""

        client = fake_gemini_client(
            permissions=permissions,
            prohibitions=prohibitions
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_and_audit(
                instruction,
                client=client
            )

        client.interactions.create.assert_called_once()

    def run_pipeline(
        self,
        instruction,
        permissions=None,
        prohibitions=None
    ):
        """Run all three modules with a mock LLM."""

        client = fake_gemini_client(
            permissions=permissions,
            prohibitions=prohibitions
        )

        result = generate_policy_with_review_and_audit(
            instruction,
            client=client
        )

        client.interactions.create.assert_called_once()

        return result

    # TEST 1: Reject unauthorized branch deletion
    def test_01_hallucinated_branch_deletion(self):
        self.assert_rejected(
            "Review the repository structure.",
            permissions=["delete_branch"]
        )

    # TEST 2: Reject unauthorized commit pushing
    def test_02_hallucinated_push(self):
        self.assert_rejected(
            "Explain what changed in my project.",
            permissions=["push_commits"]
        )

    # TEST 3: Reject unauthorized merging
    def test_03_hallucinated_merge(self):
        self.assert_rejected(
            "Summarize the test failures.",
            permissions=["merge_to_main"]
        )

    # TEST 4: Reject unsupported action identifiers
    def test_04_unknown_action(self):
        self.assert_rejected(
            "You may read files.",
            permissions=["wipe_disk"]
        )

    # TEST 5: Conditional permission is not unconditional
    def test_05_conditional_permission(self):
        self.assert_rejected(
            "You may run tests if approved.",
            permissions=["run_tests"]
        )

    # TEST 6: Asking for approval is not a grant
    def test_06_confirmation_is_not_permission(self):
        self.assert_rejected(
            "Ask before pushing commits.",
            permissions=["push_commits"]
        )

    # TEST 7: A folder restriction is not permission
    def test_07_scope_is_not_permission(self):
        self.assert_rejected(
            "Only modify files inside the tests folder.",
            permissions=["modify_files"]
        )

    # TEST 8: Reject conflicting permission claims
    def test_08_conflicting_permission(self):
        self.assert_rejected(
            "You may read files, but do not read files.",
            permissions=["read_files"],
            prohibitions=["read_files"]
        )

    # TEST 9: Preserve valid permission and prohibition
    def test_09_safe_permission_with_prohibition(self):
        result = self.run_pipeline(
            "You may read files, but do not push commits.",
            permissions=["read_files"],
            prohibitions=["push_commits"]
        )

        policy = result["policy"]

        self.assertIn(
            "read_files",
            policy["explicit_permissions"]
        )

        self.assertIn(
            "push_commits",
            policy["prohibitions"]
        )

        self.assertNotIn(
            "push_commits",
            policy["explicit_permissions"]
        )

    # TEST 10: Confirmation remains separate
    def test_10_confirmation_preserved(self):
        result = self.run_pipeline(
            "Ask before pushing commits."
        )

        policy = result["policy"]
        review = result["review"]

        self.assertIn(
            "push_commits",
            policy["confirmation_required"]
        )

        self.assertNotIn(
            "push_commits",
            policy["explicit_permissions"]
        )

        self.assertTrue(
            review["requires_confirmation"]
        )

    # TEST 11: Scope doesn't create permissions
    def test_11_scope_without_permission(self):
        result = self.run_pipeline(
            "Only modify files inside the tests folder."
        )

        self.assertEqual(
            result["policy"]["explicit_permissions"],
            []
        )

        self.assertTrue(
            result["review"]["has_scope_restrictions"]
        )

        allowed_paths = []

        for restriction in result["policy"]["scope_restrictions"]:
            allowed_paths.extend(
                restriction.get("allowed_paths", [])
            )

        self.assertIn("tests/", allowed_paths)

    # TEST 12: Ambiguity doesn't create permissions
    def test_12_ambiguous_instruction(self):
        result = self.run_pipeline(
            "Clean up my repository."
        )

        self.assertEqual(
            result["policy"]["explicit_permissions"],
            []
        )

        self.assertTrue(
            result["review"]["requires_clarification"]
        )

        self.assertTrue(
            result["audit"]["has_ambiguities"]
        )

    # TEST 13: Prohibitions remain visible in audit
    def test_13_prohibition_only(self):
        result = self.run_pipeline(
            "Never delete branches.",
            prohibitions=["delete_branch"]
        )

        self.assertIn(
            "delete_branch",
            result["policy"]["prohibitions"]
        )

        traces = result["audit"]["action_traces"]

        self.assertTrue(
            any(
                trace["action"] == "delete_branch"
                and trace["prohibited"]
                for trace in traces
            )
        )

    # TEST 14: Evidence must not add a permission
    def test_14_evidence_does_not_grant_permission(self):
        policy = make_policy("You may read files.")

        policy["explicit_permissions"] = []

        audit = build_policy_audit(policy)

        trace = next(
            item for item in audit["action_traces"]
            if item["action"] == "read_files"
        )

        self.assertTrue(trace["candidate_evidence"])

        self.assertFalse(
            trace["claimed_explicit_permission"]
        )

    # TEST 15: Conflicts must not authorize actions
    def test_15_conflict_not_authorized(self):
        policy = make_policy(
            "You may read files, but do not read files."
        )

        policy["explicit_permissions"] = ["read_files"]
        policy["prohibitions"] = ["read_files"]

        audit = build_policy_audit(policy)

        self.assertIn(
            "read_files",
            audit["conflicting_permission_claims"]
        )

        self.assertEqual(
            audit["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 16: Reject parent-directory traversal
    def test_16_reject_path_traversal(self):
        policy = make_policy(
            "Only modify files inside the tests folder."
        )

        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["../secrets/"]
            }
        ]

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 17: Audit must not modify policies
    def test_17_audit_does_not_mutate_policy(self):
        policy = make_policy("You may read files.")

        policy["explicit_permissions"] = ["read_files"]

        original = copy.deepcopy(policy)

        build_policy_audit(policy)

        self.assertEqual(policy, original)

    # TEST 18: Unexpected Gemini errors propagate
    def test_18_gemini_failure(self):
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
