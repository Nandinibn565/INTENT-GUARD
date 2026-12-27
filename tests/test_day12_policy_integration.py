
import json
import unittest
from unittest.mock import Mock

from intent.policy_generator import (
    generate_policy_with_review_and_audit,
    generate_policy_with_review_audit_and_explanation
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


def find_explanation(result, action):
    """Find a human-readable explanation for an action."""

    for item in result["explanation"]["action_explanations"]:
        if item["action"] == action:
            return item

    return None


class TestDay12PolicyIntegration(unittest.TestCase):

    # TEST 1: Verify that all four outputs exist
    def test_01_four_outputs(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = (
            generate_policy_with_review_audit_and_explanation(
                "You may read files.",
                client=client
            )
        )

        self.assertEqual(
            set(result.keys()),
            {"policy", "review", "audit", "explanation"}
        )

        client.interactions.create.assert_called_once()

    # TEST 2: Verify the generated policy is preserved
    def test_02_policy_preserved(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = (
            generate_policy_with_review_audit_and_explanation(
                "You may read files.",
                client=client
            )
        )

        self.assertIn(
            "read_files",
            result["policy"]["explicit_permissions"]
        )

        self.assertEqual(
            result["explanation"]["goal"],
            result["policy"]["goal"]
        )

    # TEST 3: Explain explicit permissions
    def test_03_permission_explanation(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = (
            generate_policy_with_review_audit_and_explanation(
                "You may read files.",
                client=client
            )
        )

        action = find_explanation(result, "read_files")

        self.assertIsNotNone(action)

        self.assertIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

        self.assertIn(
            "Candidate permission evidence found",
            action["reasons"]
        )

    # TEST 4: Explain prohibited actions
    def test_04_prohibition_explanation(self):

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

        action = find_explanation(result, "push_commits")

        self.assertIsNotNone(action)

        self.assertIn(
            "Action is prohibited by the policy",
            action["reasons"]
        )

    # TEST 5: Explain confirmation requirements
    def test_05_confirmation_explanation(self):

        client = fake_gemini_client()

        result = (
            generate_policy_with_review_audit_and_explanation(
                "Ask before pushing commits.",
                client=client
            )
        )

        self.assertTrue(
            result["review"]["requires_confirmation"]
        )

        self.assertIn(
            "Some actions require user confirmation",
            result["explanation"]["warnings"]
        )

        self.assertTrue(
            result["explanation"]["requires_human_attention"]
        )

    # TEST 6: Explain ambiguities
    def test_06_ambiguity_explanation(self):

        client = fake_gemini_client(
            ambiguities=["Target files are unspecified"]
        )

        result = (
            generate_policy_with_review_audit_and_explanation(
                "Clean up my repository.",
                client=client
            )
        )

        self.assertTrue(
            result["review"]["requires_clarification"]
        )

        self.assertIn(
            "The instruction contains unresolved ambiguities",
            result["explanation"]["warnings"]
        )

    # TEST 7: Explain scope restrictions
    def test_07_scope_explanation(self):

        client = fake_gemini_client()

        result = (
            generate_policy_with_review_audit_and_explanation(
                "Only modify files inside the tests folder.",
                client=client
            )
        )

        self.assertTrue(
            result["review"]["has_scope_restrictions"]
        )

        self.assertIn(
            "Scope restrictions require runtime enforcement",
            result["explanation"]["warnings"]
        )

        # Scope wording alone must not create permission
        self.assertEqual(
            result["policy"]["explicit_permissions"],
            []
        )

    # TEST 8: Reject unsupported permissions
    def test_08_unverified_permission_rejected(self):

        client = fake_gemini_client(
            permissions=["delete_branch"]
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_audit_and_explanation(
                "Clean up my repository.",
                client=client
            )

    # TEST 9: Preserve the old three-output interface
    def test_09_backward_compatibility(self):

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

    # TEST 10: No component authorizes execution
    def test_10_no_authorization_decision(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = (
            generate_policy_with_review_audit_and_explanation(
                "You may read files.",
                client=client
            )
        )

        for section in ["review", "audit", "explanation"]:
            self.assertEqual(
                result[section]["authorization_decision"],
                "NOT_EVALUATED"
            )

    # TEST 11: Propagate Gemini failures
    def test_11_gemini_failure(self):

        client = Mock()

        client.interactions.create.side_effect = (
            RuntimeError("Gemini unavailable")
        )

        with self.assertRaises(RuntimeError):
            generate_policy_with_review_audit_and_explanation(
                "You may read files.",
                client=client
            )


if __name__ == "__main__":
    unittest.main()
