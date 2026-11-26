
import json
import unittest
from unittest.mock import Mock

from intent.policy_generator import (
    generate_policy_from_instruction,
    generate_policy_with_review
)


def fake_gemini_client(
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Create a fake Gemini client for testing."""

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


class TestDay9PolicyIntegration(unittest.TestCase):

    # TEST 1: Return both policy and review report
    def test_combined_output(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = generate_policy_with_review(
            "You may read files.",
            client=client
        )

        self.assertIn("policy", result)
        self.assertIn("review", result)

        self.assertEqual(
            result["review"]["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 2: Preserve ambiguity warnings
    def test_ambiguity_review(self):

        client = fake_gemini_client(
            ambiguities=["Target files are unspecified"]
        )

        result = generate_policy_with_review(
            "Clean up my repository.",
            client=client
        )

        self.assertTrue(
            result["review"]["requires_clarification"]
        )

        self.assertTrue(
            result["policy"]["ambiguities"]
        )

    # TEST 3: Recognize confirmation requirements
    def test_confirmation_review(self):

        client = fake_gemini_client()

        result = generate_policy_with_review(
            "Ask before pushing commits.",
            client=client
        )

        self.assertTrue(
            result["review"]["requires_confirmation"]
        )

        self.assertIn(
            "push_commits",
            result["policy"]["confirmation_required"]
        )

    # TEST 4: Recognize scope restrictions
    def test_scope_review(self):

        client = fake_gemini_client()

        result = generate_policy_with_review(
            "Only modify files inside the tests folder.",
            client=client
        )

        self.assertTrue(
            result["review"]["has_scope_restrictions"]
        )

        self.assertTrue(
            result["policy"]["scope_restrictions"]
        )

    # TEST 5: Reject hallucinated permissions
    def test_unverified_permission_rejected(self):

        client = fake_gemini_client(
            permissions=["delete_branch"]
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review(
                "Clean up my repository.",
                client=client
            )

    # TEST 6: Preserve the existing policy interface
    def test_existing_interface_unchanged(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        policy = generate_policy_from_instruction(
            "You may read files.",
            client=client
        )

        self.assertIn(
            "explicit_permissions",
            policy
        )

        self.assertNotIn("review", policy)

    # TEST 7: Review must never return ALLOW
    def test_no_authorization_decision(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = generate_policy_with_review(
            "You may read files.",
            client=client
        )

        self.assertEqual(
            result["review"]["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 8: Gemini failures must propagate
    def test_gemini_failure(self):

        client = Mock()
        client.interactions.create.side_effect = (
            RuntimeError("Gemini API unavailable")
        )

        with self.assertRaises(RuntimeError):
            generate_policy_with_review(
                "You may read files.",
                client=client
            )


if __name__ == "__main__":
    unittest.main()
