
import json
import unittest
from unittest.mock import Mock

from intent.policy_generator import (
    generate_policy_with_review,
    generate_policy_with_review_and_audit
)


def fake_gemini_client(
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Create a mock Gemini client."""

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


class TestDay10PolicyIntegration(unittest.TestCase):

    # TEST 1: Return all three outputs
    def test_combined_output(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = generate_policy_with_review_and_audit(
            "You may read files.",
            client=client
        )

        self.assertIn("policy", result)
        self.assertIn("review", result)
        self.assertIn("audit", result)

        client.interactions.create.assert_called_once()

    # TEST 2: Audit tracks permission evidence
    def test_permission_evidence(self):

        client = fake_gemini_client(
            permissions=["read_files", "run_tests"]
        )

        result = generate_policy_with_review_and_audit(
            "You may read files and run tests.",
            client=client
        )

        traces = result["audit"]["action_traces"]

        actions = {
            trace["action"]: trace
            for trace in traces
        }

        self.assertIn("read_files", actions)
        self.assertIn("run_tests", actions)

        self.assertIn(
            "read files",
            actions["read_files"]["candidate_evidence"]
        )

        self.assertFalse(
            actions["run_tests"]["missing_candidate_evidence"]
        )

    # TEST 3: Preserve prohibited actions
    def test_prohibition_preserved(self):

        client = fake_gemini_client(
            permissions=["read_files"],
            prohibitions=["push_commits"]
        )

        result = generate_policy_with_review_and_audit(
            "You may read files, but do not push commits.",
            client=client
        )

        self.assertIn(
            "push_commits",
            result["policy"]["prohibitions"]
        )

        traces = result["audit"]["action_traces"]

        self.assertTrue(
            any(
                trace["action"] == "push_commits"
                and trace["prohibited"]
                for trace in traces
            )
        )

    # TEST 4: Preserve confirmation requirements
    def test_confirmation_requirement(self):

        client = fake_gemini_client()

        result = generate_policy_with_review_and_audit(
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

    # TEST 5: Preserve ambiguity warnings
    def test_ambiguity_preserved(self):

        client = fake_gemini_client(
            ambiguities=["Target files are unspecified"]
        )

        result = generate_policy_with_review_and_audit(
            "Clean up my repository.",
            client=client
        )

        self.assertTrue(
            result["review"]["requires_clarification"]
        )

        self.assertTrue(
            result["audit"]["has_ambiguities"]
        )

    # TEST 6: Reject hallucinated permissions
    def test_unverified_permission_rejected(self):

        client = fake_gemini_client(
            permissions=["delete_branch"]
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_and_audit(
                "Clean up my repository.",
                client=client
            )

    # TEST 7: Preserve existing interface
    def test_old_interface_unchanged(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = generate_policy_with_review(
            "You may read files.",
            client=client
        )

        self.assertIn("policy", result)
        self.assertIn("review", result)
        self.assertNotIn("audit", result)

    # TEST 8: Audit never authorizes actions
    def test_no_authorization_decision(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        result = generate_policy_with_review_and_audit(
            "You may read files.",
            client=client
        )

        self.assertEqual(
            result["review"]["authorization_decision"],
            "NOT_EVALUATED"
        )

        self.assertEqual(
            result["audit"]["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 9: Gemini failures must propagate
    def test_gemini_failure(self):

        client = Mock()

        client.interactions.create.side_effect = (
            RuntimeError("Gemini API unavailable")
        )

        with self.assertRaises(RuntimeError):
            generate_policy_with_review_and_audit(
                "You may read files.",
                client=client
            )


if __name__ == "__main__":
    unittest.main()
