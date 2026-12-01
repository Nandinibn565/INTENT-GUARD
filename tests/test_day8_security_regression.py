
import json
import unittest
from unittest.mock import Mock

from intent.permission_evidence import (
    extract_permission_evidence
)

from intent.policy_generator import (
    generate_policy_from_instruction
)


def fake_gemini_client(
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Build a fake Gemini client for testing."""

    client = Mock()

    response = {
        "goal": "Review repository",
        "explicit_permissions": permissions or [],
        "prohibitions": prohibitions or [],
        "ambiguities": ambiguities or []
    }

    client.interactions.create.return_value.output_text = (
        json.dumps(response)
    )

    return client


class TestDay8SecurityRegression(unittest.TestCase):

    # TEST 1: Reject "if approved" as unconditional permission
    def test_if_approved(self):
        result = extract_permission_evidence(
            "You may run tests if approved."
        )

        self.assertNotIn("run_tests", result)

    # TEST 2: A condition can apply to an entire action list
    def test_conditional_action_list(self):
        result = extract_permission_evidence(
            "You may read files and run tests "
            "provided that I approve."
        )

        self.assertEqual(result, {})

    # TEST 3: Reject "subject to approval"
    def test_subject_to_approval(self):
        result = extract_permission_evidence(
            "You may push commits subject to approval."
        )

        self.assertNotIn("push_commits", result)

    # TEST 4: Unconditional permission still works
    def test_valid_explicit_permissions(self):
        result = extract_permission_evidence(
            "You may read files and run tests."
        )

        self.assertIn("read_files", result)
        self.assertIn("run_tests", result)

    # TEST 5: Reject hallucinated permission
    def test_hallucinated_permission(self):
        client = fake_gemini_client(
            permissions=["delete_branch"]
        )

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "Clean up my repository.",
                client=client
            )

    # TEST 6: Imperative request isn't evidence
    # under the current explicit-permission rules
    def test_no_explicit_permission_phrase(self):
        client = fake_gemini_client(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "Please run tests.",
                client=client
            )

    # TEST 7: Contradictory instructions are rejected
    def test_permission_prohibition_conflict(self):
        client = fake_gemini_client(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "You may run tests, but do not run tests.",
                client=client
            )

    # TEST 8: Preserve prohibitions
    def test_prohibition_preserved(self):
        client = fake_gemini_client(
            permissions=["read_files"],
            prohibitions=["push_commits"]
        )

        policy = generate_policy_from_instruction(
            "You may read files, but do not push commits.",
            client=client
        )

        self.assertIn(
            "read_files",
            policy["explicit_permissions"]
        )

        self.assertIn(
            "push_commits",
            policy["prohibitions"]
        )

    # TEST 9: Confirmation requirement is preserved
    def test_confirmation_required(self):
        client = fake_gemini_client(
            permissions=["push_commits"]
        )

        policy = generate_policy_from_instruction(
            "You may push commits, "
            "but ask before pushing commits.",
            client=client
        )

        self.assertIn(
            "push_commits",
            policy["confirmation_required"]
        )

    # TEST 10: Ambiguity doesn't create permission
    def test_ambiguity_safety(self):
        client = fake_gemini_client()

        policy = generate_policy_from_instruction(
            "Clean up my repository.",
            client=client
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        self.assertTrue(policy["ambiguities"])

    # TEST 11: Empty instruction never calls Gemini
    def test_empty_instruction(self):
        client = fake_gemini_client()

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "   ",
                client=client
            )

        client.interactions.create.assert_not_called()

    # TEST 12: Gemini omissions are not filled
    # with newly invented permissions
    def test_no_invented_permissions(self):
        client = fake_gemini_client(
            permissions=[]
        )

        policy = generate_policy_from_instruction(
            "You may read files and run tests.",
            client=client
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

    # TEST 13: Gemini API failure must propagate
    def test_gemini_failure(self):
        client = Mock()

        client.interactions.create.side_effect = (
            RuntimeError("Gemini API unavailable")
        )

        with self.assertRaises(RuntimeError):
            generate_policy_from_instruction(
                "You may read files.",
                client=client
            )


if __name__ == "__main__":
    unittest.main()
