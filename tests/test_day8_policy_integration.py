
import json
import unittest
from unittest.mock import Mock

from intent.policy_generator import (
    generate_policy_from_instruction
)


def fake_gemini_client(
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """
    Create a mock Gemini client.
    No real API request will be made.
    """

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


class TestDay8PolicyIntegration(unittest.TestCase):

    # TEST 1: Accept supported permission claims
    def test_verified_permissions(self):

        client = fake_gemini_client(
            permissions=["read_files", "run_tests"]
        )

        policy = generate_policy_from_instruction(
            "You may read files and run tests.",
            client=client
        )

        self.assertEqual(
            policy["explicit_permissions"],
            ["read_files", "run_tests"]
        )

        client.interactions.create.assert_called_once()

    # TEST 2: Reject hallucinated branch-deletion permission
    def test_unverified_delete_branch(self):

        client = fake_gemini_client(
            permissions=["delete_branch"]
        )

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "Clean up my repository.",
                client=client
            )

    # TEST 3: Reject negative permission claims
    def test_negative_permission(self):

        client = fake_gemini_client(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "You may not run tests.",
                client=client
            )

    # TEST 4: Reject unsupported conditional claims
    def test_conditional_permission(self):

        client = fake_gemini_client(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy_from_instruction(
                "You may run tests only if approved.",
                client=client
            )

    # TEST 5: Preserve ambiguity without adding permissions
    def test_ambiguous_instruction(self):

        client = fake_gemini_client(
            ambiguities=["Target files are unspecified"]
        )

        policy = generate_policy_from_instruction(
            "Clean up my repository.",
            client=client
        )

        self.assertEqual(
            policy["explicit_permissions"],
            []
        )

        self.assertTrue(policy["ambiguities"])

    # TEST 6: Do not invent permissions Gemini omitted
    def test_missing_llm_permission_is_not_added(self):

        client = fake_gemini_client(
            permissions=["read_files"]
        )

        policy = generate_policy_from_instruction(
            "You may read files and run tests.",
            client=client
        )

        self.assertEqual(
            policy["explicit_permissions"],
            ["read_files"]
        )

    # TEST 7: Preserve prohibitions
    def test_prohibitions_preserved(self):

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


if __name__ == "__main__":
    unittest.main()
