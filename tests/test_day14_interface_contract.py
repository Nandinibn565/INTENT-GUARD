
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


def run_pipeline(
    instruction,
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Run the final Person 1 interface."""

    client = fake_gemini_client(
        permissions=permissions,
        prohibitions=prohibitions,
        ambiguities=ambiguities
    )

    result = (
        generate_policy_with_review_audit_and_explanation(
            instruction,
            client=client
        )
    )

    client.interactions.create.assert_called_once()

    return result


class TestDay14InterfaceContract(unittest.TestCase):

    # TEST 1: All four outputs must exist
    def test_01_four_output_structure(self):
        result = run_pipeline(
            "You may read files.",
            permissions=["read_files"]
        )

        self.assertEqual(
            set(result.keys()),
            {"policy", "review", "audit", "explanation"}
        )

        for value in result.values():
            self.assertIsInstance(value, dict)

    # TEST 2: Preserve the original user instruction
    def test_02_instruction_integrity(self):
        instruction = "You may read files."

        result = run_pipeline(
            instruction,
            permissions=["read_files"]
        )

        self.assertEqual(
            result["policy"]["original_instruction"],
            instruction
        )

        self.assertEqual(
            result["explanation"]["goal"],
            result["policy"]["goal"]
        )

    # TEST 3: Reporting modules cannot authorize actions
    def test_03_no_authorization_decision(self):
        result = run_pipeline(
            "You may read files.",
            permissions=["read_files"]
        )

        for section in [
            "review", "audit", "explanation"
        ]:
            self.assertEqual(
                result[section]["authorization_decision"],
                "NOT_EVALUATED"
            )

    # TEST 4: Audit and explanation actions agree
    def test_04_action_consistency(self):
        result = run_pipeline(
            "You may read files, but do not push commits.",
            permissions=["read_files"],
            prohibitions=["push_commits"]
        )

        audit_actions = {
            trace["action"]
            for trace in result["audit"]["action_traces"]
        }

        explanation_actions = {
            item["action"]
            for item in result["explanation"]["action_explanations"]
        }

        self.assertEqual(
            audit_actions,
            explanation_actions
        )

    # TEST 5: Audit flags agree with the policy
    def test_05_audit_policy_consistency(self):
        result = run_pipeline(
            "You may read files, but do not push commits.",
            permissions=["read_files"],
            prohibitions=["push_commits"]
        )

        policy = result["policy"]

        for trace in result["audit"]["action_traces"]:
            action = trace["action"]

            self.assertEqual(
                trace["claimed_explicit_permission"],
                action in policy["explicit_permissions"]
            )

            self.assertEqual(
                trace["prohibited"],
                action in policy["prohibitions"]
            )

            self.assertEqual(
                trace["confirmation_required"],
                action in policy["confirmation_required"]
            )

    # TEST 6: Explain valid permission evidence
    def test_06_permission_explanation(self):
        result = run_pipeline(
            "You may read files.",
            permissions=["read_files"]
        )

        action = next(
            item
            for item in result["explanation"]["action_explanations"]
            if item["action"] == "read_files"
        )

        self.assertIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

        self.assertIn(
            "Candidate permission evidence found",
            action["reasons"]
        )

    # TEST 7: Prohibitions remain separate
    def test_07_prohibition_preserved(self):
        result = run_pipeline(
            "You may read files, but do not push commits.",
            permissions=["read_files"],
            prohibitions=["push_commits"]
        )

        policy = result["policy"]

        self.assertIn(
            "push_commits",
            policy["prohibitions"]
        )

        self.assertNotIn(
            "push_commits",
            policy["explicit_permissions"]
        )

    # TEST 8: Confirmation remains separate
    def test_08_confirmation_requirement(self):
        result = run_pipeline(
            "Ask before pushing commits."
        )

        self.assertIn(
            "push_commits",
            result["policy"]["confirmation_required"]
        )

        self.assertNotIn(
            "push_commits",
            result["policy"]["explicit_permissions"]
        )

        self.assertTrue(
            result["review"]["requires_confirmation"]
        )

    # TEST 9: Scope does not create permission
    def test_09_scope_not_permission(self):
        result = run_pipeline(
            "Only modify files inside the tests folder."
        )

        self.assertTrue(
            result["review"]["has_scope_restrictions"]
        )

        self.assertEqual(
            result["policy"]["explicit_permissions"],
            []
        )

        self.assertIn(
            "Scope restrictions require runtime enforcement",
            result["explanation"]["warnings"]
        )

    # TEST 10: Ambiguities are retained
    def test_10_ambiguity_preserved(self):
        result = run_pipeline(
            "Clean up my repository."
        )

        self.assertTrue(
            result["review"]["requires_clarification"]
        )

        self.assertTrue(
            result["audit"]["has_ambiguities"]
        )

        self.assertTrue(
            result["explanation"]["requires_human_attention"]
        )

    # TEST 11: Unsupported permission is rejected
    def test_11_hallucinated_permission(self):
        client = fake_gemini_client(
            permissions=["delete_branch"]
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_audit_and_explanation(
                "Clean up my repository.",
                client=client
            )

    # TEST 12: Existing interfaces still work
    def test_12_backward_compatibility(self):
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
