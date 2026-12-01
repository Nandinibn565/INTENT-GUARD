
import copy
import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import day13_evaluation
import day14_demo

from intent.intent_schema import create_policy_template
from intent.policy_review import review_policy
from intent.policy_audit import build_policy_audit
from intent.policy_explainer import explain_policy

from intent.policy_generator import (
    generate_policy_with_review_and_audit,
    generate_policy_with_review_audit_and_explanation
)


def fake_gemini_client(
    permissions=None,
    prohibitions=None,
    ambiguities=None
):
    """Create a simulated Gemini client."""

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
    """Run the complete Person 1 pipeline."""

    client = fake_gemini_client(
        permissions,
        prohibitions,
        ambiguities
    )

    result = (
        generate_policy_with_review_audit_and_explanation(
            instruction,
            client=client
        )
    )

    client.interactions.create.assert_called_once()

    return result


def make_policy():
    """Create a valid policy for direct testing."""

    policy = create_policy_template(
        "You may read files."
    )

    policy["goal"] = "Review repository"
    policy["explicit_permissions"] = [
        "read_files"
    ]

    return policy


class TestDay14SecurityRegression(unittest.TestCase):

    # TEST 1: All four outputs exist
    def test_01_four_outputs(self):
        result = run_pipeline(
            "You may read files.",
            permissions=["read_files"]
        )

        self.assertEqual(
            set(result.keys()),
            {
                "policy",
                "review",
                "audit",
                "explanation"
            }
        )

    # TEST 2: No reporting component authorizes execution
    def test_02_no_authorization(self):
        result = run_pipeline(
            "You may read files.",
            permissions=["read_files"]
        )

        for name in [
            "review",
            "audit",
            "explanation"
        ]:
            self.assertEqual(
                result[name]["authorization_decision"],
                "NOT_EVALUATED"
            )

    # TEST 3: Audit flags match policy claims
    def test_03_audit_consistency(self):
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

    # TEST 4: Audit and explanation actions agree
    def test_04_explanation_consistency(self):
        result = run_pipeline(
            "You may read files and run tests.",
            permissions=["read_files", "run_tests"]
        )

        audited = {
            item["action"]
            for item in result["audit"]["action_traces"]
        }

        explained = {
            item["action"]
            for item in result["explanation"]["action_explanations"]
        }

        self.assertEqual(audited, explained)

    # TEST 5: Permission explanations contain evidence
    def test_05_permission_evidence(self):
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
            "Candidate permission evidence found",
            action["reasons"]
        )

    # TEST 6: Prohibitions are preserved
    def test_06_prohibition(self):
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

    # TEST 7: Confirmation does not grant permission
    def test_07_confirmation_not_permission(self):
        result = run_pipeline(
            "Ask before pushing commits."
        )

        policy = result["policy"]

        self.assertIn(
            "push_commits",
            policy["confirmation_required"]
        )

        self.assertNotIn(
            "push_commits",
            policy["explicit_permissions"]
        )

        self.assertTrue(
            result["review"]["requires_confirmation"]
        )

    # TEST 8: Scope does not grant permission
    def test_08_scope_not_permission(self):
        result = run_pipeline(
            "Only modify files inside the tests folder."
        )

        self.assertEqual(
            result["policy"]["explicit_permissions"],
            []
        )

        self.assertTrue(
            result["review"]["has_scope_restrictions"]
        )

    # TEST 9: Ambiguous instructions require attention
    def test_09_ambiguity(self):
        result = run_pipeline(
            "Clean up my repository."
        )

        self.assertTrue(
            result["review"]["requires_clarification"]
        )

        self.assertTrue(
            result["explanation"]["requires_human_attention"]
        )

    # TEST 10: Reject hallucinated permissions
    def test_10_hallucinated_permissions(self):
        unsafe_actions = [
            "delete_branch",
            "push_commits",
            "merge_to_main"
        ]

        for action in unsafe_actions:
            with self.subTest(action=action):
                client = fake_gemini_client(
                    permissions=[action]
                )

                with self.assertRaises(ValueError):
                    generate_policy_with_review_audit_and_explanation(
                        "Review the repository.",
                        client=client
                    )

                client.interactions.create.assert_called_once()

    # TEST 11: Conditional grants aren't unconditional
    def test_11_conditional_permission(self):
        client = fake_gemini_client(
            permissions=["run_tests"]
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_audit_and_explanation(
                "You may run tests if approved.",
                client=client
            )

    # TEST 12: Reject contradictory permissions
    def test_12_conflicting_actions(self):
        client = fake_gemini_client(
            permissions=["read_files"],
            prohibitions=["read_files"]
        )

        with self.assertRaises(ValueError):
            generate_policy_with_review_audit_and_explanation(
                "You may read files, but do not read files.",
                client=client
            )

    # TEST 13: Reject unsupported action identifiers
    def test_13_unknown_action(self):
        policy = make_policy()

        policy["explicit_permissions"] = [
            "erase_repository"
        ]

        with self.assertRaises(ValueError):
            explain_policy(policy)

    # TEST 14: Reject unsafe path definitions
    def test_14_path_traversal(self):
        invalid_paths = [
            "../secrets/",
            "/etc/",
            "C:\\Windows\\"
        ]

        for path in invalid_paths:
            with self.subTest(path=path):
                policy = make_policy()

                policy["scope_restrictions"] = [
                    {
                        "action": "modify_files",
                        "allowed_paths": [path]
                    }
                ]

                with self.assertRaises(ValueError):
                    review_policy(policy)

    # TEST 15: Evidence cannot invent permission
    def test_15_evidence_not_authorization(self):
        policy = make_policy()

        policy["explicit_permissions"] = []

        audit = build_policy_audit(policy)
        explanation = explain_policy(policy)

        trace = next(
            item for item in audit["action_traces"]
            if item["action"] == "read_files"
        )

        action = next(
            item for item in explanation["action_explanations"]
            if item["action"] == "read_files"
        )

        self.assertTrue(trace["candidate_evidence"])

        self.assertFalse(
            trace["claimed_explicit_permission"]
        )

        self.assertNotIn(
            "Claimed as explicitly permitted",
            action["reasons"]
        )

    # TEST 16: Reports don't modify the input policy
    def test_16_no_policy_mutation(self):
        policy = make_policy()
        original = copy.deepcopy(policy)

        review_policy(policy)
        build_policy_audit(policy)
        explain_policy(policy)

        self.assertEqual(policy, original)

    # TEST 17: Existing three-output interface works
    def test_17_backward_compatibility(self):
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

    # TEST 18: Valid security rejections still pass
    def test_18_expected_rejections(self):
        cases = day13_evaluation.load_evaluation_cases()

        selected = {
            case["id"]: case
            for case in cases
        }

        for case_id in [
            "hallucinated_permission",
            "conditional_permission"
        ]:
            with self.subTest(case=case_id):
                result = day13_evaluation.evaluate_case(
                    selected[case_id]
                )

                self.assertEqual(
                    result["actual_result"],
                    "reject"
                )

                self.assertTrue(result["passed"])

    # TEST 19: An unrelated ValueError is not success
    def test_19_unrelated_error_not_security_success(self):
        cases = day13_evaluation.load_evaluation_cases()

        case = next(
            item for item in cases
            if item["id"] == "hallucinated_permission"
        )

        def incorrect_failure(instruction, client):
            client.interactions.create()
            raise ValueError(
                "Unrelated configuration error"
            )

        with patch.object(
            day13_evaluation,
            "generate_policy_with_review_audit_and_explanation",
            side_effect=incorrect_failure
        ):
            result = day13_evaluation.evaluate_case(case)

        self.assertEqual(
            result["actual_result"],
            "reject"
        )

        self.assertFalse(result["passed"])

        self.assertIn(
            "Unexpected rejection reason for permission-evidence case",
            result["problems"]
        )

    # TEST 20: The final demonstration still passes
    def test_20_final_demo(self):
        output = io.StringIO()

        with redirect_stdout(output):
            day14_demo.run_demo()

        text = output.getvalue()

        self.assertIn(
            "Passed scenarios: 5",
            text
        )

        self.assertIn(
            "Failed scenarios: 0",
            text
        )


if __name__ == "__main__":
    unittest.main()
