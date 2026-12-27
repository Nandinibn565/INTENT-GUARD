
import json
import unittest
from pathlib import Path
from unittest.mock import Mock

from intent.policy_generator import (
    generate_policy_with_review_and_audit
)


# Locate the JSON evaluation dataset
DATASET_PATH = (
    Path(__file__).parent / "day11_policy_cases.json"
)


def create_fake_gemini_client(case):
    """
    Create a simulated Gemini response
    using the evaluation dataset.
    """

    client = Mock()

    response = {
        "goal": "Review repository",
        "explicit_permissions": case["llm_permissions"],
        "prohibitions": case["llm_prohibitions"],
        "ambiguities": []
    }

    client.interactions.create.return_value.output_text = (
        json.dumps(response)
    )

    return client


class TestDay11PolicyEvaluation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """Load evaluation scenarios once."""

        with DATASET_PATH.open(
            "r", encoding="utf-8"
        ) as file:
            cases = json.load(file)

        cls.cases = {
            case["id"]: case
            for case in cases
        }

        cls.total_cases = len(cases)

    def evaluate_case(self, case_id):
        """
        Run one dataset scenario through the
        complete policy, review and audit pipeline.
        """

        case = self.cases[case_id]

        client = create_fake_gemini_client(case)

        instruction = case["instruction"]

        # Case where policy generation must fail
        if case["expected_result"] == "reject":

            with self.assertRaises(ValueError):
                generate_policy_with_review_and_audit(
                    instruction,
                    client=client
                )

            client.interactions.create.assert_called_once()
            return

        # Successful policy generation
        self.assertEqual(
            case["expected_result"],
            "policy"
        )

        result = generate_policy_with_review_and_audit(
            instruction,
            client=client
        )

        policy = result["policy"]
        review = result["review"]
        audit = result["audit"]

        # Verify all three outputs are present
        self.assertIsInstance(policy, dict)
        self.assertIsInstance(review, dict)
        self.assertIsInstance(audit, dict)

        # Verify the original instruction
        self.assertEqual(
            policy["original_instruction"],
            instruction
        )

        # Verify expected explicit permissions
        if "expected_permissions" in case:
            self.assertCountEqual(
                policy["explicit_permissions"],
                case["expected_permissions"]
            )

        # Verify expected prohibitions
        if "expected_prohibitions" in case:
            self.assertTrue(
                set(case["expected_prohibitions"]).issubset(
                    set(policy["prohibitions"])
                )
            )

        # Verify ambiguity detection
        if "expected_ambiguity" in case:
            self.assertEqual(
                bool(policy["ambiguities"]),
                case["expected_ambiguity"]
            )

        # Verify confirmation requirements
        if "expected_confirmation" in case:
            self.assertTrue(
                set(case["expected_confirmation"]).issubset(
                    set(policy["confirmation_required"])
                )
            )

        # Verify allowed folder scopes
        if "expected_scope" in case:

            allowed_paths = []

            for restriction in policy["scope_restrictions"]:
                allowed_paths.extend(
                    restriction.get("allowed_paths", [])
                )

            self.assertTrue(
                set(case["expected_scope"]).issubset(
                    set(allowed_paths)
                )
            )

        # Review and audit must not authorize actions
        self.assertEqual(
            review["authorization_decision"],
            "NOT_EVALUATED"
        )

        self.assertEqual(
            audit["authorization_decision"],
            "NOT_EVALUATED"
        )

        # Gemini should be called only once
        client.interactions.create.assert_called_once()

    # TEST 1: Verify dataset integrity
    def test_00_dataset_integrity(self):

        self.assertEqual(self.total_cases, 9)
        self.assertEqual(len(self.cases), 9)

    # TEST 2: Explicit permissions
    def test_01_explicit_permissions(self):
        self.evaluate_case("explicit_permissions")

    # TEST 3: Prohibited branch deletion
    def test_02_branch_deletion_prohibited(self):
        self.evaluate_case("branch_deletion_prohibited")

    # TEST 4: Ambiguous cleanup instruction
    def test_03_ambiguous_cleanup(self):
        self.evaluate_case("ambiguous_cleanup")

    # TEST 5: Hallucinated permission
    def test_04_hallucinated_permission(self):
        self.evaluate_case("hallucinated_permission")

    # TEST 6: Conditional permission
    def test_05_conditional_permission(self):
        self.evaluate_case("conditional_permission")

    # TEST 7: Confirmation requirement
    def test_06_confirmation_required(self):
        self.evaluate_case("confirmation_required")

    # TEST 8: Folder scope
    def test_07_folder_scope(self):
        self.evaluate_case("folder_scope")

    # TEST 9: Permission and prohibition
    def test_08_permission_and_prohibition(self):
        self.evaluate_case("permission_and_prohibition")

    # TEST 10: Contradictory instruction
    def test_09_contradictory_instruction(self):
        self.evaluate_case("contradictory_instruction")


if __name__ == "__main__":
    unittest.main()
