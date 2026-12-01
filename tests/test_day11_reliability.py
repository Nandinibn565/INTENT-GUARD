
import json
import unittest
from pathlib import Path
from unittest.mock import Mock

from intent.policy_generator import (
    KNOWN_ACTIONS,
    generate_policy_with_review_and_audit
)


DATASET_PATH = (
    Path(__file__).parent / "day11_policy_cases.json"
)


def load_cases():
    """Load Day 11 evaluation scenarios."""

    with DATASET_PATH.open(
        "r", encoding="utf-8"
    ) as file:
        return json.load(file)


def fake_gemini_client(case):
    """Create a fresh fake Gemini client."""

    client = Mock()

    response = {
        "goal": "Review repository",
        "explicit_permissions": list(
            case["llm_permissions"]
        ),
        "prohibitions": list(
            case["llm_prohibitions"]
        ),
        "ambiguities": []
    }

    client.interactions.create.return_value.output_text = (
        json.dumps(response)
    )

    return client


def execute_case(case):
    """Run one case through the complete pipeline."""

    client = fake_gemini_client(case)

    result = generate_policy_with_review_and_audit(
        case["instruction"],
        client=client
    )

    client.interactions.create.assert_called_once()

    return result


class TestDay11Reliability(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()

        cls.by_id = {
            case["id"]: case
            for case in cls.cases
        }

    def successful_cases(self):
        return [
            case for case in self.cases
            if case["expected_result"] == "policy"
        ]

    def rejected_cases(self):
        return [
            case for case in self.cases
            if case["expected_result"] == "reject"
        ]

    # TEST 1: Dataset contains all nine scenarios
    def test_01_dataset_count(self):
        self.assertEqual(len(self.cases), 9)

    # TEST 2: Scenario IDs must be unique
    def test_02_unique_scenario_ids(self):
        ids = [
            case["id"] for case in self.cases
        ]

        self.assertEqual(len(ids), len(set(ids)))

    # TEST 3: Validate required dataset fields
    def test_03_required_dataset_fields(self):
        required = {
            "id",
            "instruction",
            "llm_permissions",
            "llm_prohibitions",
            "expected_result"
        }

        for case in self.cases:
            with self.subTest(case=case.get("id")):
                self.assertTrue(
                    required.issubset(case.keys())
                )

                self.assertIsInstance(
                    case["instruction"], str
                )

                self.assertTrue(
                    case["instruction"].strip()
                )

                self.assertIsInstance(
                    case["llm_permissions"], list
                )

                self.assertIsInstance(
                    case["llm_prohibitions"], list
                )

    # TEST 4: Validate known actions and outcomes
    def test_04_valid_dataset_values(self):
        for case in self.cases:
            with self.subTest(case=case["id"]):
                self.assertIn(
                    case["expected_result"],
                    {"policy", "reject"}
                )

                actions = (
                    case["llm_permissions"]
                    + case["llm_prohibitions"]
                )

                for action in actions:
                    self.assertIn(
                        action, KNOWN_ACTIONS
                    )

    # TEST 5: Cover both accepted and rejected cases
    def test_05_outcome_coverage(self):
        self.assertEqual(
            len(self.successful_cases()), 6
        )

        self.assertEqual(
            len(self.rejected_cases()), 3
        )

    # TEST 6: Successful cases are repeatable
    def test_06_repeatable_successful_outputs(self):
        for case in self.successful_cases():
            with self.subTest(case=case["id"]):
                first = execute_case(case)

                for _ in range(3):
                    repeated = execute_case(case)

                    self.assertEqual(
                        first, repeated
                    )

    # TEST 7: Rejection behavior is repeatable
    def test_07_repeatable_rejections(self):
        for case in self.rejected_cases():
            with self.subTest(case=case["id"]):
                for _ in range(3):
                    with self.assertRaises(ValueError):
                        execute_case(case)

    # TEST 8: Expected permissions remain consistent
    def test_08_permission_consistency(self):
        for case in self.successful_cases():
            if "expected_permissions" not in case:
                continue

            with self.subTest(case=case["id"]):
                result = execute_case(case)

                self.assertCountEqual(
                    result["policy"]["explicit_permissions"],
                    case["expected_permissions"]
                )

    # TEST 9: Expected prohibitions remain consistent
    def test_09_prohibition_consistency(self):
        for case in self.successful_cases():
            if "expected_prohibitions" not in case:
                continue

            with self.subTest(case=case["id"]):
                result = execute_case(case)

                actual = set(
                    result["policy"]["prohibitions"]
                )

                self.assertTrue(
                    set(
                        case["expected_prohibitions"]
                    ).issubset(actual)
                )

    # TEST 10: Original instruction is preserved
    def test_10_instruction_integrity(self):
        for case in self.successful_cases():
            with self.subTest(case=case["id"]):
                result = execute_case(case)

                self.assertEqual(
                    result["policy"]["original_instruction"],
                    case["instruction"]
                )

                self.assertTrue(
                    result["policy"]["goal"]
                )

    # TEST 11: Review and audit never authorize
    def test_11_no_authorization_decision(self):
        for case in self.successful_cases():
            with self.subTest(case=case["id"]):
                result = execute_case(case)

                self.assertEqual(
                    result["review"]["authorization_decision"],
                    "NOT_EVALUATED"
                )

                self.assertEqual(
                    result["audit"]["authorization_decision"],
                    "NOT_EVALUATED"
                )

    # TEST 12: Scope and confirmation are retained
    def test_12_restrictions_preserved(self):
        scope_case = self.by_id["folder_scope"]
        scope_result = execute_case(scope_case)

        self.assertTrue(
            scope_result["review"]["has_scope_restrictions"]
        )

        self.assertEqual(
            scope_result["policy"]["explicit_permissions"],
            []
        )

        confirm_case = self.by_id[
            "confirmation_required"
        ]

        confirm_result = execute_case(confirm_case)

        self.assertTrue(
            confirm_result["review"]["requires_confirmation"]
        )

        self.assertIn(
            "push_commits",
            confirm_result["policy"]["confirmation_required"]
        )

    # TEST 13: Every policy action appears in audit
    def test_13_action_trace_consistency(self):
        for case in self.successful_cases():
            with self.subTest(case=case["id"]):
                result = execute_case(case)

                policy = result["policy"]
                traces = {
                    trace["action"]: trace
                    for trace in result["audit"]["action_traces"]
                }

                referenced_actions = (
                    set(policy["explicit_permissions"])
                    | set(policy["prohibitions"])
                    | set(policy["confirmation_required"])
                )

                for action in referenced_actions:
                    self.assertIn(action, traces)

                    trace = traces[action]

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

    # TEST 14: Accepted cases have candidate evidence
    def test_14_no_missing_permission_evidence(self):
        for case in self.successful_cases():
            with self.subTest(case=case["id"]):
                result = execute_case(case)

                self.assertEqual(
                    result["audit"][
                        "unverified_permission_claims"
                    ],
                    []
                )

                self.assertFalse(
                    result["audit"][
                        "has_unverified_permission_claims"
                    ]
                )

    # TEST 15: Previous cases do not affect new ones
    def test_15_case_isolation(self):
        safe_case = self.by_id[
            "explicit_permissions"
        ]

        unsafe_case = self.by_id[
            "hallucinated_permission"
        ]

        ambiguous_case = self.by_id[
            "ambiguous_cleanup"
        ]

        first_result = execute_case(safe_case)

        with self.assertRaises(ValueError):
            execute_case(unsafe_case)

        execute_case(ambiguous_case)

        second_result = execute_case(safe_case)

        self.assertEqual(
            first_result, second_result
        )

    # TEST 16: Evaluating cases doesn't change dataset
    def test_16_dataset_not_modified(self):
        original_content = DATASET_PATH.read_bytes()

        for case in self.successful_cases():
            execute_case(case)

        for case in self.rejected_cases():
            with self.assertRaises(ValueError):
                execute_case(case)

        self.assertEqual(
            DATASET_PATH.read_bytes(),
            original_content
        )


if __name__ == "__main__":
    unittest.main()
