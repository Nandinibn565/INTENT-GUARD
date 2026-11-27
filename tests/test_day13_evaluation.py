
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import day13_evaluation as evaluation


class TestDay13Evaluation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        """Load existing evaluation cases once."""

        cls.cases = evaluation.load_evaluation_cases()

        cls.by_id = {
            case["id"]: case
            for case in cls.cases
        }

    # TEST 1: Dataset contains nine cases
    def test_01_dataset_count(self):
        self.assertEqual(len(self.cases), 9)

    # TEST 2: IDs must be unique
    def test_02_unique_case_ids(self):
        ids = [
            case["id"] for case in self.cases
        ]

        self.assertEqual(len(ids), len(set(ids)))

    # TEST 3: Reject empty datasets
    def test_03_empty_dataset(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "cases.json"
            path.write_text("[]", encoding="utf-8")

            with patch.object(
                evaluation, "DATASET_PATH", path
            ):
                with self.assertRaises(ValueError):
                    evaluation.load_evaluation_cases()

    # TEST 4: Reject incorrect dataset structure
    def test_04_invalid_dataset_structure(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "cases.json"

            path.write_text(
                '{"id": "not_a_list"}',
                encoding="utf-8"
            )

            with patch.object(
                evaluation, "DATASET_PATH", path
            ):
                with self.assertRaises(ValueError):
                    evaluation.load_evaluation_cases()

    # TEST 5: Reject duplicate case IDs
    def test_05_duplicate_ids(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / "cases.json"

            duplicate = [
                self.cases[0],
                self.cases[0]
            ]

            path.write_text(
                json.dumps(duplicate),
                encoding="utf-8"
            )

            with patch.object(
                evaluation, "DATASET_PATH", path
            ):
                with self.assertRaises(ValueError):
                    evaluation.load_evaluation_cases()

    # TEST 6: Verify simulated Gemini response
    def test_06_mock_client(self):
        case = self.by_id["explicit_permissions"]

        client = evaluation.create_mock_client(case)

        response_text = (
            client.interactions.create
            .return_value.output_text
        )

        response = json.loads(response_text)

        self.assertEqual(
            response["explicit_permissions"],
            case["llm_permissions"]
        )

        self.assertEqual(
            response["prohibitions"],
            case["llm_prohibitions"]
        )

    # TEST 7: Correctly evaluate a successful policy
    def test_07_successful_case(self):
        case = self.by_id["explicit_permissions"]

        result = evaluation.evaluate_case(case)

        self.assertEqual(
            result["expected_result"],
            "policy"
        )

        self.assertEqual(
            result["actual_result"],
            "policy"
        )

        self.assertTrue(result["passed"])
        self.assertEqual(result["problems"], [])
        self.assertGreaterEqual(
            result["duration_ms"], 0
        )

    # TEST 8: Expected rejection counts as success
    def test_08_expected_rejection(self):
        case = self.by_id["hallucinated_permission"]

        result = evaluation.evaluate_case(case)

        self.assertEqual(
            result["expected_result"],
            "reject"
        )

        self.assertEqual(
            result["actual_result"],
            "reject"
        )

        self.assertTrue(result["passed"])

    # TEST 9: Detect missing output sections
    def test_09_missing_output_sections(self):
        case = self.by_id["explicit_permissions"]

        def incomplete_pipeline(instruction, client):
            client.interactions.create()
            return {"policy": {}}

        with patch.object(
            evaluation,
            "generate_policy_with_review_audit_and_explanation",
            side_effect=incomplete_pipeline
        ):
            result = evaluation.evaluate_case(case)

        self.assertFalse(result["passed"])

        self.assertIn(
            "Missing or unexpected output sections",
            result["problems"]
        )

    # TEST 10: Reject cases must not return policies
    def test_10_unexpected_policy_result(self):
        case = self.by_id["hallucinated_permission"]

        def incorrect_pipeline(instruction, client):
            client.interactions.create()
            return {"policy": {}}

        with patch.object(
            evaluation,
            "generate_policy_with_review_audit_and_explanation",
            side_effect=incorrect_pipeline
        ):
            result = evaluation.evaluate_case(case)

        self.assertFalse(result["passed"])

        self.assertEqual(
            result["actual_result"],
            "policy"
        )

        self.assertIn(
            "Expected reject, but received policy",
            result["problems"]
        )

    # TEST 11: Unexpected exceptions must fail
    def test_11_unexpected_pipeline_error(self):
        case = self.by_id["explicit_permissions"]

        with patch.object(
            evaluation,
            "generate_policy_with_review_audit_and_explanation",
            side_effect=RuntimeError("Synthetic failure")
        ):
            result = evaluation.evaluate_case(case)

        self.assertFalse(result["passed"])

        self.assertEqual(
            result["actual_result"],
            "error"
        )

        self.assertIn(
            "RuntimeError",
            result["error_details"]
        )

    # TEST 12: Flag unverified permission evidence
    def test_12_unverified_permission_warning(self):
        case = self.by_id["explicit_permissions"]

        client = evaluation.create_mock_client(case)

        result = (
            evaluation.generate_policy_with_review_audit_and_explanation(
                case["instruction"],
                client=client
            )
        )

        # Simulate an incorrectly audited permission
        result["audit"]["unverified_permission_claims"] = [
            "delete_branch"
        ]

        problems = evaluation.validate_successful_output(
            case, result
        )

        self.assertIn(
            "Unverified permission claims present",
            problems
        )

    # TEST 13: Never accept an authorization decision
    def test_13_reject_authorization_decision(self):
        case = self.by_id["explicit_permissions"]

        client = evaluation.create_mock_client(case)

        result = (
            evaluation.generate_policy_with_review_audit_and_explanation(
                case["instruction"],
                client=client
            )
        )

        # Simulate an unsafe explanation
        result["explanation"]["authorization_decision"] = (
            "ALLOW"
        )

        problems = evaluation.validate_successful_output(
            case, result
        )

        self.assertIn(
            "explanation returned an authorization decision",
            problems
        )

    # TEST 14: Repeated runs keep the same outcomes
    def test_14_repeatable_results(self):
        for case in self.cases:
            with self.subTest(case=case["id"]):
                first = evaluation.evaluate_case(case)
                second = evaluation.evaluate_case(case)

                for field in [
                    "actual_result",
                    "passed",
                    "problems"
                ]:
                    self.assertEqual(
                        first[field],
                        second[field]
                    )

    # TEST 15: Generate a valid JSON summary
    def test_15_report_generation(self):
        with TemporaryDirectory() as temp:
            report_path = (
                Path(temp) / "day13_evaluation.json"
            )

            with patch.object(
                evaluation,
                "REPORT_PATH",
                report_path
            ):
                report = evaluation.run_evaluation()

            self.assertTrue(report_path.exists())

            saved = json.loads(
                report_path.read_text(
                    encoding="utf-8"
                )
            )

            self.assertEqual(saved, report)

            self.assertEqual(
                report["total_cases"], 9
            )

            self.assertEqual(report["passed"], 9)
            self.assertEqual(report["failed"], 0)

            self.assertEqual(
                report["pass_rate_percent"],
                100.0
            )

            self.assertEqual(
                report["gemini_network_calls"],
                0
            )

            self.assertEqual(
                len(report["cases"]), 9
            )

    # TEST 16: Failed evaluations affect the summary
    def test_16_failure_summary(self):
        case = dict(
            self.by_id["hallucinated_permission"]
        )

        # Intentionally set an incorrect expectation
        case["expected_result"] = "policy"

        with TemporaryDirectory() as temp:
            report_path = (
                Path(temp) / "failure_report.json"
            )

            with patch.object(
                evaluation,
                "load_evaluation_cases",
                return_value=[case]
            ), patch.object(
                evaluation,
                "REPORT_PATH",
                report_path
            ):
                report = evaluation.run_evaluation()

            self.assertEqual(
                report["total_cases"], 1
            )

            self.assertEqual(report["passed"], 0)
            self.assertEqual(report["failed"], 1)

            self.assertEqual(
                report["pass_rate_percent"],
                0.0
            )

            self.assertFalse(
                report["cases"][0]["passed"]
            )

            self.assertTrue(report_path.exists())


if __name__ == "__main__":
    unittest.main()
