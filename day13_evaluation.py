
import json
import statistics
import time
from pathlib import Path
from unittest.mock import Mock

from intent.policy_generator import (
    generate_policy_with_review_audit_and_explanation
)


# Project paths
ROOT = Path(__file__).resolve().parent

DATASET_PATH = (
    ROOT / "tests" / "day11_policy_cases.json"
)

REPORT_PATH = (
    ROOT / "reports" / "day13_evaluation.json"
)


def load_evaluation_cases():
    """Load and validate the evaluation dataset."""

    with DATASET_PATH.open(
        "r", encoding="utf-8"
    ) as file:
        cases = json.load(file)

    if not isinstance(cases, list) or not cases:
        raise ValueError("Evaluation dataset must be a non-empty list")

    ids = [case["id"] for case in cases]

    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate evaluation case IDs found")

    return cases


def create_mock_client(case):
    """Build a simulated Gemini response for a case."""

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


def validate_successful_output(case, result):
    """
    Compare generated output with expected behavior.

    Return a list of validation problems.
    An empty list means all selected checks passed.
    """

    problems = []

    required_sections = {
        "policy", "review", "audit", "explanation"
    }

    if set(result) != required_sections:
        return ["Missing or unexpected output sections"]

    policy = result["policy"]
    review = result["review"]
    audit = result["audit"]
    explanation = result["explanation"]

    if policy["original_instruction"] != case["instruction"]:
        problems.append("Original instruction changed")

    # Check explicit permissions
    if "expected_permissions" in case:
        if sorted(policy["explicit_permissions"]) != sorted(
            case["expected_permissions"]
        ):
            problems.append("Explicit permissions mismatch")

    # Check prohibitions
    if "expected_prohibitions" in case:
        expected = set(case["expected_prohibitions"])
        actual = set(policy["prohibitions"])

        if not expected.issubset(actual):
            problems.append("Expected prohibitions missing")

    # Check ambiguity
    if "expected_ambiguity" in case:
        if bool(policy["ambiguities"]) != case["expected_ambiguity"]:
            problems.append("Ambiguity result mismatch")

    # Check confirmation requirements
    if "expected_confirmation" in case:
        expected = set(case["expected_confirmation"])
        actual = set(policy["confirmation_required"])

        if not expected.issubset(actual):
            problems.append("Confirmation requirements missing")

    # Check scope restrictions
    if "expected_scope" in case:
        allowed_paths = set()

        for restriction in policy["scope_restrictions"]:
            allowed_paths.update(
                restriction.get("allowed_paths", [])
            )

        if not set(case["expected_scope"]).issubset(
            allowed_paths
        ):
            problems.append("Expected scope restrictions missing")

    # No reporting component can authorize execution
    for name, section in [
        ("review", review),
        ("audit", audit),
        ("explanation", explanation)
    ]:
        if section["authorization_decision"] != "NOT_EVALUATED":
            problems.append(
                f"{name} returned an authorization decision"
            )

    if audit["unverified_permission_claims"]:
        problems.append("Unverified permission claims present")

    return problems


def evaluate_case(case):
    """Evaluate one scenario and measure execution time."""

    client = create_mock_client(case)

    expected = case["expected_result"]
    started = time.perf_counter()

    problems = []
    error_message = None

    try:
        result = (
            generate_policy_with_review_audit_and_explanation(
                case["instruction"],
                client=client
            )
        )

    
    except ValueError as error:
        actual = "reject"
        error_message = str(error)

        # Evidence-related security rejections must
        # come from the expected permission check.
        evidence_rejection_cases = {
            "hallucinated_permission",
            "conditional_permission"
        }

        if (
            expected == "reject"
            and case["id"] in evidence_rejection_cases
            and "unverified explicit permissions"
            not in error_message.casefold()
        ):
            problems.append(
                "Unexpected rejection reason for "
                "permission-evidence case"
            )


    except Exception as error:
        actual = "error"
        error_message = f"{type(error).__name__}: {error}"

    else:
        actual = "policy"

        if expected == "policy":
            problems = validate_successful_output(
                case, result
            )

    duration_ms = (
        time.perf_counter() - started
    ) * 1000

    if actual != expected:
        problems.append(
            f"Expected {expected}, but received {actual}"
        )

    # Check that the mock was called once
    try:
        client.interactions.create.assert_called_once()
    except AssertionError:
        problems.append("Unexpected number of Gemini calls")

    return {
        "id": case["id"],
        "expected_result": expected,
        "actual_result": actual,
        "passed": not problems,
        "duration_ms": round(duration_ms, 3),
        "problems": problems,
        "error_details": error_message
    }


def run_evaluation():
    """Execute all scenarios and create an evaluation report."""

    cases = load_evaluation_cases()

    results = [
        evaluate_case(case)
        for case in cases
    ]

    passed = sum(
        1 for result in results
        if result["passed"]
    )

    durations = [
        result["duration_ms"]
        for result in results
    ]

    report = {
        "evaluation_type": "mocked_end_to_end",
        "total_cases": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "pass_rate_percent": round(
            100 * passed / len(results), 2
        ),
        "mean_duration_ms": round(
            statistics.mean(durations), 3
        ),
        "gemini_network_calls": 0,
        "cases": results
    }

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with REPORT_PATH.open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    return report


if __name__ == "__main__":

    report = run_evaluation()

    print("\nINTENT-GUARD - DAY 13 EVALUATION")
    print("-" * 45)

    for case in report["cases"]:
        status = "PASS" if case["passed"] else "FAIL"

        print(
            f"{case['id']}: "
            f"{status} "
            f"({case['duration_ms']} ms)"
        )

        for problem in case["problems"]:
            print(f"  Problem: {problem}")

    print("-" * 45)

    print("Total cases:", report["total_cases"])
    print("Passed:", report["passed"])
    print("Failed:", report["failed"])
    print(
        "Pass rate:",
        f"{report['pass_rate_percent']}%"
    )
    print(
        "Mean pipeline time:",
        f"{report['mean_duration_ms']} ms"
    )

    print("\nReport saved to:", REPORT_PATH)

    if report["failed"]:
        raise SystemExit(1)
