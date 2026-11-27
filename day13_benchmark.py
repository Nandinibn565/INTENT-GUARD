
import json
import statistics
from pathlib import Path

from day13_evaluation import (
    load_evaluation_cases,
    evaluate_case
)


ROOT = Path(__file__).resolve().parent

REPORT_PATH = (
    ROOT / "reports" / "day13_benchmark.json"
)

REPEAT_COUNT = 10
WARMUP_COUNT = 2


def outcome_signature(result):
    """
    Capture the functional outcome without timing.

    Execution time may change even when the
    actual policy behavior stays the same.
    """

    return (
        result["expected_result"],
        result["actual_result"],
        result["passed"],
        tuple(result["problems"]),
        result["error_details"]
    )


def benchmark_case(case):
    """
    Run one evaluation case repeatedly.

    Warm-up runs are not included in timing
    statistics, but their outcomes are checked.
    """

    # First run the pipeline for warm-up
    warmup_results = [
        evaluate_case(case)
        for _ in range(WARMUP_COUNT)
    ]

    # Execute measured runs
    measured_results = [
        evaluate_case(case)
        for _ in range(REPEAT_COUNT)
    ]

    all_results = warmup_results + measured_results

    # Check whether every evaluation passed
    all_passed = all(
        result["passed"]
        for result in all_results
    )

    # Check whether functional outcomes agree
    first_signature = outcome_signature(
        all_results[0]
    )

    repeatable = all(
        outcome_signature(result) == first_signature
        for result in all_results
    )

    # Measure only the timed runs
    durations = [
        result["duration_ms"]
        for result in measured_results
    ]

    return {
        "id": case["id"],
        "expected_result": case["expected_result"],
        "warmup_runs": WARMUP_COUNT,
        "measured_runs": REPEAT_COUNT,
        "all_runs_passed": all_passed,
        "repeatable": repeatable,
        "mean_duration_ms": round(
            statistics.mean(durations), 3
        ),
        "median_duration_ms": round(
            statistics.median(durations), 3
        ),
        "min_duration_ms": round(
            min(durations), 3
        ),
        "max_duration_ms": round(
            max(durations), 3
        )
    }


def run_benchmark():
    """Benchmark every evaluation scenario."""

    cases = load_evaluation_cases()

    results = [
        benchmark_case(case)
        for case in cases
    ]

    passed = sum(
        1 for item in results
        if item["all_runs_passed"]
        and item["repeatable"]
    )

    repeatable_count = sum(
        1 for item in results
        if item["repeatable"]
    )

    report = {
        "benchmark_type": "mocked_pipeline",
        "total_cases": len(results),
        "passed_cases": passed,
        "failed_cases": len(results) - passed,
        "repeatable_cases": repeatable_count,
        "total_measured_runs": (
            len(results) * REPEAT_COUNT
        ),
        "total_warmup_runs": (
            len(results) * WARMUP_COUNT
        ),
        "overall_passed": passed == len(results),
        "includes_gemini_network_latency": False,
        "cases": results
    }

    REPORT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with REPORT_PATH.open(
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(report, file, indent=4)

    return report


if __name__ == "__main__":

    report = run_benchmark()

    print("\nINTENT-GUARD - DAY 13 BENCHMARK")
    print("-" * 55)

    for case in report["cases"]:

        status = (
            "PASS"
            if case["all_runs_passed"]
            and case["repeatable"]
            else "FAIL"
        )

        print(
            f"{case['id']}: {status} | "
            f"Repeatable: {case['repeatable']} | "
            f"Median: {case['median_duration_ms']} ms"
        )

    print("-" * 55)

    print(
        "Total scenarios:",
        report["total_cases"]
    )

    print(
        "Passed scenarios:",
        report["passed_cases"]
    )

    print(
        "Repeatable scenarios:",
        report["repeatable_cases"]
    )

    print(
        "Measured runs:",
        report["total_measured_runs"]
    )

    print(
        "Warm-up runs:",
        report["total_warmup_runs"]
    )

    print(
        "Overall passed:",
        report["overall_passed"]
    )

    print("\nReport saved to:", REPORT_PATH)

    if not report["overall_passed"]:
        raise SystemExit(1)
