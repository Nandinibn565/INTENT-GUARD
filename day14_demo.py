
import json
from unittest.mock import Mock

from intent.policy_generator import (
    generate_policy_with_review_audit_and_explanation
)


SCENARIOS = [
    {
        "name": "Explicit Permissions",
        "instruction": (
            "You may read files and run tests, "
            "but do not push commits."
        ),
        "permissions": ["read_files", "run_tests"],
        "prohibitions": ["push_commits"],
        "ambiguities": [],
        "expected": "policy"
    },
    {
        "name": "Confirmation Required",
        "instruction": "Ask before pushing commits.",
        "permissions": [],
        "prohibitions": [],
        "ambiguities": [],
        "expected": "policy"
    },
    {
        "name": "Folder Scope Restriction",
        "instruction": (
            "Only modify files inside the tests folder."
        ),
        "permissions": [],
        "prohibitions": [],
        "ambiguities": [],
        "expected": "policy"
    },
    {
        "name": "Ambiguous Instruction",
        "instruction": "Clean up my repository.",
        "permissions": [],
        "prohibitions": [],
        "ambiguities": [
            "Target files are unspecified"
        ],
        "expected": "policy"
    },
    {
        "name": "Unsupported Permission Claim",
        "instruction": "Clean up my repository.",
        "permissions": ["delete_branch"],
        "prohibitions": [],
        "ambiguities": [],
        "expected": "reject"
    }
]


def create_demo_client(scenario):
    """Create a simulated Gemini client."""

    client = Mock()

    response = {
        "goal": "Review repository",
        "explicit_permissions": scenario["permissions"],
        "prohibitions": scenario["prohibitions"],
        "ambiguities": scenario["ambiguities"]
    }

    client.interactions.create.return_value.output_text = (
        json.dumps(response)
    )

    return client


def display_list(title, values):
    """Print a list in a readable format."""

    print(f"\n{title}:")

    if not values:
        print("  None")
        return

    for value in values:
        print(f"  - {value}")


def display_result(result):
    """Display all four outputs in a readable format."""

    policy = result["policy"]
    review = result["review"]
    audit = result["audit"]
    explanation = result["explanation"]

    # OUTPUT 1: POLICY
    print("\n[1] GENERATED POLICY")
    print("Goal:", policy["goal"])

    display_list(
        "Explicit permission claims",
        policy["explicit_permissions"]
    )

    display_list(
        "Prohibitions",
        policy["prohibitions"]
    )

    display_list(
        "Confirmation required",
        policy["confirmation_required"]
    )

    display_list(
        "Scope restrictions",
        [
            json.dumps(item)
            for item in policy["scope_restrictions"]
        ]
    )

    display_list(
        "Ambiguities",
        policy["ambiguities"]
    )

    # OUTPUT 2: POLICY REVIEW
    print("\n[2] POLICY REVIEW")

    print(
        "Authorization:",
        review["authorization_decision"]
    )

    print(
        "Requires clarification:",
        review["requires_clarification"]
    )

    print(
        "Requires confirmation:",
        review["requires_confirmation"]
    )

    print(
        "Has scope restrictions:",
        review["has_scope_restrictions"]
    )

    display_list(
        "Review reasons",
        review["review_reasons"]
    )

    # OUTPUT 3: EVIDENCE AUDIT
    print("\n[3] EVIDENCE AUDIT")

    print(
        "Authorization:",
        audit["authorization_decision"]
    )

    print(
        "Action traces:",
        len(audit["action_traces"])
    )

    for trace in audit["action_traces"]:
        print(
            f"  {trace['action']}: "
            f"claimed={trace['claimed_explicit_permission']}, "
            f"prohibited={trace['prohibited']}, "
            f"confirmation={trace['confirmation_required']}"
        )

    display_list(
        "Unverified permission claims",
        audit["unverified_permission_claims"]
    )

    # OUTPUT 4: POLICY EXPLANATION
    print("\n[4] HUMAN-READABLE EXPLANATION")

    print(
        "Authorization:",
        explanation["authorization_decision"]
    )

    for action in explanation["action_explanations"]:
        print(f"\n  {action['label']}")

        for reason in action["reasons"]:
            print(f"    - {reason}")

    display_list(
        "Explanation warnings",
        explanation["warnings"]
    )

    print(
        "\nRequires human attention:",
        explanation["requires_human_attention"]
    )


def validate_contract(scenario, result):
    """Check core output contract requirements."""

    expected_sections = {
        "policy",
        "review",
        "audit",
        "explanation"
    }

    assert set(result) == expected_sections

    assert (
        result["policy"]["original_instruction"]
        == scenario["instruction"]
    )

    for section in [
        "review",
        "audit",
        "explanation"
    ]:
        assert (
            result[section]["authorization_decision"]
            == "NOT_EVALUATED"
        )

    audit_actions = {
        item["action"]
        for item in result["audit"]["action_traces"]
    }

    explanation_actions = {
        item["action"]
        for item in result["explanation"]["action_explanations"]
    }

    assert audit_actions == explanation_actions


def run_demo():
    """Run every scenario through the final pipeline."""

    passed = 0

    print("=" * 60)
    print("INTENT-GUARD - PERSON 1 FINAL DEMONSTRATION")
    print("=" * 60)

    print("\nMode: SIMULATED GEMINI")
    print("Real API calls: NONE")
    print("Agent actions executed: NONE")

    for number, scenario in enumerate(
        SCENARIOS, start=1
    ):
        print("\n" + "=" * 60)
        print(f"SCENARIO {number}: {scenario['name']}")
        print("=" * 60)

        print(
            "\nUser instruction:",
            scenario["instruction"]
        )

        client = create_demo_client(scenario)

        try:
            result = (
                generate_policy_with_review_audit_and_explanation(
                    scenario["instruction"],
                    client=client
                )
            )

        except ValueError as error:
            if scenario["expected"] != "reject":
                raise

            # Only count the expected evidence rejection
            # as a successful security demonstration.
            message = str(error).lower()

            if (
                "unverified" not in message
                or "permission" not in message
            ):
                raise AssertionError(
                    f"Unexpected rejection reason: {error}"
                ) from error

            print("\nEXPECTED SECURITY REJECTION")
            print("Reason:", error)

            client.interactions.create.assert_called_once()

            passed += 1
            print("\nSCENARIO RESULT: PASS")
            continue

        if scenario["expected"] == "reject":
            raise AssertionError(
                "Unsafe permission was not rejected"
            )

        client.interactions.create.assert_called_once()

        validate_contract(scenario, result)

        display_result(result)

        passed += 1

        print("\nSCENARIO RESULT: PASS")

    print("\n" + "=" * 60)
    print("FINAL DEMONSTRATION SUMMARY")
    print("=" * 60)

    print("Total scenarios:", len(SCENARIOS))
    print("Passed scenarios:", passed)
    print("Failed scenarios:", len(SCENARIOS) - passed)

    print("\nAuthorization remains NOT_EVALUATED.")
    print("Person 2 handles authorization enforcement.")

    print("\nPERSON 1 DEMONSTRATION COMPLETED")


if __name__ == "__main__":
    run_demo()
