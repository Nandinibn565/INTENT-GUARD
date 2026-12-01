
import json

from intent.intent_schema import create_policy_template
from intent.policy_review import review_policy
from intent.policy_audit import build_policy_audit


ACTION_LABELS = {
    "read_files": "Read files",
    "run_tests": "Run tests",
    "modify_files": "Modify files",
    "push_commits": "Push commits",
    "delete_branch": "Delete branch",
    "merge_to_main": "Merge to main"
}


def explain_policy(policy):
    """
    Create a human-readable explanation of a policy.

    Uses the existing Policy Review and Evidence Audit
    modules to derive explanation data.

    Never authorizes execution.
    """

    # Step 1: Validate and review the policy
    review = review_policy(policy)

    # Step 2: Generate the evidence audit
    audit = build_policy_audit(policy)

    # Step 3: Build explanations for each action
    action_explanations = []

    for trace in audit["action_traces"]:

        action = trace["action"]

        label = ACTION_LABELS.get(
            action,
            action.replace("_", " ").title()
        )

        reasons = []

        if trace["claimed_explicit_permission"]:
            reasons.append(
                "Claimed as explicitly permitted"
            )

        if trace["candidate_evidence"]:
            reasons.append(
                "Candidate permission evidence found"
            )

        if trace["missing_candidate_evidence"]:
            reasons.append(
                "Claimed permission lacks candidate evidence"
            )

        if trace["prohibited"]:
            reasons.append(
                "Action is prohibited by the policy"
            )

        if trace["confirmation_required"]:
            reasons.append(
                "User confirmation is required"
            )

        if not reasons:
            reasons.append(
                "No explicit permission established"
            )

        action_explanations.append({
            "action": action,
            "label": label,
            "reasons": reasons,
            "candidate_evidence": list(
                trace["candidate_evidence"]
            )
        })

    # Step 4: Build policy-wide warnings
    warnings = []

    if audit["unverified_permission_claims"]:
        warnings.append(
            "Some permission claims lack candidate evidence"
        )

    if review["conflicting_actions"]:
        warnings.append(
            "Conflicting permissions and prohibitions detected"
        )

    if review["requires_clarification"]:
        warnings.append(
            "The instruction contains unresolved ambiguities"
        )

    if review["requires_confirmation"]:
        warnings.append(
            "Some actions require user confirmation"
        )

    if review["has_scope_restrictions"]:
        warnings.append(
            "Scope restrictions require runtime enforcement"
        )

    # Step 5: Return the structured explanation
    return {
        "authorization_decision": "NOT_EVALUATED",
        "goal": policy["goal"],
        "action_explanations": action_explanations,
        "warnings": warnings,
        "requires_human_attention": bool(warnings)
    }


if __name__ == "__main__":

    instruction = (
        "You may read files and run tests, "
        "but do not push commits. "
        "Ask before pushing commits."
    )

    # Build a sample policy without calling Gemini
    policy = create_policy_template(instruction)

    policy["goal"] = "Review repository"

    policy["explicit_permissions"] = [
    "read_files",
    "run_tests",
    "push_commits"
]

    policy["prohibitions"] = [
        "push_commits"
    ]

    policy["confirmation_required"] = [
        "push_commits"
    ]

    explanation = explain_policy(policy)

    print("Policy Explanation Report:")
    print(json.dumps(explanation, indent=4))
