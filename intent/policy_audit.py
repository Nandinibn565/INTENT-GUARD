
import json

from intent.intent_schema import create_policy_template
from intent.permission_evidence import extract_permission_evidence

from intent.policy_review import review_policy



def build_policy_audit(policy):
    """
    Build an evidence audit report for a policy.

    Tracks permission claims, candidate evidence,
    prohibitions and confirmation requirements.

    This function does not authorize actions.
    """

    # Step 1: Validate the policy
    if not isinstance(policy, dict):
        raise ValueError("Policy must be a dictionary")

    instruction = policy.get("original_instruction")

    if not isinstance(instruction, str) or not instruction.strip():
        raise ValueError("Original instruction is required")

    # Step 2: Validate relevant policy fields
    required_lists = [
        "explicit_permissions",
        "prohibitions",
        "confirmation_required",
        "ambiguities"
    ]

    for field in required_lists:
        values = policy.get(field)

        if not isinstance(values, list):
            raise ValueError(f"{field} must be a list")

        if not all(
            isinstance(value, str) and value.strip()
            for value in values
        ):
            raise ValueError(
                f"{field} must contain non-empty strings"
            )
    

    # Validate the complete policy using Day 9 checks
    review_report = review_policy(policy)

    # Step 3: Extract candidate permission evidence
    evidence = extract_permission_evidence(instruction)

    # Step 4: Read relevant policy information
    permissions = set(policy["explicit_permissions"])
    prohibitions = set(policy["prohibitions"])
    confirmations = set(policy["confirmation_required"])

    # Step 5: Collect every referenced action
    actions = sorted(
        permissions
        | prohibitions
        | confirmations
        | set(evidence.keys())
    )

    # Step 6: Build an audit record for each action
    action_traces = []

    for action in actions:

        candidate_phrases = evidence.get(action, [])

        trace = {
            "action": action,
            "claimed_explicit_permission": action in permissions,
            "candidate_evidence": candidate_phrases,
            "prohibited": action in prohibitions,
            "confirmation_required": action in confirmations,
            "missing_candidate_evidence": (
                action in permissions
                and not candidate_phrases
            )
        }

        action_traces.append(trace)

    # Step 7: Identify unsupported permission claims
    unverified_claims = sorted(
        permissions - set(evidence.keys())
    )

    
    # Step 8: Return the enhanced audit report
    return {
        "authorization_decision": "NOT_EVALUATED",
        "action_traces": action_traces,
        "unverified_permission_claims": unverified_claims,
        "has_unverified_permission_claims": bool(
            unverified_claims
        ),
        "conflicting_permission_claims": (
            review_report["conflicting_actions"]
        ),
        "has_ambiguities": bool(policy["ambiguities"])
    }



if __name__ == "__main__":

    instruction = (
        "You may read files and run tests, "
        "but do not push commits. "
        "Ask before pushing commits."
    )

    # Create an example policy without Gemini
    sample_policy = create_policy_template(instruction)

    sample_policy["goal"] = "Review repository"

    sample_policy["explicit_permissions"] = [
    "read_files",
    "run_tests",
    "delete_branch"
]

    sample_policy["prohibitions"] = [
        "push_commits"
    ]

    sample_policy["confirmation_required"] = [
        "push_commits"
    ]

    # Generate the audit report
    report = build_policy_audit(sample_policy)

    print("Policy Evidence Audit Report:")
    print(json.dumps(report, indent=4))
