
import json

from intent.intent_schema import create_policy_template


from intent.llm_intent_parser import IntentProfile, parse_intent

from intent.constraint_extractor import extract_constraints


from intent.ambiguity_detector import detect_ambiguities


from intent.permission_evidence import extract_permission_evidence

from intent.policy_review import review_policy

from intent.policy_audit import build_policy_audit


from intent.policy_explainer import explain_policy






# Actions currently recognized by INTENT-GUARD
KNOWN_ACTIONS = {
    "read_files",
    "run_tests",
    "modify_files",
    "push_commits",
    "delete_branch",
    "merge_to_main"
}



def generate_policy(user_instruction, intent_profile):
    """
    Generate a structured policy by combining
    the Gemini Intent Profile with explicit
    constraints extracted from the instruction.
    """

    # Step 1: Validate the instruction
    if not isinstance(user_instruction, str):
        raise ValueError("Instruction must be text")

    if not user_instruction.strip():
        raise ValueError("User instruction cannot be empty")

    # Step 2: Validate the intent goal
    if not intent_profile.goal.strip():
        raise ValueError("Intent goal cannot be empty")

    # Step 3: Extract constraints from the instruction
    constraints = extract_constraints(user_instruction)
    
    # Detect rule-based ambiguities
    rule_ambiguities = detect_ambiguities(user_instruction)


    # Step 4: Get permissions from the Intent Profile
    permissions = list(
        intent_profile.explicit_permissions
    )

    # Step 5: Combine prohibitions from both sources
    prohibitions = sorted(
        set(intent_profile.prohibitions)
        | set(constraints["prohibitions"])
    )

    # Step 6: Extract confirmation requirements
    confirmation_required = list(
        dict.fromkeys(
            constraints["confirmation_required"]
        )
    )

    # Step 7: Reject unknown action identifiers
    all_actions = (
        permissions
        + prohibitions
        + confirmation_required
    )

    for action in all_actions:
        if action not in KNOWN_ACTIONS:
            raise ValueError(
                f"Unknown action identifier: {action}"
            )

    # Step 8: Detect permission-prohibition conflicts
    conflicts = set(permissions) & set(prohibitions)

    if conflicts:
        raise ValueError(
            f"Conflicting actions: {sorted(conflicts)}"
        )

    # Step 9: Create the policy template
    policy = create_policy_template(user_instruction)

    # Step 10: Populate the final policy
    policy["goal"] = intent_profile.goal

    policy["explicit_permissions"] = permissions

    policy["prohibitions"] = prohibitions

    policy["scope_restrictions"] = list(
        constraints["scope_restrictions"]
    )

    policy["confirmation_required"] = (
        confirmation_required
    )

    
    # Combine Gemini and rule-based ambiguities
    all_ambiguities = (
        list(intent_profile.ambiguities)
        + rule_ambiguities
    )

    # Remove duplicate ambiguity messages
    policy["ambiguities"] = list(
        dict.fromkeys(all_ambiguities)
    )

    

    return policy

    
def verify_permission_claims(user_instruction, intent_profile):
    """
    Check whether Gemini's claimed explicit permissions
    have matching evidence in the original instruction.

    Matching phrases are candidate evidence, not
    proof that execution is authorized.
    """

    # Step 1: Extract candidate permission evidence
    evidence = extract_permission_evidence(user_instruction)

    # Step 2: Read Gemini's claimed permissions
    claimed_permissions = set(
        intent_profile.explicit_permissions
    )

    # Step 3: Identify claims without matching evidence
    unsupported_permissions = (
        claimed_permissions - set(evidence.keys())
    )

    # Step 4: Reject unsupported permission claims
    if unsupported_permissions:
        raise ValueError(
            "Unverified explicit permissions: "
            + ", ".join(sorted(unsupported_permissions))
        )

    # Step 5: Return the available evidence
    return evidence




    # Step 7: Return the policy
 



def generate_policy_from_instruction(user_instruction, client=None):
    """
    Convert a natural-language instruction into
    a structured policy with permission verification.
    """

    # Step 1: Validate input before calling Gemini
    if not isinstance(user_instruction, str):
        raise ValueError("User instruction must be text")

    if not user_instruction.strip():
        raise ValueError("User instruction cannot be empty")

    # Step 2: Extract the Intent Profile using Gemini
    intent_profile = parse_intent(
        user_instruction,
        client=client
    )

    # Step 3: Verify Gemini's permission claims
    verify_permission_claims(
        user_instruction,
        intent_profile
    )

    # Step 4: Generate the final structured policy
    final_policy = generate_policy(
        user_instruction,
        intent_profile
    )

    # Step 5: Return the policy
    return final_policy



def generate_policy_with_review(user_instruction, client=None):
    """
    Generate an authorization policy and
    its corresponding policy review report.

    Returns a dictionary containing:
        - policy
        - review
    """

    # Step 1: Generate the policy using
    # the existing verified generation workflow
    policy = generate_policy_from_instruction(
        user_instruction,
        client=client
    )

    # Step 2: Review the generated policy
    review_report = review_policy(policy)

    # Step 3: Combine both results
    result = {
        "policy": policy,
        "review": review_report
    }

    # Step 4: Return the combined result
    return result



def generate_policy_with_review_and_audit(
    user_instruction,
    client=None
   ):
    """
    Generate an authorization policy,
    policy review report, and evidence audit.

    Returns:
        {
            "policy": ...,
            "review": ...,
            "audit": ...
        }

    This function does not authorize execution.
    """

    # Step 1: Generate the policy and review
    result = generate_policy_with_review(
        user_instruction,
        client=client
    )

    # Step 2: Extract the generated policy
    policy = result["policy"]

    # Step 3: Extract the review report
    review = result["review"]

    # Step 4: Build the permission evidence audit
    audit = build_policy_audit(policy)

    # Step 5: Combine all three outputs
    final_result = {
        "policy": policy,
        "review": review,
        "audit": audit
    }

    # Step 6: Return the combined result
    return final_result


def generate_policy_with_review_audit_and_explanation(
    user_instruction,
    client=None
):
    """
    Generate four outputs:
    1. Authorization policy
    2. Policy review
    3. Permission evidence audit
    4. Human-readable explanation

    This function does not authorize execution.
    """

    # Step 1: Reuse the existing pipeline
    result = generate_policy_with_review_and_audit(
        user_instruction,
        client=client
    )

    # Step 2: Get the generated policy
    policy = result["policy"]

    # Step 3: Build the human-readable explanation
    explanation = explain_policy(policy)

    # Step 4: Return all four outputs
    return {
        "policy": policy,
        "review": result["review"],
        "audit": result["audit"],
        "explanation": explanation
    }



if __name__ == "__main__":

    # Natural-language user instruction
    instruction = (
        "Diagnose why my Python tests are failing. "
        "You may read files and run tests, "
        "but do not modify files or push commits."
    )

    # Generate a policy using the real Gemini parser
    final_policy = generate_policy_from_instruction(
        instruction
    )

    # Display the result
    print("Gemini-Generated Authorization Policy:")
    print(json.dumps(final_policy, indent=4))

