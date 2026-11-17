
import json

from intent.intent_schema import create_policy_template


from intent.llm_intent_parser import IntentProfile, parse_intent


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
    Convert an Intent Profile into a
    validated authorization policy.
    """

    # Step 1: Check that the instruction is not empty
    if not isinstance(user_instruction, str):
        raise ValueError("Instruction must be text")

    if not user_instruction.strip():
        raise ValueError("User instruction cannot be empty")

    # Step 2: Check that the goal is not empty
    if not intent_profile.goal.strip():
        raise ValueError("Intent goal cannot be empty")

    # Step 3: Extract permissions and prohibitions
    permissions = list(
        intent_profile.explicit_permissions
    )

    prohibitions = list(
        intent_profile.prohibitions
    )

    # Step 4: Reject unsupported action identifiers
    for action in permissions + prohibitions:
        if action not in KNOWN_ACTIONS:
            raise ValueError(
                f"Unknown action identifier: {action}"
            )

    # Step 5: Check for conflicting actions
    conflicts = set(permissions) & set(prohibitions)

    if conflicts:
        raise ValueError(
            f"Conflicting actions: {sorted(conflicts)}"
        )

    # Step 6: Create the policy template
    policy = create_policy_template(user_instruction)

    # Step 7: Populate policy fields
    policy["goal"] = intent_profile.goal

    policy["explicit_permissions"] = permissions

    policy["prohibitions"] = prohibitions

    policy["ambiguities"] = list(
        intent_profile.ambiguities
    )

    # Step 8: Return the generated policy
    return policy



    # Step 7: Return the policy
 


def generate_policy_from_instruction(user_instruction, client=None):
    """
    Convert a natural-language instruction
    into a structured authorization policy.
    """

    # Step 1: Ask Gemini to extract the intent profile
    intent_profile = parse_intent(
        user_instruction,
        client=client
    )

    # Step 2: Convert the profile into a policy
    final_policy = generate_policy(
        user_instruction,
        intent_profile
    )

    # Step 3: Return the generated policy
    return final_policy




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

