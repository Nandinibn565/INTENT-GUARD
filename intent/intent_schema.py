
import json

# Import our Day 1 intent extractor
from intent.intent_extractor import extract_intent

# Import our Day 3 permission extractor
from intent.permission_extractor import (
    extract_explicit_permissions
)


def create_policy_template(user_instruction):
    """Create an empty authorization policy."""

    policy = {
        "schema_version": "1.0",
        "original_instruction": user_instruction,
        "goal": None,
        "explicit_permissions": [],
        "inferred_actions": [],
        "prohibitions": [],

        "scope_restrictions": [],

        "confirmation_required": [],
        "preconditions": [],
        "completion_criteria": [],
        "ambiguities": []
    }

    return policy


def build_policy(user_instruction):
    """Build a structured authorization policy."""

    # Step 1: Create an empty policy
    policy = create_policy_template(user_instruction)

    # Step 2: Extract goal and restrictions
    intent_data = extract_intent(user_instruction)

    # Step 3: Extract explicit permissions
    permissions = extract_explicit_permissions(
        user_instruction
    )

    # Step 4: Store the extracted goal
    policy["goal"] = intent_data["goal"]

    # Step 5: Store explicitly permitted actions
    policy["explicit_permissions"] = permissions

    # Step 6: Store prohibited actions
    policy["prohibitions"] = intent_data["restrictions"]

    # Step 7: Return the structured policy
    return policy


if __name__ == "__main__":

    user_instruction = (
        "Check why my Python tests are failing. "
        "Do not modify files or push commits. "
        "You may read the files and run tests."
    )

    final_policy = build_policy(user_instruction)

    print(json.dumps(final_policy, indent=4))
