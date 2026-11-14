
import json

from intent.intent_extractor import extract_intent


def create_policy_template(user_instruction):
    """Create an empty authorization policy."""

    policy = {
        "schema_version": "1.0",
        "original_instruction": user_instruction,
        "goal": None,
        "explicit_permissions": [],
        "inferred_actions": [],
        "prohibitions": [],
        "confirmation_required": [],
        "preconditions": [],
        "completion_criteria": [],
        "ambiguities": []
    }

    return policy


def build_policy(user_instruction):
    """Combine intent extraction and the policy template."""

    # Step 1: Create an empty policy
    policy = create_policy_template(user_instruction)

    # Step 2: Extract the user's goal and restrictions
    extracted_data = extract_intent(user_instruction)

    # Step 3: Fill the goal field
    policy["goal"] = extracted_data["goal"]

    # Step 4: Fill the prohibitions field
    policy["prohibitions"] = extracted_data["restrictions"]

    # Step 5: Return the updated policy
    return policy


if __name__ == "__main__":

    instruction = (
        "Check why my Python tests are failing. "
        "Do not modify any files or push commits to GitHub."
    )

    final_policy = build_policy(instruction)

    print(json.dumps(final_policy, indent=4))
