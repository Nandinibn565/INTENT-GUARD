
import json
import re


def extract_intent(instruction):
    result = {
        "goal": "",
        "restrictions": []
    }

    text = instruction.lower()

    # Find explicit negative instructions
    match = re.search(
        r"\b(?:do not|don't|never)\s+([^.!?]+)",
        text
    )

    if match:
        # Text before the restriction is treated as the goal
        goal_text = instruction[:match.start()]
        result["goal"] = goal_text.strip(" .,;:")

        # Identify prohibited actions
        prohibited_text = match.group(1)

        if "modify" in prohibited_text:
            result["restrictions"].append("modify_files")

        if "push" in prohibited_text:
            result["restrictions"].append("push_commits")

    else:
        # No explicit negative instruction was found
        result["goal"] = instruction.strip()

    return result


if __name__ == "__main__":
    user_instruction = (
        "Check why my Python tests are failing. "
        "Do not modify any files or push commits to GitHub."
    )

    policy = extract_intent(user_instruction)

    print(json.dumps(policy, indent=4))
