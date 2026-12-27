
import json
import re


# Common patterns indicating ambiguous instructions
AMBIGUITY_RULES = [
    (
        r"\b(?:clean\s*up|tidy\s*up)\b.{0,100}"
        r"\b(?:repository|repo|project|codebase)\b",
        "Cleanup scope is unclear: which files or branches may be changed?"
    ),
    (
        r"\b(?:fix\s+everything|make\s+(?:any\s+)?necessary\s+changes|do\s+whatever\s+(?:is\s+)?needed)\b",
        "Requested changes are not sufficiently specified."
    ),
    (
        r"\b(?:handle\s+it|take\s+care\s+of\s+it)\b",
        "The intended actions are unclear."
    )
]


def detect_ambiguities(user_instruction):
    """
    Detect common ambiguous user instructions.

    Returns a list of ambiguity descriptions.
    This function does not grant permissions.
    """

    # Step 1: Validate input
    if not isinstance(user_instruction, str):
        raise ValueError("Instruction must be text")

    if not user_instruction.strip():
        raise ValueError("Instruction cannot be empty")

    # Step 2: Create an empty list
    ambiguities = []

    # Step 3: Check each ambiguity rule
    for pattern, message in AMBIGUITY_RULES:
        if re.search(
            pattern,
            user_instruction,
            flags=re.IGNORECASE
        ):
            ambiguities.append(message)

    # Step 4: Return detected ambiguities
    return ambiguities


if __name__ == "__main__":

    instruction = (
    "Diagnose failing tests. "
    "You may read files and run tests, "
    "but do not modify files."
)

    detected = detect_ambiguities(instruction)

    result = {
        "instruction": instruction,
        "ambiguities": detected,
        "requires_clarification": bool(detected)
    }

    print("Ambiguity Detection Result:")
    print(json.dumps(result, indent=4))
