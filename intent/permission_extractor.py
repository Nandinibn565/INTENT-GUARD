
import json
import re


def extract_explicit_permissions(instruction):
    permissions = []

    # Step 1: Search for a permission phrase
    match = re.search(
        r"\b(?:you may|you can|i authorize you to)\s+"
        r"(.+?)(?=,?\s+but\b|[.!?]|$)",
        instruction,
        flags=re.IGNORECASE
    )

    # Step 2: No permission phrase was found
    if not match:
        return permissions

    # Step 3: Extract the permission clause
    allowed_text = match.group(1).lower()

    # NEW: Check whether the clause starts negatively
    if re.match(r"^\s*(?:not|never)\b", allowed_text):
        return permissions

    # Step 4: Check permission to read files
    if re.search(
        r"\b(?:read|inspect|view)\s+"
        r"(?:the\s+)?(?:files?|repository|code)\b",
        allowed_text
    ):
        permissions.append("read_files")

    # Step 5: Check permission to run tests
    if re.search(
        r"\b(?:run|execute)\s+(?:the\s+)?tests?\b",
        allowed_text
    ):
        permissions.append("run_tests")

    return permissions


if __name__ == "__main__":
    instruction = "You may not run tests."

    result = extract_explicit_permissions(instruction)

    print(json.dumps(result, indent=4))
