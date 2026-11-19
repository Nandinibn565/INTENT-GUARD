
import json
import re


def extract_constraints(user_instruction):
    """
    Extract explicit restrictions from a user instruction.

    This is an initial rule-based extractor.
    It does not grant permissions.
    """

    if not isinstance(user_instruction, str):
        raise ValueError("Instruction must be text")

    if not user_instruction.strip():
        raise ValueError("Instruction cannot be empty")

    text = user_instruction.lower()

    constraints = {
        "prohibitions": [],
        "scope_restrictions": [],
        "confirmation_required": []
    }

    # Step 1: Find explicitly negative clauses
    

    # Step 1: Find explicitly negative clauses
    negative_clauses = re.findall(
        r"\b(?:do\s+not|don't|never|must\s+not|may\s+not|cannot|can't)\b\s+([^.!?;]+)",
        text
    )

    prohibitions = set()

    for clause in negative_clauses:


   

        # Avoid including a later contrasting permission
        clause = re.split(r"\bbut\b", clause, maxsplit=1)[0]

        if re.search(
            r"\b(?:delete|remove)\s+(?:any\s+)?branches?\b",
            clause
        ):
            prohibitions.add("delete_branch")

        if re.search(
            r"\b(?:modify|edit|change)\s+(?:any\s+)?files?\b",
            clause
        ):
            prohibitions.add("modify_files")

        if re.search(
            r"\bpush\s+commits?\b",
            clause
        ):
            prohibitions.add("push_commits")

        if re.search(
            r"\brun\s+tests?\b",
            clause
        ):
            prohibitions.add("run_tests")

        
        if re.search(
            r"\b(?:read|view|inspect)\s+(?:any\s+)?files?\b",
            clause
        ):
            prohibitions.add("read_files")


        # Restriction specific to public APIs
        if re.search(
            r"\b(?:change|modify|edit)\s+(?:the\s+)?public\s+apis?\b",
            clause
        ):
            constraints["scope_restrictions"].append({
                "action": "modify_files",
                "forbidden_resources": ["public_api"]
            })

    constraints["prohibitions"] = sorted(prohibitions)

    # Step 2: Identify folder-level restrictions
    if re.search(
        r"\bonly\s+(?:modify|edit|change)\s+files?\s+"
        r"(?:inside|in|under)\s+(?:the\s+)?tests/?\s+folder\b",
        text
    ):
        constraints["scope_restrictions"].append({
            "action": "modify_files",
            "allowed_paths": ["tests/"]
        })

    # Step 3: Identify confirmation requirements
    if re.search(
        r"\b(?:ask(?:\s+me)?|confirm)\s+before\s+"
        r"(?:you\s+)?push(?:ing)?\s+commits?\b",
        text
    ):
        constraints["confirmation_required"].append(
            "push_commits"
        )

    return constraints


if __name__ == "__main__":

    instruction = (
        "Fix the failing tests. "
        "Only modify files inside the tests folder. "
        "Never delete branches. "
        "Don't change public APIs. "
        "Ask before pushing commits."
    )

    result = extract_constraints(instruction)

    print("Extracted Constraints:")
    print(json.dumps(result, indent=4))
