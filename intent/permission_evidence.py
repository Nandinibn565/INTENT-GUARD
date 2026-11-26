import json
import re


ACTION_PATTERNS = {
    "read_files": r"\b(?:read|view|inspect)\s+(?:the\s+|any\s+)?files?\b",
    "run_tests": r"\brun\s+(?:the\s+|any\s+)?tests?\b",
    "modify_files": r"\b(?:modify|edit|change)\s+(?:the\s+|any\s+)?files?\b",
    "push_commits": r"\bpush\s+(?:the\s+|any\s+)?commits?\b",
    "delete_branch": r"\b(?:delete|remove)\s+(?:the\s+|any\s+)?branches?\b",
    "merge_to_main": r"\bmerge\s+(?:into|to)\s+main\b"
}


PERMISSION_START = re.compile(
    r"\b(?:you\s+may|you\s+can|"
    r"i\s+authorize\s+you\s+to|"
    r"i\s+allow\s+you\s+to)\b",
    flags=re.IGNORECASE
)


UNSAFE_QUALIFIERS = re.compile(
    r"\b(?:not|never|cannot|can't|"
    r"unless|only\s+if|after\s+approval|"
    r"with\s+approval)\b",
    flags=re.IGNORECASE
)


SECURITY_CONDITIONS = re.compile(
    r"\b(?:if|provided\s+that|subject\s+to|"
    r"pending\s+approval|once\s+approved|"
    r"after\s+(?:i|you|we)\s+approv\w*|"
    r"with\s+my\s+approval|upon\s+approval|"
    r"as\s+long\s+as)\b",
    flags=re.IGNORECASE
)


def extract_permission_evidence(user_instruction):
    """
    Find candidate explicit permission phrases.

    Returns a dictionary mapping actions to matching text fragments.
    This does not authorize execution.
    """
    if not isinstance(user_instruction, str):
        raise ValueError("Instruction must be text")

    if not user_instruction.strip():
        raise ValueError("Instruction cannot be empty")

    evidence = {}

    for match in PERMISSION_START.finditer(user_instruction):
        remaining_text = user_instruction[match.end():]
        clause = re.split(
            r"[.!?;]|\b(?:but|however)\b",
            remaining_text,
            maxsplit=1,
            flags=re.IGNORECASE
        )[0]

        if (
            UNSAFE_QUALIFIERS.search(clause)
            or SECURITY_CONDITIONS.search(clause)
        ):
            continue

        segments = re.split(
            r"\s+and\s+|,",
            clause,
            flags=re.IGNORECASE
        )

        for segment in segments:
            segment = segment.strip()
            if not segment:
                continue

            for action, pattern in ACTION_PATTERNS.items():
                if re.search(pattern, segment, flags=re.IGNORECASE):
                    evidence.setdefault(action, []).append(segment)

    return evidence


if __name__ == "__main__":
    instruction = "Clean up my GitHub repository."
    result = extract_permission_evidence(instruction)
    print("Candidate Permission Evidence:")
    print(json.dumps(result, indent=4))
