
import json

from intent.intent_schema import create_policy_template


# Fields required for reviewing the policy
REQUIRED_FIELDS = [
    "schema_version",
    "original_instruction",
    "goal",
    "explicit_permissions",
    "prohibitions",
    "scope_restrictions",
    "confirmation_required",
    "ambiguities"
]


# Supported action identifiers in INTENT-GUARD
SUPPORTED_ACTIONS = {
    "read_files",
    "run_tests",
    "modify_files",
    "push_commits",
    "delete_branch",
    "merge_to_main"
}

SUPPORTED_SCHEMA_VERSION = "1.0"



def review_policy(policy):
    """
    Review a generated authorization policy.

    Identifies structural problems, contradictions,
    ambiguities and confirmation requirements.

    This function does NOT authorize actions.
    """

    # Step 1: Validate input type
    if not isinstance(policy, dict):
        raise ValueError("Policy must be a dictionary")

    # Step 2: Check required fields
    missing_fields = [
        field for field in REQUIRED_FIELDS
        if field not in policy
    ]

    if missing_fields:
        raise ValueError(
            f"Missing policy fields: {missing_fields}"
        )

    # Step 3: Validate instruction and goal
    for field in ["original_instruction", "goal"]:
        value = policy[field]

        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"{field} must be non-empty text"
            )

    # Step 4: Validate list fields
    list_fields = [
        "explicit_permissions",
        "prohibitions",
        "scope_restrictions",
        "confirmation_required",
        "ambiguities"
    ]

    for field in list_fields:
        if not isinstance(policy[field], list):
            raise ValueError(
                f"{field} must be a list"
            )

    # Check action and ambiguity item types
    for field in [
        "explicit_permissions",
        "prohibitions",
        "confirmation_required",
        "ambiguities"
    ]:
        if not all(
            isinstance(item, str) and item.strip()
            for item in policy[field]
        ):
            raise ValueError(
                f"{field} must contain non-empty strings"
            )

    if not all(
        isinstance(item, dict)
        for item in policy["scope_restrictions"]
    ):
        raise ValueError(
            "scope_restrictions must contain dictionaries"
        )
        

    
    # Validate the policy schema version
    if policy["schema_version"] != SUPPORTED_SCHEMA_VERSION:
        raise ValueError("Unsupported policy schema version")

    # Reject unsupported action identifiers
    action_fields = [
        "explicit_permissions",
        "prohibitions",
        "confirmation_required"
    ]

    for field in action_fields:
        for action in policy[field]:
            if action not in SUPPORTED_ACTIONS:
                raise ValueError(
                    f"Unknown action in {field}: {action}"
                )

    # Validate each scope restriction
    allowed_scope_keys = {
        "action",
        "allowed_paths",
        "forbidden_resources"
    }

    for restriction in policy["scope_restrictions"]:

        # A scope restriction needs a valid action
        action = restriction.get("action")

        if action not in SUPPORTED_ACTIONS:
            raise ValueError(
                f"Invalid scope restriction action: {action}"
            )

        # Do not silently ignore unknown keys
        unknown_keys = set(restriction) - allowed_scope_keys

        if unknown_keys:
            raise ValueError(
                f"Unknown scope fields: {sorted(unknown_keys)}"
            )

        # A scope restriction must specify a boundary
        boundary_fields = (
            "allowed_paths",
            "forbidden_resources"
        )

        if not any(
            field in restriction for field in boundary_fields
        ):
            raise ValueError(
                "Scope restriction has no boundary"
            )

        # Check that boundary values are non-empty lists
        for field in boundary_fields:
            if field in restriction:
                values = restriction[field]

                if (
                    not isinstance(values, list)
                    or not values
                    or not all(
                        isinstance(value, str) and value.strip()
                        for value in values
                    )
                ):
                    raise ValueError(
                        f"{field} must contain non-empty strings"
                    )

        # Only accept simple repository-relative path syntax
        if "allowed_paths" in restriction:
            for path in restriction["allowed_paths"]:

                normalized = path.rstrip("/")

                if (
                    not normalized
                    or path.startswith(("/", "\\"))
                    or "\\" in path
                    or ":" in path
                    or any(
                        part in ("", ".", "..")
                        for part in normalized.split("/")
                    )
                ):
                    raise ValueError(
                        f"Invalid allowed path: {path}"
                    )
    

    # Step 5: Detect conflicting actions
    permissions = set(policy["explicit_permissions"])
    prohibitions = set(policy["prohibitions"])

    conflicts = sorted(
        permissions.intersection(prohibitions)
    )

    # Step 6: Collect review reasons
    review_reasons = []

    if conflicts:
        review_reasons.append(
            "Conflicting permissions and prohibitions detected"
        )

    if policy["ambiguities"]:
        review_reasons.append(
            "Unresolved ambiguities require clarification"
        )

    if policy["confirmation_required"]:
        review_reasons.append(
            "Some actions require confirmation before execution"
        )

    if policy["scope_restrictions"]:
        review_reasons.append(
            "Scope restrictions require enforcement"
        )

    # Step 7: Produce the review report
    report = {
        "authorization_decision": "NOT_EVALUATED",
        "requires_clarification": bool(
            policy["ambiguities"]
        ),
        "requires_confirmation": bool(
            policy["confirmation_required"]
        ),
        "has_scope_restrictions": bool(
            policy["scope_restrictions"]
        ),
        "conflicting_actions": conflicts,
        "review_reasons": review_reasons
    }

    return report


if __name__ == "__main__":

    instruction = (
        "Clean up my repository. "
        "Never delete branches. "
        "Ask before pushing commits."
    )

    # Create a sample policy without calling Gemini
    sample_policy = create_policy_template(instruction)

    sample_policy["goal"] = "Clean up repository"

    sample_policy["prohibitions"] = [
        "delete_branch"
    ]

    sample_policy["confirmation_required"] = [
        "push_commits"
    ]

    sample_policy["ambiguities"] = [
        "Cleanup scope is unclear"
    ]

    sample_policy["explicit_permissions"] = [
    "delete_branch"
]

    # Generate review report
    result = review_policy(sample_policy)

    print("Policy Review Report:")
    print(json.dumps(result, indent=4))
