
from intent_guard.authorization.action_inspector import (
    inspect_action,
)
from intent_guard.authorization.action_schema import (
    IntentProfile,
)
from intent_guard.authorization.context_analyzer import (
    ExecutionContext,
    analyze_context,
)

PROFILE = IntentProfile(
    purpose="Manage Python projects",
    permitted_tools=["read_file", "write_file"],
    permitted_operations=["read", "write"],
    permitted_paths=["project/"],
    restricted_paths=[".env", "secrets/"],
)


def test_restricted_file():

    action = inspect_action(
        "read_file",
        {"file_path": ".env"},
    )
    context = ExecutionContext(
        user_request="Review my Python project",
    )
    result = analyze_context(action, context, PROFILE)
    assert result.is_relevant is False


def test_missing_user_request():
    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )
    context = ExecutionContext(
        user_request="",
    )
    result = analyze_context(action, context, PROFILE)
    assert result.is_relevant is False
