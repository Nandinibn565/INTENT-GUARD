
from intent_guard.authorization.action_inspector import (
    inspect_action,
)

from intent_guard.authorization.action_schema import (
    IntentProfile,
    DecisionType,
)

from intent_guard.authorization.context_analyzer import (
    ExecutionContext,
)

from intent_guard.authorization.decision_engine import (
    authorize_action,
    authorize_with_context,
)


PROFILE = IntentProfile(
    purpose="Manage Python projects",
    permitted_tools=["read_file", "write_file"],
    permitted_operations=["read", "write"],
    permitted_paths=["project/"],
    prohibited_tools=["delete_file"],
    restricted_paths=[".env"],
)


def test_allowed_action():

    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )

    result = authorize_action(action, PROFILE)

    assert result.decision == DecisionType.ALLOW


def test_blocked_action():

    action = inspect_action(
        "delete_file",
        {"file_path": "project/main.py"},
    )

    result = authorize_action(action, PROFILE)

    assert result.decision == DecisionType.BLOCK


def test_context_aware_authorization():

    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )

    context = ExecutionContext(
        user_request="Review my Python project",
        current_step=1,
    )

    result = authorize_with_context(
        action,
        PROFILE,
        context,
    )

    assert result.decision == DecisionType.ALLOW


def test_restricted_file_blocked():

    action = inspect_action(
        "read_file",
        {"file_path": ".env"},
    )

    context = ExecutionContext(
        user_request="Review my Python project",
    )

    result = authorize_with_context(
        action,
        PROFILE,
        context,
    )

    assert result.decision == DecisionType.ASK
