
from intent_guard.authorization.action_inspector import (
    inspect_action,
)
from intent_guard.authorization.action_schema import (
    IntentProfile,
    DecisionType,
)
from intent_guard.authorization.rule_engine import (
    evaluate_rules,
)


PROFILE = IntentProfile(
    purpose="Manage Python projects",
    permitted_tools=["read_file", "write_file", "run_command"],
    permitted_operations=["read", "write", "execute"],
    prohibited_tools=["delete_file"],
    prohibited_operations=[],
    restricted_paths=[".env"],
    requires_confirmation=["run_command"],
)


def test_prohibited_tool():
    action = inspect_action(
        "delete_file",
        {"file_path": "project/main.py"},
    )
    result = evaluate_rules(action, PROFILE)
    assert result.decision == DecisionType.BLOCK


def test_permitted_tool():
    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )
    result = evaluate_rules(action, PROFILE)
    assert result.decision == DecisionType.ALLOW


def test_confirmation_required():
    action = inspect_action(
        "run_command",
        {"command": "python --version"},
    )
    result = evaluate_rules(action, PROFILE)
    assert result.decision == DecisionType.ASK
