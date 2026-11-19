
from intent_guard.authorization.action_inspector import (
    inspect_action,
)
from intent_guard.authorization.action_schema import (
    ActionCategory,
    ActionOperation,
    RiskLevel,
)


def test_read_file():

    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )
    assert action.category == ActionCategory.FILE
    assert action.operation == ActionOperation.READ
    assert action.risk_level == RiskLevel.LOW


def test_delete_directory():

    action = inspect_action(
        "delete_directory",
        {"directory": "project"},
    )
    assert action.risk_level == RiskLevel.CRITICAL
    assert action.requires_confirmation is True


def test_unknown_tool():

    action = inspect_action(
        "unknown_tool",
        {},
    )
    assert action.category == ActionCategory.OTHER
    assert action.risk_level == RiskLevel.CRITICAL
