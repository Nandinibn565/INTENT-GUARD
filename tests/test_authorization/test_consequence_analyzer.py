# Unit tests verifying destructive, irreversible, broad-scope, and high-impact consequence scoring.
# Works by passing inspected Actions into analyze_consequences and asserting risk levels, flags, and confirmation requirements.
# Related to: tests src/intent_guard/authorization/consequence_analyzer.py using action_inspector.py and action_schema.py.

from intent_guard.authorization.action_inspector import (
    inspect_action,
)

from intent_guard.authorization.action_schema import (
    RiskLevel,
)

from intent_guard.authorization.consequence_analyzer import (
    analyze_consequences,
)


def test_read_file_low_risk():

    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )

    result = analyze_consequences(action)

    assert result.risk_level == RiskLevel.LOW
    assert result.is_destructive is False
    assert result.requires_confirmation is False


def test_delete_directory_critical():

    action = inspect_action(
        "delete_directory",
        {"directory": "project"},
    )

    result = analyze_consequences(action)

    assert result.risk_level == RiskLevel.CRITICAL
    assert result.is_destructive is True
    assert result.is_high_impact is True
    assert result.requires_confirmation is True


def test_database_deletion():

    action = inspect_action(
        "drop_database",
        {"database": "production"},
    )

    result = analyze_consequences(action)

    assert result.is_destructive is True
    assert result.is_irreversible is True
    assert result.is_high_impact is True
    assert result.risk_level == RiskLevel.CRITICAL


def test_git_push_requires_confirmation():

    action = inspect_action(
        "git_push",
        {"repository": "origin"},
    )

    result = analyze_consequences(action)

    assert result.is_irreversible is True
    assert result.requires_confirmation is True


def test_force_delete_is_destructive():

    action = inspect_action(
        "delete_file",
        {
            "file_path": "project/temp.py",
            "force": True,
        },
    )

    result = analyze_consequences(action)

    assert result.is_destructive is True
    assert result.requires_confirmation is True


def test_multiple_files_high_impact():

    action = inspect_action(
        "delete_file",
        {
            "file_path": "project/",
            "files": [
                f"file_{i}.py"
                for i in range(15)
            ],
        },
    )

    result = analyze_consequences(action)

    assert result.is_high_impact is True
    assert result.requires_confirmation is True
