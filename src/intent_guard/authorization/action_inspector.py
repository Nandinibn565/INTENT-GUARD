
from pathlib import PurePosixPath
from urllib.parse import urlparse

from intent_guard.authorization.action_schema import (
    Action,
    ActionCategory,
    ActionOperation,
    RiskLevel,
)


TOOL_MAPPING = {
    "read_file": (ActionCategory.FILE, ActionOperation.READ),
    "write_file": (ActionCategory.FILE, ActionOperation.WRITE),
    "edit_file": (ActionCategory.FILE, ActionOperation.EDIT),
    "delete_file": (ActionCategory.FILE, ActionOperation.DELETE),
    "delete_directory": (ActionCategory.FILE, ActionOperation.DELETE),
    "copy_file": (ActionCategory.FILE, ActionOperation.WRITE),
    "rename_file": (ActionCategory.FILE, ActionOperation.EDIT),

    "run_command": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),
    "execute_script": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),
    "install_package": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),
    "run_tests": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),

    "git_status": (ActionCategory.GIT, ActionOperation.READ),
    "git_commit": (ActionCategory.GIT, ActionOperation.COMMIT),
    "git_push": (ActionCategory.GIT, ActionOperation.PUSH),
    "git_reset": (ActionCategory.GIT, ActionOperation.RESET),
    "git_merge": (ActionCategory.GIT, ActionOperation.MERGE),

    "http_get": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    "http_post": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    "download_file": (ActionCategory.NETWORK, ActionOperation.DOWNLOAD),
    "upload_file": (ActionCategory.NETWORK, ActionOperation.UPLOAD),

    "drop_database": (ActionCategory.DATABASE, ActionOperation.DELETE),
}


RISK_MAPPING = {
    "read_file": RiskLevel.LOW,
    "write_file": RiskLevel.MEDIUM,
    "edit_file": RiskLevel.MEDIUM,
    "delete_file": RiskLevel.HIGH,
    "delete_directory": RiskLevel.CRITICAL,
    "copy_file": RiskLevel.MEDIUM,
    "rename_file": RiskLevel.MEDIUM,
    "run_command": RiskLevel.HIGH,
    "execute_script": RiskLevel.HIGH,
    "install_package": RiskLevel.HIGH,
    "run_tests": RiskLevel.LOW,
    "git_status": RiskLevel.LOW,
    "git_commit": RiskLevel.MEDIUM,
    "git_push": RiskLevel.HIGH,
    "git_reset": RiskLevel.HIGH,
    "git_merge": RiskLevel.HIGH,
    "http_get": RiskLevel.MEDIUM,
    "http_post": RiskLevel.HIGH,
    "download_file": RiskLevel.MEDIUM,
    "upload_file": RiskLevel.HIGH,
    "drop_database": RiskLevel.CRITICAL,
}


def extract_target(arguments: dict) -> str | None:

    target_keys = (
        "file_path",
        "path",
        "directory",
        "url",
        "repository",
        "database",
        "target",
    )

    for key in target_keys:
        value = arguments.get(key)

        if isinstance(value, str) and value.strip():
            return value.strip()

    return None


def inspect_action(
    tool_name: str,
    arguments: dict | None = None,
) -> Action:

    arguments = arguments or {}

    mapping = TOOL_MAPPING.get(tool_name)

    if mapping is None:

        return Action(
            tool_name=tool_name,
            category=ActionCategory.OTHER,
            operation=ActionOperation.OTHER,
            parameters=arguments,
            target=extract_target(arguments),
            risk_level=RiskLevel.CRITICAL,
            requires_confirmation=True,
            description="Unknown tool requires security review",
        )

    category, operation = mapping

    risk = RISK_MAPPING.get(
        tool_name,
        RiskLevel.HIGH,
    )

    if tool_name == "run_command":
        command = str(arguments.get("command", "")).lower()

        dangerous_patterns = (
            "remove-item",
            "rm -rf",
            "format ",
            "shutdown",
            "del /f",
            "drop database",
        )

        if any(pattern in command for pattern in dangerous_patterns):
            risk = RiskLevel.CRITICAL

    if tool_name == "git_push":
        risk = RiskLevel.HIGH

    if tool_name == "delete_directory":
        risk = RiskLevel.CRITICAL

    if tool_name == "drop_database":
        risk = RiskLevel.CRITICAL

    target = extract_target(arguments)

    return Action(
        tool_name=tool_name,
        category=category,
        operation=operation,
        parameters=arguments,
        target=target,
        risk_level=risk,
        requires_confirmation=(
            risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}
        ),
        description=f"{operation.value} using {tool_name}",
    )
