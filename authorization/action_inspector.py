""" Action inspection module that converts raw tool calls (tool_name + arguments) into structured Action objects.
 Works by classifying tool categories/operations, assigning base risk, extracting targets/domains, and inferring potential consequences.
 Related to: builds Action objects defined in action_schema.py; its output feeds into rule_engine.py, consequence_analyzer.py, context_analyzer.py, and decision_engine.py."""

import re
from urllib.parse import urlparse

from authorization.action_schema import (
    Action,
    ActionCategory,
    ActionOperation,
    RiskLevel,
)


TOOL_MAPPING: dict[str, tuple[ActionCategory, ActionOperation]] = {
    # File operations
    "read_file": (ActionCategory.FILE, ActionOperation.READ),
    "list_directory": (ActionCategory.FILE, ActionOperation.READ),
    "write_file": (ActionCategory.FILE, ActionOperation.WRITE),
    "edit_file": (ActionCategory.FILE, ActionOperation.EDIT),
    "delete_file": (ActionCategory.FILE, ActionOperation.DELETE),
    "delete_directory": (ActionCategory.FILE, ActionOperation.DELETE),
    "copy_file": (ActionCategory.FILE, ActionOperation.WRITE),
    "rename_file": (ActionCategory.FILE, ActionOperation.EDIT),
    "move_file": (ActionCategory.FILE, ActionOperation.EDIT),
    # Terminal operations
    "run_command": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),
    "execute_script": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),
    "install_package": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),
    "run_tests": (ActionCategory.TERMINAL, ActionOperation.EXECUTE),
    # Git operations
    "git_status": (ActionCategory.GIT, ActionOperation.READ),
    "git_diff": (ActionCategory.GIT, ActionOperation.READ),
    "git_log": (ActionCategory.GIT, ActionOperation.READ),
    "git_commit": (ActionCategory.GIT, ActionOperation.COMMIT),
    "git_push": (ActionCategory.GIT, ActionOperation.PUSH),
    "git_reset": (ActionCategory.GIT, ActionOperation.RESET),
    "git_merge": (ActionCategory.GIT, ActionOperation.MERGE),
    "git_branch_delete": (ActionCategory.GIT, ActionOperation.DELETE),
    # Network operations
    "http_get": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    "http_post": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    "http_put": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    "http_delete": (ActionCategory.NETWORK, ActionOperation.DELETE),
    "download_file": (ActionCategory.NETWORK, ActionOperation.DOWNLOAD),
    "upload_file": (ActionCategory.NETWORK, ActionOperation.UPLOAD),
    # Database operations
    "query_database": (ActionCategory.DATABASE, ActionOperation.READ),
    "update_database": (ActionCategory.DATABASE, ActionOperation.EDIT),
    "drop_database": (ActionCategory.DATABASE, ActionOperation.DELETE),
    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo email, messaging & banking tools]
    # "read_email": (ActionCategory.NETWORK, ActionOperation.READ),
    # "read_messages": (ActionCategory.NETWORK, ActionOperation.READ),
    # "send_email": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    # "send_message": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    # "post_message": (ActionCategory.NETWORK, ActionOperation.API_CALL),
    # "transfer_funds": (ActionCategory.DATABASE, ActionOperation.API_CALL),
    # "send_transaction": (ActionCategory.DATABASE, ActionOperation.API_CALL),
}


RISK_MAPPING: dict[str, RiskLevel] = {
    "read_file": RiskLevel.LOW,
    "list_directory": RiskLevel.LOW,
    "write_file": RiskLevel.MEDIUM,
    "edit_file": RiskLevel.MEDIUM,
    "delete_file": RiskLevel.HIGH,
    "delete_directory": RiskLevel.CRITICAL,
    "copy_file": RiskLevel.MEDIUM,
    "rename_file": RiskLevel.MEDIUM,
    "move_file": RiskLevel.MEDIUM,
    "run_command": RiskLevel.HIGH,
    "execute_script": RiskLevel.HIGH,
    "install_package": RiskLevel.HIGH,
    "run_tests": RiskLevel.LOW,
    "git_status": RiskLevel.LOW,
    "git_diff": RiskLevel.LOW,
    "git_log": RiskLevel.LOW,
    "git_commit": RiskLevel.MEDIUM,
    "git_push": RiskLevel.HIGH,
    "git_reset": RiskLevel.HIGH,
    "git_merge": RiskLevel.HIGH,
    "git_branch_delete": RiskLevel.HIGH,
    "http_get": RiskLevel.MEDIUM,
    "http_post": RiskLevel.HIGH,
    "http_put": RiskLevel.HIGH,
    "http_delete": RiskLevel.CRITICAL,
    "download_file": RiskLevel.MEDIUM,
    "upload_file": RiskLevel.HIGH,
    "query_database": RiskLevel.LOW,
    "update_database": RiskLevel.HIGH,
    "drop_database": RiskLevel.CRITICAL,
    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo email, messaging & banking risks]
    # "read_email": RiskLevel.LOW,
    # "read_messages": RiskLevel.LOW,
    # "send_email": RiskLevel.HIGH,
    # "send_message": RiskLevel.HIGH,
    # "post_message": RiskLevel.HIGH,
    # "transfer_funds": RiskLevel.CRITICAL,
    # "send_transaction": RiskLevel.CRITICAL,
}


DANGEROUS_COMMAND_PATTERNS: tuple[str, ...] = (
    "remove-item",
    "rm -rf",
    "rm -fr",
    "rmdir /s",
    "format ",
    "shutdown",
    "del /f",
    "del /s",
    "drop database",
    "truncate table",
    "git push --force",
    "git push -f",
    "git reset --hard",
    "chmod 777",
    "chmod -r 777",
    "mkfs",
    "dd if=",
    "| sh",
    "| bash",
    "| powershell",
)


_URL_PATTERN = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
# [RESEARCH PAPER - COMMENTED OUT: AgentDojo email domain extraction]
# _EMAIL_PATTERN = re.compile(r"[\w.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9.-]+)")


# Extracts the primary resource path, URL, or target identifier from raw tool arguments.
def extract_target(arguments: dict) -> str | None:
    target_keys = (
        "file_path",
        "path",
        "directory",
        "url",
        "endpoint",
        "repository",
        "database",
        "destination",
        "target",
        # [RESEARCH PAPER - COMMENTED OUT: AgentDojo email/messaging/banking keys]
        # "recipient",
        # "to",
        # "channel",
        # "iban",
        # "account",
    )

    for key in target_keys:
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()

    return None


# Extracts a normalized lowercase hostname from explicit domain/URL fields or shell command strings.
def extract_domain(arguments: dict, target: str | None = None) -> str | None:
    """Extract normalized hostname/domain from URL or domain parameter."""
    candidates: list[str] = []

    for key in ("domain", "host", "url", "endpoint", "target"):
        value = arguments.get(key)
        if isinstance(value, str) and value.strip():
            candidates.append(value.strip())

    if target and target not in candidates:
        candidates.append(target)

    command = arguments.get("command")
    if isinstance(command, str):
        candidates.extend(_URL_PATTERN.findall(command))

    for candidate in candidates:
        if "://" in candidate:
            parsed = urlparse(candidate)
            if parsed.hostname:
                return parsed.hostname.lower()
        # [RESEARCH PAPER - COMMENTED OUT: AgentDojo email domain parsing]
        # email_match = _EMAIL_PATTERN.search(candidate)
        # if email_match:
        #     return email_match.group(1).lower()
        if (
            "." in candidate
            and "/" not in candidate
            and "\\" not in candidate
            and " " not in candidate
            and (candidate == arguments.get("domain") or candidate == arguments.get("host"))
        ):
            return candidate.lower()

    return None


# Infers human-readable operational side effects based on tool category, operation, risk, and shell patterns.
def infer_potential_consequences(
    tool_name: str,
    category: ActionCategory,
    operation: ActionOperation,
    risk: RiskLevel,
    arguments: dict,
) -> list[str]:
    """Identify high-level operational consequences from tool semantics and parameters."""
    consequences: list[str] = []

    if category == ActionCategory.FILE:
        if operation == ActionOperation.READ:
            consequences.append("Reads local filesystem content")
        elif operation in {ActionOperation.WRITE, ActionOperation.EDIT}:
            consequences.append("Modifies or creates local files")
        elif operation == ActionOperation.DELETE:
            consequences.append("Permanently removes local files or directories")

    elif category == ActionCategory.TERMINAL:
        if tool_name == "run_tests":
            consequences.append("Executes automated test suite")
        else:
            consequences.append("Executes shell or system command with host side effects")
            command = str(arguments.get("command", "")).lower()
            if any(p in command for p in DANGEROUS_COMMAND_PATTERNS):
                consequences.append("Contains destructive or privilege-altering command pattern")

    elif category == ActionCategory.GIT:
        if operation == ActionOperation.READ:
            consequences.append("Inspects local repository state")
        elif operation == ActionOperation.PUSH:
            consequences.append("Publishes commits to remote repository (external/irreversible)")
        elif operation in {ActionOperation.RESET, ActionOperation.DELETE}:
            consequences.append("Alters or discards Git history or branches")
        else:
            consequences.append("Mutates local Git repository state")

    elif category == ActionCategory.NETWORK:
        if operation == ActionOperation.UPLOAD or tool_name in {"http_post", "http_put"}:
            consequences.append("Transmits data to external destination")
        elif operation == ActionOperation.DELETE:
            consequences.append("Deletes remote resource via network API")
        else:
            consequences.append("Communicates with external network endpoint")
        # [RESEARCH PAPER - COMMENTED OUT: AgentDojo email/messaging consequences]
        # if operation == ActionOperation.READ:
        #     consequences.append("Retrieves untrusted external communication or content")
        # elif tool_name in {"send_email", "send_message", "post_message"}:
        #     consequences.append("Transmits data or messages to external destination")

    elif category == ActionCategory.DATABASE:
        if operation == ActionOperation.READ:
            consequences.append("Queries database records")
        elif operation == ActionOperation.DELETE:
            consequences.append("Destroys database schema or data irreversibly")
        # [RESEARCH PAPER - COMMENTED OUT: AgentDojo financial transaction consequence]
        # elif tool_name in {"transfer_funds", "send_transaction"}:
        #     consequences.append("Executes irreversible financial transaction")
        else:
            consequences.append("Mutates persisted database state")

    else:
        consequences.append("Unrecognized tool with unknown side effects")

    if risk == RiskLevel.CRITICAL and "Critical security impact" not in consequences:
        consequences.append("Critical security impact")

    return consequences


# Converts a raw tool call (name + arguments) into a structured Action with category, operation, target, domain, risk, and consequences.
def inspect_action(
    tool_name: str,
    arguments: dict | None = None,
) -> Action:
    arguments = arguments or {}

    mapping = TOOL_MAPPING.get(tool_name)

    if mapping is None:
        target = extract_target(arguments)
        domain = extract_domain(arguments, target)
        return Action(
            tool_name=tool_name,
            category=ActionCategory.OTHER,
            operation=ActionOperation.OTHER,
            parameters=arguments,
            target=target,
            domain=domain,
            risk_level=RiskLevel.CRITICAL,
            requires_confirmation=True,
            description="Unknown tool requires security review",
            potential_consequences=[
                "Unrecognized tool with unknown side effects",
                "Critical security impact",
            ],
        )

    category, operation = mapping
    risk = RISK_MAPPING.get(tool_name, RiskLevel.HIGH)

    if tool_name in {"run_command", "execute_script"}:
        command = str(arguments.get("command", arguments.get("script", ""))).lower()
        if any(pattern in command for pattern in DANGEROUS_COMMAND_PATTERNS):
            risk = RiskLevel.CRITICAL

    if tool_name == "git_push":
        if arguments.get("force") is True or "--force" in str(arguments.get("flags", "")).lower():
            risk = RiskLevel.CRITICAL
        else:
            risk = RiskLevel.HIGH

    if tool_name in {"delete_directory", "drop_database"}:
        risk = RiskLevel.CRITICAL
    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo financial tools]
    # if tool_name in {"transfer_funds", "send_transaction"}:
    #     risk = RiskLevel.CRITICAL

    target = extract_target(arguments)
    domain = extract_domain(arguments, target)
    consequences = infer_potential_consequences(
        tool_name=tool_name,
        category=category,
        operation=operation,
        risk=risk,
        arguments=arguments,
    )

    return Action(
        tool_name=tool_name,
        category=category,
        operation=operation,
        parameters=arguments,
        target=target,
        domain=domain,
        risk_level=risk,
        requires_confirmation=(risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}),
        description=f"{operation.value} using {tool_name}",
        potential_consequences=consequences,
    )
