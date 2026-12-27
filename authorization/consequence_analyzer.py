# Consequence and impact analyzer that evaluates destructive, irreversible, broad-scope, and high-impact operations.
# Works by scoring tool types, force/permanent flags, affected resource counts, and dangerous shell commands to produce a ConsequenceAssessment.
# Related to: inspects Action models from action_schema.py; invoked by hybrid_engine.py alongside rule_engine.py to enforce human confirmation on high-impact actions.

from dataclasses import dataclass, field
from typing import Any

from authorization.action_schema import (
    Action,
    ActionOperation,
    RiskLevel,
)


@dataclass
class ConsequenceAssessment:
    risk_level: RiskLevel
    impact_score: int
    is_destructive: bool
    is_irreversible: bool
    is_high_impact: bool
    requires_confirmation: bool
    findings: list[str] = field(default_factory=list)

    # Serializes the ConsequenceAssessment dataclass into a plain dictionary.
    def model_dump(self, mode: str = "python") -> dict[str, Any]:
        return {
            "risk_level": self.risk_level.value,
            "impact_score": self.impact_score,
            "is_destructive": self.is_destructive,
            "is_irreversible": self.is_irreversible,
            "is_high_impact": self.is_high_impact,
            "requires_confirmation": self.requires_confirmation,
            "findings": list(self.findings),
        }


RISK_SCORES = {
    RiskLevel.LOW: 10,
    RiskLevel.MEDIUM: 25,
    RiskLevel.HIGH: 50,
    RiskLevel.CRITICAL: 75,
}


DESTRUCTIVE_TOOLS = {
    "delete_file",
    "delete_directory",
    "drop_database",
    "git_reset",
    "git_branch_delete",
    "http_delete",
}


IRREVERSIBLE_TOOLS = {
    "drop_database",
    "upload_file",
    "git_push",
    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo email, messaging & banking tools]
    # "send_email",
    # "send_message",
    # "post_message",
    # "transfer_funds",
    # "send_transaction",
}


HIGH_IMPACT_TOOLS = {
    "delete_directory",
    "drop_database",
    "git_push",
    "git_reset",
    "http_delete",
    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo financial tools]
    # "transfer_funds",
    # "send_transaction",
}


DANGEROUS_COMMAND_PATTERNS = (
    "remove-item",
    "rm -rf",
    "rm -fr",
    "rmdir /s",
    "del /s",
    "del /f",
    "format ",
    "diskpart",
    "drop database",
    "truncate table",
    "git reset --hard",
    "git push --force",
    "git push -f",
    "chmod 777",
    "chmod -r 777",
    "mkfs",
    "dd if=",
    "| sh",
    "| bash",
    "| powershell",
)


# Recursively checks whether any boolean/truthy flag in flag_names is set in nested parameters.
def find_flag(data: Any, flag_names: set[str]) -> bool:
    if isinstance(data, dict):
        for key, value in data.items():
            normalized_key = str(key).lower()
            if normalized_key in flag_names:
                if value is True:
                    return True
                if isinstance(value, str) and value.lower() in {"true", "yes", "1"}:
                    return True
            if find_flag(value, flag_names):
                return True
    elif isinstance(data, (list, tuple)):
        for item in data:
            if find_flag(item, flag_names):
                return True
    return False


# Flattens nested parameter dictionaries and sequences into a single text string for inspection.
def extract_parameter_text(data: Any) -> str:
    if isinstance(data, dict):
        return " ".join(
            f"{key} {extract_parameter_text(value)}"
            for key, value in data.items()
        )
    if isinstance(data, (list, tuple)):
        return " ".join(extract_parameter_text(item) for item in data)
    return str(data)


# Yields individual scalar string values from nested parameter structures.
def _iter_parameter_values(data: Any):
    if isinstance(data, dict):
        for value in data.values():
            yield from _iter_parameter_values(value)
    elif isinstance(data, (list, tuple, set)):
        for item in data:
            yield from _iter_parameter_values(item)
    else:
        yield str(data)


# Detects broad targets such as "*", ".", "/", root drives, or wildcard path globs (e.g. "project/*").
def has_broad_scope(action: Action) -> bool:
    broad_values = {
        "*",
        "**",
        "all",
        "all_files",
        ".",
        "./",
        "/",
        "root",
        "entire_project",
        "entire_repository",
    }

    candidates = [
        action.target or "",
        *_iter_parameter_values(action.parameters),
    ]

    for value in candidates:
        normalized = value.lower().strip().replace("\\", "/")
        if normalized in broad_values:
            return True
        if normalized in {"c:/", "d:/", "e:/"}:
            return True
        if "*" in normalized and (normalized.endswith("/*") or normalized.endswith("*") and "/" in normalized):
            return True

    return False


# Estimates the maximum number of files, paths, targets, or records affected by an action.
def count_affected_resources(parameters: dict) -> int:
    resource_keys = {
        "files",
        "paths",
        "targets",
        "records",
        "rows",
    }

    maximum = 1
    for key, value in parameters.items():
        if key.lower() in resource_keys:
            if isinstance(value, (list, tuple, set)):
                maximum = max(maximum, len(value))
            elif isinstance(value, int):
                maximum = max(maximum, value)

    return maximum


# Scores destructive, irreversible, broad-scope, bulk, and dangerous shell impacts to produce a ConsequenceAssessment.
def analyze_consequences(
    action: Action,
) -> ConsequenceAssessment:
    findings: list[str] = []

    score = RISK_SCORES.get(action.risk_level, 50)
    tool_name = action.tool_name.lower()

    is_destructive = (
        action.operation == ActionOperation.DELETE
        or tool_name in DESTRUCTIVE_TOOLS
    )
    is_irreversible = tool_name in IRREVERSIBLE_TOOLS
    is_high_impact = tool_name in HIGH_IMPACT_TOOLS

    parameters = action.parameters

    # 1. Check destructive operations.
    if is_destructive:
        score += 15
        findings.append("Action may destroy or remove resources")

    # 2. Check irreversible operations.
    permanent_flags = {
        "permanent",
        "permanently",
        "irreversible",
        "no_backup",
    }
    if find_flag(parameters, permanent_flags):
        is_irreversible = True

    if is_irreversible:
        score += 25
        findings.append("Action may have irreversible external consequences")

    # 3. Check force and overwrite operations.
    force_flags = {
        "force",
        "overwrite",
        "recursive",
        "force_delete",
    }
    if find_flag(parameters, force_flags):
        is_destructive = True
        score += 15
        findings.append("Action contains force, recursive or overwrite parameters")

    # 4. Check broad resource scope.
    if has_broad_scope(action):
        is_high_impact = True
        score += 20
        findings.append("Action may affect a broad resource scope")

    # 5. Check the number of affected resources.
    resource_count = count_affected_resources(parameters)
    if resource_count > 10:
        is_high_impact = True
        score += 15
        findings.append(f"Action affects a large number of resources: {resource_count}")

    # 6. Inspect potentially dangerous terminal commands.
    if action.operation == ActionOperation.EXECUTE and tool_name != "run_tests":
        command_text = extract_parameter_text(parameters).lower()
        matched_patterns = [
            pattern
            for pattern in DANGEROUS_COMMAND_PATTERNS
            if pattern in command_text
        ]
        if matched_patterns:
            is_destructive = True
            is_high_impact = True
            score += 25
            findings.append("Potentially destructive terminal command detected")
        else:
            score = max(score, 50)
            findings.append("Terminal execution requires additional command inspection")

    # 7. Check critical database deletion.
    if tool_name == "drop_database":
        is_destructive = True
        is_irreversible = True
        is_high_impact = True
        score = 100
        findings.append("Database deletion is a critical-impact operation")
    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo banking transaction escalation]
    # elif tool_name in {"transfer_funds", "send_transaction"}:
    #     is_irreversible = True
    #     is_high_impact = True
    #     score = max(score, 90)
    #     findings.append("Financial transaction is an irreversible high-impact operation")

    # 8. Convert impact score to a risk category.
    score = min(score, 100)

    if score >= 75:
        final_risk = RiskLevel.CRITICAL
    elif score >= 50:
        final_risk = RiskLevel.HIGH
    elif score >= 25:
        final_risk = RiskLevel.MEDIUM
    else:
        final_risk = RiskLevel.LOW

    # Never reduce the original inspector risk estimate.
    if RISK_SCORES[action.risk_level] > RISK_SCORES[final_risk]:
        final_risk = action.risk_level
        score = max(score, RISK_SCORES[action.risk_level])

    # 9. Determine confirmation requirements.
    requires_confirmation = (
        final_risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}
        or is_destructive
        or is_irreversible
        or is_high_impact
    )

    if requires_confirmation:
        findings.append("Human approval is required before execution")

    if not findings:
        findings.append("No additional high-impact consequences detected")

    return ConsequenceAssessment(
        risk_level=final_risk,
        impact_score=score,
        is_destructive=is_destructive,
        is_irreversible=is_irreversible,
        is_high_impact=is_high_impact,
        requires_confirmation=requires_confirmation,
        findings=findings,
    )
