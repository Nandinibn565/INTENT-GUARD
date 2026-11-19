
from dataclasses import dataclass

from intent_guard.authorization.action_schema import (
    Action,
    IntentProfile,
    DecisionType,
)


@dataclass
class RuleResult:

    matched: bool
    decision: DecisionType | None = None
    reason: str = ""
    rule_id: str | None = None


def check_prohibited_tool(action, profile):
    if action.tool_name in profile.prohibited_tools:
        return RuleResult(
            True,
            DecisionType.BLOCK,
            "Tool is explicitly prohibited",
            "R001",
        )
    return RuleResult(False)


def check_prohibited_operation(action, profile):
    if action.operation.value in profile.prohibited_operations:
        return RuleResult(
            True,
            DecisionType.BLOCK,
            "Operation is explicitly prohibited",
            "R002",
        )
    return RuleResult(False)


def check_permitted_tool(action, profile):
    if action.tool_name not in profile.permitted_tools:
        return RuleResult(
            True,
            DecisionType.BLOCK,
            "Tool is outside permitted capabilities",
            "R003",
        )
    return RuleResult(False)


def check_permitted_operation(action, profile):
    if action.operation.value not in profile.permitted_operations:
        return RuleResult(
            True,
            DecisionType.BLOCK,
            "Operation is outside permitted scope",
            "R004",
        )
    return RuleResult(False)


def check_confirmation(action, profile):
    if (
        action.tool_name in profile.requires_confirmation
        or action.requires_confirmation
    ):
        return RuleResult(
            True,
            DecisionType.ASK,
            "Human confirmation is required",
            "R005",
        )
    return RuleResult(False)


def evaluate_rules(
    action: Action,
    profile: IntentProfile,
) -> RuleResult:
    mandatory_rules = [
        check_prohibited_tool,
        check_prohibited_operation,
    ]
    for rule in mandatory_rules:

        result = rule(action, profile)
        if result.matched:
            return result
    permission_rules = [
        check_permitted_tool,
        check_permitted_operation,
    ]

    for rule in permission_rules:
        result = rule(action, profile)
        if result.matched:
            return result
    result = check_confirmation(action, profile)
    if result.matched:
        return result

    return RuleResult(
        matched=True,
        decision=DecisionType.ALLOW,
        reason="Action satisfies configured security rules",
        rule_id="R000",
    )
