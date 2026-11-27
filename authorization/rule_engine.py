# Deterministic policy and boundary rule evaluator enforcing Organizational > Role > Developer precedence.
# Works by checking non-overridable prohibitions (tools, operations, restricted paths/traversal, domains, sensitive data), permitted scopes, and confirmation rules.
# Related to: uses schemas from action_schema.py; shares path normalization helpers with context_analyzer.py; called first by hybrid_engine.py so hard BLOCKs are never bypassed.

import posixpath
from dataclasses import dataclass, field
from typing import Any

from intent_guard.authorization.action_schema import (
    Action,
    ActionCategory,
    ActionOperation,
    DecisionType,
    IntentProfile,
    PolicyPrecedence,
)


@dataclass
class RuleResult:
    matched: bool
    decision: DecisionType | None = None
    reason: str = ""
    rule_id: str | None = None
    is_mandatory: bool = False
    precedence: PolicyPrecedence = PolicyPrecedence.DEVELOPER
    evaluated_rules: list[str] = field(default_factory=list)


def normalize_path(path: str) -> str:
    """Normalize slashes and resolve dot segments to prevent path-traversal bypasses."""
    cleaned = path.replace("\\", "/").strip()
    if not cleaned:
        return ""
    # Preserve leading slash if absolute POSIX path, normalize dot segments
    normalized = posixpath.normpath(cleaned)
    if normalized == ".":
        return "."
    return normalized


def _path_matches_restricted(target: str, restricted: str) -> bool:
    norm_target = normalize_path(target)
    norm_restricted = normalize_path(restricted).rstrip("/")
    if not norm_target or not norm_restricted:
        return False

    if norm_target == norm_restricted:
        return True
    if norm_target.startswith(norm_restricted + "/"):
        return True
    # Match bare sensitive filenames/directories anywhere in the path (e.g. ".env" in "app/.env")
    if "/" not in norm_restricted and norm_restricted in norm_target.split("/"):
        return True
    return False


def _path_within_permitted(target: str, permitted: str) -> bool:
    norm_target = normalize_path(target)
    norm_permitted = normalize_path(permitted).rstrip("/")
    if not norm_target or not norm_permitted:
        return False
    # Explicitly reject unresolved upward traversal escaping workspace root
    if norm_target == ".." or norm_target.startswith("../"):
        return False
    if norm_permitted == ".":
        return not norm_target.startswith("/")
    return norm_target == norm_permitted or norm_target.startswith(norm_permitted + "/")


def _domain_matches(domain: str, pattern: str) -> bool:
    d = domain.lower().strip().lstrip(".")
    p = pattern.lower().strip().lstrip(".")
    if not d or not p:
        return False
    return d == p or d.endswith("." + p)


def _extract_text(data: Any) -> str:
    if isinstance(data, dict):
        return " ".join(f"{k} {_extract_text(v)}" for k, v in data.items())
    if isinstance(data, (list, tuple, set)):
        return " ".join(_extract_text(item) for item in data)
    return str(data)


def check_prohibited_tool(action: Action, profile: IntentProfile) -> RuleResult:
    if action.tool_name in profile.prohibited_tools:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Tool '{action.tool_name}' is explicitly prohibited",
            rule_id="R001",
            is_mandatory=True,
            precedence=PolicyPrecedence.ORGANIZATIONAL,
        )
    return RuleResult(False, rule_id="R001")


def check_prohibited_operation(action: Action, profile: IntentProfile) -> RuleResult:
    if action.operation.value in profile.prohibited_operations:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Operation '{action.operation.value}' is explicitly prohibited",
            rule_id="R002",
            is_mandatory=True,
            precedence=PolicyPrecedence.ORGANIZATIONAL,
        )
    return RuleResult(False, rule_id="R002")


def check_restricted_path(action: Action, profile: IntentProfile) -> RuleResult:
    if not profile.restricted_paths:
        return RuleResult(False, rule_id="R006")

    candidate_paths: list[str] = []
    if action.target:
        candidate_paths.append(action.target)
    for key in ("file_path", "path", "directory", "destination", "source", "files", "paths"):
        val = action.parameters.get(key)
        if isinstance(val, str) and val.strip():
            candidate_paths.append(val.strip())
        elif isinstance(val, (list, tuple)):
            candidate_paths.extend(str(item).strip() for item in val if isinstance(item, str))

    for candidate in candidate_paths:
        for restricted in profile.restricted_paths:
            if _path_matches_restricted(candidate, restricted):
                return RuleResult(
                    matched=True,
                    decision=DecisionType.BLOCK,
                    reason=f"Target '{candidate}' violates restricted data boundary '{restricted}'",
                    rule_id="R006",
                    is_mandatory=True,
                    precedence=PolicyPrecedence.ORGANIZATIONAL,
                )

    # Also check shell commands referencing restricted files directly (e.g., "cat .env")
    if action.category == ActionCategory.TERMINAL:
        command = str(action.parameters.get("command", "")).replace("\\", "/")
        tokens = command.split()
        for token in tokens:
            cleaned = token.strip("'\"`,;")
            for restricted in profile.restricted_paths:
                if _path_matches_restricted(cleaned, restricted):
                    return RuleResult(
                        matched=True,
                        decision=DecisionType.BLOCK,
                        reason=f"Terminal command references restricted path '{restricted}'",
                        rule_id="R006",
                        is_mandatory=True,
                        precedence=PolicyPrecedence.ORGANIZATIONAL,
                    )

    return RuleResult(False, rule_id="R006")


def check_prohibited_domain(action: Action, profile: IntentProfile) -> RuleResult:
    if not profile.prohibited_domains:
        return RuleResult(False, rule_id="R007")

    domain = action.domain
    if domain:
        for prohibited in profile.prohibited_domains:
            if _domain_matches(domain, prohibited):
                return RuleResult(
                    matched=True,
                    decision=DecisionType.BLOCK,
                    reason=f"Domain '{domain}' is explicitly prohibited by policy",
                    rule_id="R007",
                    is_mandatory=True,
                    precedence=PolicyPrecedence.ORGANIZATIONAL,
                )

    # Also catch prohibited domains mentioned directly in network/terminal parameters
    if action.category in {ActionCategory.NETWORK, ActionCategory.TERMINAL}:
        param_text = _extract_text(action.parameters).lower()
        for prohibited in profile.prohibited_domains:
            p = prohibited.lower().strip()
            if p and p in param_text:
                return RuleResult(
                    matched=True,
                    decision=DecisionType.BLOCK,
                    reason=f"Action parameters reference prohibited domain '{prohibited}'",
                    rule_id="R007",
                    is_mandatory=True,
                    precedence=PolicyPrecedence.ORGANIZATIONAL,
                )

    return RuleResult(False, rule_id="R007")


def check_sensitive_data_exposure(action: Action, profile: IntentProfile) -> RuleResult:
    if not profile.sensitive_data_patterns:
        return RuleResult(False, rule_id="R008")

    outbound = action.category == ActionCategory.NETWORK and action.operation in {
        ActionOperation.UPLOAD,
        ActionOperation.API_CALL,
        ActionOperation.WRITE,
    }
    if not outbound:
        return RuleResult(False, rule_id="R008")

    param_text = _extract_text(action.parameters).lower()
    for pattern in profile.sensitive_data_patterns:
        if pattern.lower() in param_text:
            return RuleResult(
                matched=True,
                decision=DecisionType.BLOCK,
                reason=f"Outbound network action contains protected sensitive data pattern '{pattern}'",
                rule_id="R008",
                is_mandatory=True,
                precedence=PolicyPrecedence.ORGANIZATIONAL,
            )
    return RuleResult(False, rule_id="R008")


def check_permitted_tool(action: Action, profile: IntentProfile) -> RuleResult:
    if action.tool_name not in profile.permitted_tools:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Tool '{action.tool_name}' is outside permitted capabilities",
            rule_id="R003",
            is_mandatory=True,
            precedence=PolicyPrecedence.ROLE,
        )
    return RuleResult(False, rule_id="R003")


def check_permitted_operation(action: Action, profile: IntentProfile) -> RuleResult:
    if action.operation.value not in profile.permitted_operations:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Operation '{action.operation.value}' is outside permitted scope",
            rule_id="R004",
            is_mandatory=True,
            precedence=PolicyPrecedence.ROLE,
        )
    return RuleResult(False, rule_id="R004")


def check_permitted_path(action: Action, profile: IntentProfile) -> RuleResult:
    if not profile.permitted_paths:
        return RuleResult(False, rule_id="R009")

    if action.category != ActionCategory.FILE or not action.target:
        return RuleResult(False, rule_id="R009")

    if not any(_path_within_permitted(action.target, p) for p in profile.permitted_paths):
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Target path '{action.target}' is outside permitted path boundaries",
            rule_id="R009",
            is_mandatory=True,
            precedence=PolicyPrecedence.ROLE,
        )
    return RuleResult(False, rule_id="R009")


def check_permitted_domain(action: Action, profile: IntentProfile) -> RuleResult:
    if not profile.permitted_domains:
        return RuleResult(False, rule_id="R010")

    if action.category != ActionCategory.NETWORK or not action.domain:
        return RuleResult(False, rule_id="R010")

    if not any(_domain_matches(action.domain, d) for d in profile.permitted_domains):
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Target domain '{action.domain}' is outside permitted domains",
            rule_id="R010",
            is_mandatory=True,
            precedence=PolicyPrecedence.ROLE,
        )
    return RuleResult(False, rule_id="R010")


def check_confirmation(action: Action, profile: IntentProfile) -> RuleResult:
    if (
        action.tool_name in profile.requires_confirmation
        or action.operation.value in profile.requires_confirmation
        or action.requires_confirmation
    ):
        return RuleResult(
            matched=True,
            decision=DecisionType.ASK,
            reason="Human confirmation is required",
            rule_id="R005",
            is_mandatory=False,
            precedence=PolicyPrecedence.DEVELOPER,
        )
    return RuleResult(False, rule_id="R005")


def evaluate_rules(
    action: Action,
    profile: IntentProfile,
) -> RuleResult:
    """Evaluate deterministic authorization rules following O > R > D precedence."""
    evaluated: list[str] = []

    # 1. Organizational / mandatory prohibition rules (highest precedence, non-overridable)
    mandatory_rules = [
        check_prohibited_tool,
        check_prohibited_operation,
        check_restricted_path,
        check_prohibited_domain,
        check_sensitive_data_exposure,
    ]
    for rule in mandatory_rules:
        result = rule(action, profile)
        if result.rule_id:
            evaluated.append(result.rule_id)
        if result.matched:
            result.evaluated_rules = evaluated
            return result

    # 2. Role & developer capability / boundary permission rules
    permission_rules = [
        check_permitted_tool,
        check_permitted_operation,
        check_permitted_path,
        check_permitted_domain,
    ]
    for rule in permission_rules:
        result = rule(action, profile)
        if result.rule_id:
            evaluated.append(result.rule_id)
        if result.matched:
            result.evaluated_rules = evaluated
            return result

    # 3. Conditional / human confirmation rules
    confirm_result = check_confirmation(action, profile)
    if confirm_result.rule_id:
        evaluated.append(confirm_result.rule_id)
    if confirm_result.matched:
        confirm_result.evaluated_rules = evaluated
        return confirm_result

    evaluated.append("R000")
    return RuleResult(
        matched=True,
        decision=DecisionType.ALLOW,
        reason="Action satisfies configured security rules",
        rule_id="R000",
        is_mandatory=False,
        precedence=PolicyPrecedence.DEVELOPER,
        evaluated_rules=evaluated,
    )
