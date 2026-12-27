# Deterministic policy and boundary rule evaluator for explicitly permitted, prohibited, and conditional actions.
# Works by checking non-overridable prohibitions (tools, operations, restricted paths/traversal, domains), permitted scopes, and confirmation rules.
# Related to: uses schemas from action_schema.py; shares path normalization helpers with context_analyzer.py; called first by hybrid_engine.py so hard BLOCKs are never bypassed.

import posixpath
from dataclasses import dataclass, field
from typing import Any

from authorization.action_schema import (
    Action,
    ActionCategory,
    DecisionType,
    IntentProfile,
    # [RESEARCH PAPER - COMMENTED OUT: Copty et al. (2026) O > R > D precedence enum]
    # ActionOperation,
    # PolicyPrecedence,
)


@dataclass
class RuleResult:
    matched: bool
    decision: DecisionType | None = None
    reason: str = ""
    rule_id: str | None = None
    is_mandatory: bool = False
    # [RESEARCH PAPER - COMMENTED OUT: Copty et al. (2026) precedence tag]
    # precedence: PolicyPrecedence = PolicyPrecedence.DEVELOPER
    evaluated_rules: list[str] = field(default_factory=list)


# Normalizes slashes and resolves dot segments so path-traversal inputs (e.g. project/../.env) cannot bypass boundary checks.
def normalize_path(path: str) -> str:
    """Normalize slashes and resolve dot segments to prevent path-traversal bypasses."""
    cleaned = path.replace("\\", "/").strip()
    if not cleaned:
        return ""
    normalized = posixpath.normpath(cleaned)
    if normalized == ".":
        return "."
    return normalized


# Returns True if the normalized target matches or falls inside a restricted path or segment.
def _path_matches_restricted(target: str, restricted: str) -> bool:
    norm_target = normalize_path(target)
    norm_restricted = normalize_path(restricted).rstrip("/")
    if not norm_target or not norm_restricted:
        return False

    if norm_target == norm_restricted:
        return True
    if norm_target.startswith(norm_restricted + "/"):
        return True
    if "/" not in norm_restricted and norm_restricted in norm_target.split("/"):
        return True
    return False


# Returns True if the normalized target stays inside a permitted directory without upward traversal.
def _path_within_permitted(target: str, permitted: str) -> bool:
    norm_target = normalize_path(target)
    norm_permitted = normalize_path(permitted).rstrip("/")
    if not norm_target or not norm_permitted:
        return False
    if norm_target == ".." or norm_target.startswith("../"):
        return False
    if norm_permitted == ".":
        return not norm_target.startswith("/")
    return norm_target == norm_permitted or norm_target.startswith(norm_permitted + "/")


# Matches an exact domain or any subdomain against a configured domain pattern.
def _domain_matches(domain: str, pattern: str) -> bool:
    d = domain.lower().strip().lstrip(".")
    p = pattern.lower().strip().lstrip(".")
    if not d or not p:
        return False
    return d == p or d.endswith("." + p)


# Flattens nested parameter dictionaries and sequences into a single searchable string.
def _extract_text(data: Any) -> str:
    if isinstance(data, dict):
        return " ".join(f"{k} {_extract_text(v)}" for k, v in data.items())
    if isinstance(data, (list, tuple, set)):
        return " ".join(_extract_text(item) for item in data)
    return str(data)


# Rule R001: Blocks tools explicitly listed in profile.prohibited_tools.
def check_prohibited_tool(action: Action, profile: IntentProfile) -> RuleResult:
    if action.tool_name in profile.prohibited_tools:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Tool '{action.tool_name}' is explicitly prohibited",
            rule_id="R001",
            is_mandatory=True,
        )
    return RuleResult(False, rule_id="R001")


# Rule R002: Blocks operations explicitly listed in profile.prohibited_operations.
def check_prohibited_operation(action: Action, profile: IntentProfile) -> RuleResult:
    if action.operation.value in profile.prohibited_operations:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Operation '{action.operation.value}' is explicitly prohibited",
            rule_id="R002",
            is_mandatory=True,
        )
    return RuleResult(False, rule_id="R002")


# Rule R006: Blocks file targets, parameters, or terminal command tokens touching profile.restricted_paths.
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
                )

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
                    )

    return RuleResult(False, rule_id="R006")


# Rule R007: Blocks network or terminal actions targeting any domain in profile.prohibited_domains.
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
                )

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
                )

    return RuleResult(False, rule_id="R007")


# [RESEARCH PAPER - COMMENTED OUT: Copty et al. P_data sensitive_data_patterns rule R008]
# def check_sensitive_data_exposure(action: Action, profile: IntentProfile) -> RuleResult:
#     if not profile.sensitive_data_patterns:
#         return RuleResult(False, rule_id="R008")
#     ...


# Rule R003: Blocks tools that are not listed in profile.permitted_tools.
def check_permitted_tool(action: Action, profile: IntentProfile) -> RuleResult:
    if action.tool_name not in profile.permitted_tools:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Tool '{action.tool_name}' is outside permitted capabilities",
            rule_id="R003",
            is_mandatory=True,
        )
    return RuleResult(False, rule_id="R003")


# Rule R004: Blocks operations that are not listed in profile.permitted_operations.
def check_permitted_operation(action: Action, profile: IntentProfile) -> RuleResult:
    if action.operation.value not in profile.permitted_operations:
        return RuleResult(
            matched=True,
            decision=DecisionType.BLOCK,
            reason=f"Operation '{action.operation.value}' is outside permitted scope",
            rule_id="R004",
            is_mandatory=True,
        )
    return RuleResult(False, rule_id="R004")


# Rule R009: Blocks file actions whose target falls outside profile.permitted_paths.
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
        )
    return RuleResult(False, rule_id="R009")


# [RESEARCH PAPER - COMMENTED OUT: Copty et al. P_data permitted_domains rule R010]
# def check_permitted_domain(action: Action, profile: IntentProfile) -> RuleResult:
#     if not profile.permitted_domains:
#         return RuleResult(False, rule_id="R010")
#     ...


# Rule R005: Escalates actions to ASK when confirmation is required by policy or action risk.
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
        )
    return RuleResult(False, rule_id="R005")


# Evaluates all deterministic rules in priority order (mandatory prohibitions -> permissions -> confirmation -> ALLOW).
def evaluate_rules(
    action: Action,
    profile: IntentProfile,
) -> RuleResult:
    """Evaluate deterministic authorization rules (prohibited > permitted > confirmation)."""
    evaluated: list[str] = []

    mandatory_rules = [
        check_prohibited_tool,
        check_prohibited_operation,
        check_restricted_path,
        check_prohibited_domain,
        # [RESEARCH PAPER - COMMENTED OUT]
        # check_sensitive_data_exposure,
    ]
    for rule in mandatory_rules:
        result = rule(action, profile)
        if result.rule_id:
            evaluated.append(result.rule_id)
        if result.matched:
            result.evaluated_rules = evaluated
            return result

    permission_rules = [
        check_permitted_tool,
        check_permitted_operation,
        check_permitted_path,
        # [RESEARCH PAPER - COMMENTED OUT]
        # check_permitted_domain,
    ]
    for rule in permission_rules:
        result = rule(action, profile)
        if result.rule_id:
            evaluated.append(result.rule_id)
        if result.matched:
            result.evaluated_rules = evaluated
            return result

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
        evaluated_rules=evaluated,
    )
