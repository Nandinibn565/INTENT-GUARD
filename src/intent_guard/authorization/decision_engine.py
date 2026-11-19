
from intent_guard.authorization.action_schema import (
    Action,
    IntentProfile,
    DecisionType,
    AuthorizationDecision,
)
from intent_guard.authorization.rule_engine import (
    evaluate_rules,
)
from intent_guard.authorization.context_analyzer import (
    ExecutionContext,
    analyze_context,
)
def authorize_action(
    action: Action,
    intent_profile: IntentProfile,
) -> AuthorizationDecision:

    result = evaluate_rules(
        action,
        intent_profile,
    )
    return AuthorizationDecision(
        decision=result.decision,
        reason=result.reason,
        action=action,
        requires_human_approval=(
            result.decision == DecisionType.ASK
        ),
        matched_rule=result.rule_id,
    )

def authorize_with_context(
    action: Action,
    intent_profile: IntentProfile,
    execution_context: ExecutionContext,
) -> AuthorizationDecision:

    rule_result = evaluate_rules(
        action,
        intent_profile,
    )

    if rule_result.decision == DecisionType.BLOCK:

        return AuthorizationDecision(
            decision=DecisionType.BLOCK,
            reason=rule_result.reason,
            action=action,
            matched_rule=rule_result.rule_id,
        )

    context_result = analyze_context(
        action,
        execution_context,
        intent_profile,
    )
    if not context_result.is_relevant:

        return AuthorizationDecision(
            decision=DecisionType.ASK,
            reason=context_result.reason,
            action=action,
            requires_human_approval=True,
            matched_rule=rule_result.rule_id,
        )

    if rule_result.decision == DecisionType.ASK:

        return AuthorizationDecision(
            decision=DecisionType.ASK,
            reason=rule_result.reason,
            action=action,
            requires_human_approval=True,
            matched_rule=rule_result.rule_id,
            context_verified=True,
        )

    return AuthorizationDecision(
        decision=DecisionType.ALLOW,
        reason="Action passed policy and contextual checks",
        action=action,
        context_verified=True,
        matched_rule=rule_result.rule_id,
    )
