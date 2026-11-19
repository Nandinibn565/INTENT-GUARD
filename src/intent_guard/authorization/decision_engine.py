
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

from intent_guard.authorization.consequence_analyzer import (
    analyze_consequences,
)


def authorize_action(
    action: Action,
    intent_profile: IntentProfile,
) -> AuthorizationDecision:

    # STEP 1: Evaluate security rules

    rule_result = evaluate_rules(
        action,
        intent_profile,
    )

    # A mandatory BLOCK must never be overridden.

    if rule_result.decision == DecisionType.BLOCK:

        return AuthorizationDecision(
            decision=DecisionType.BLOCK,
            reason=rule_result.reason,
            action=action,
            matched_rule=rule_result.rule_id,
        )

    # STEP 2: Analyze potential consequences

    assessment = analyze_consequences(action)

    # STEP 3: Collect authorization requirements

    reasons = []
    matched_rules = []

    if rule_result.decision == DecisionType.ASK:

        reasons.append(rule_result.reason)

        if rule_result.rule_id:
            matched_rules.append(rule_result.rule_id)

    if assessment.requires_confirmation:

        reasons.extend(assessment.findings)

        matched_rules.append(
            "CONSEQUENCE_ANALYSIS"
        )

    # STEP 4: Determine final decision

    if reasons:

        return AuthorizationDecision(
            decision=DecisionType.ASK,
            reason="; ".join(reasons),
            action=action,
            requires_human_approval=True,
            matched_rule="; ".join(matched_rules),
        )

    # STEP 5: Allow only if all checks pass

    return AuthorizationDecision(
        decision=DecisionType.ALLOW,
        reason="Action passed policy and consequence checks",
        action=action,
        requires_human_approval=False,
        matched_rule=rule_result.rule_id,
    )


def authorize_with_context(
    action: Action,
    intent_profile: IntentProfile,
    execution_context: ExecutionContext,
) -> AuthorizationDecision:

    # STEP 1: Evaluate security rules

    rule_result = evaluate_rules(
        action,
        intent_profile,
    )

    # Mandatory prohibitions have highest priority.

    if rule_result.decision == DecisionType.BLOCK:

        return AuthorizationDecision(
            decision=DecisionType.BLOCK,
            reason=rule_result.reason,
            action=action,
            matched_rule=rule_result.rule_id,
        )

    # STEP 2: Analyze potential consequences

    assessment = analyze_consequences(action)

    # STEP 3: Analyze execution context

    context_result = analyze_context(
        action,
        execution_context,
        intent_profile,
    )

    # STEP 4: Collect all reasons requiring human review

    reasons = []
    matched_rules = []

    if rule_result.decision == DecisionType.ASK:

        reasons.append(rule_result.reason)

        if rule_result.rule_id:
            matched_rules.append(rule_result.rule_id)

    if assessment.requires_confirmation:

        reasons.extend(assessment.findings)

        matched_rules.append(
            "CONSEQUENCE_ANALYSIS"
        )

    if not context_result.is_relevant:

        reasons.append(context_result.reason)

        matched_rules.append(
            "CONTEXT_ANALYSIS"
        )

    if context_result.requires_review:

        matched_rules.append(
            "CONTEXT_REVIEW_REQUIRED"
        )

        if context_result.reason not in reasons:
            reasons.append(context_result.reason)

    # STEP 5: Request approval if any check requires it.

    if reasons:

        return AuthorizationDecision(
            decision=DecisionType.ASK,
            reason="; ".join(reasons),
            action=action,
            requires_human_approval=True,
            matched_rule="; ".join(dict.fromkeys(matched_rules)),
            context_verified=(
                context_result.is_relevant
                and not context_result.requires_review
            ),
        )

    # STEP 6: Allow only when all checks pass.

    return AuthorizationDecision(
        decision=DecisionType.ALLOW,
        reason=(
            "Action passed policy, consequence "
            "and contextual checks"
        ),
        action=action,
        requires_human_approval=False,
        matched_rule=rule_result.rule_id,
        context_verified=True,
    )
