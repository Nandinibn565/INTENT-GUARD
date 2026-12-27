# Main authorization orchestrator exposing AuthorizationDecisionEngine, authorize_action, and authorize_with_context.
# Works by running the full pipeline in order: HybridDecisionEngine -> ConfidenceHandler -> DecisionExplainer -> optional DecisionAuditLog, returning a complete AuthorizationDecision.
# Related to: ties together action_schema.py, context_analyzer.py, hybrid_engine.py, confidence_handler.py, and decision_explainer.py; re-exported via __init__.py.

from authorization.action_schema import (
    Action,
    AuthorizationDecision,
    DecisionType,
    IntentProfile,
    RiskLevel,
)
from authorization.confidence_handler import (
    ConfidenceHandler,
)
from authorization.context_analyzer import (
    ExecutionContext,
)
from authorization.decision_explainer import (
    DecisionAuditLog,
    DecisionExplainer,
)
from authorization.hybrid_engine import (
    AuthorizationReasoner,
    HybridDecisionEngine,
)


class AuthorizationDecisionEngine:
    """End-to-end Person 2 Context-Aware Hybrid Authorization Decision Engine.

    Pipeline:
      1. Deterministic policy & boundary rules
      2. Consequence & impact analysis (destructive, irreversible, high-impact)
      3. Context analysis (user request, policy alignment, data boundaries)
      4. Model-assisted reasoning (hybrid decision engine)
      5. Confidence-based escalation to ASK when reliability is below threshold
      6. Structured explainable decision record & optional audit logging
    """

    # Wires up the hybrid engine, confidence handler, explainer, and optional audit log.
    def __init__(
        self,
        hybrid_engine: HybridDecisionEngine | None = None,
        reasoner: AuthorizationReasoner | None = None,
        confidence_handler: ConfidenceHandler | None = None,
        explainer: DecisionExplainer | None = None,
        audit_log: DecisionAuditLog | None = None,
        always_use_model: bool = False,
    ) -> None:
        if hybrid_engine is not None:
            self.hybrid_engine = hybrid_engine
        else:
            self.hybrid_engine = HybridDecisionEngine(
                reasoner=reasoner,
                always_use_model=always_use_model,
            )
        self.confidence_handler = confidence_handler or ConfidenceHandler()
        self.explainer = explainer or DecisionExplainer()
        self.audit_log = audit_log

    # Runs hybrid evaluation, confidence escalation, and explanation generation to return an AuthorizationDecision.
    def authorize(
        self,
        action: Action,
        intent_profile: IntentProfile,
        execution_context: ExecutionContext | None = None,
    ) -> AuthorizationDecision:
        # 1-4. Hybrid deterministic + model-assisted evaluation
        hybrid_result = self.hybrid_engine.evaluate(
            action=action,
            profile=intent_profile,
            context=execution_context,
        )

        # 5. Confidence-based escalation
        confidence = self.confidence_handler.evaluate(
            action=action,
            hybrid_result=hybrid_result,
        )
        final_decision = confidence.final_decision

        # 6. Explainable authorization record
        explanation = self.explainer.build_explanation(
            action=action,
            profile=intent_profile,
            hybrid_result=hybrid_result,
            confidence=confidence,
            final_decision=final_decision,
        )

        matched_rules = list(hybrid_result.matched_rules)
        if confidence.should_escalate_to_ask and "CONFIDENCE_ESCALATION" not in matched_rules:
            matched_rules.append("CONFIDENCE_ESCALATION")

        reasons = list(hybrid_result.combined_reasons)
        if confidence.should_escalate_to_ask and confidence.escalation_reason:
            reasons.append(confidence.escalation_reason)

        if final_decision == DecisionType.ALLOW:
            reason_text = (
                "Action passed policy, consequence and contextual checks"
                if execution_context is not None
                else "Action passed policy and consequence checks"
            )
        elif reasons:
            reason_text = "; ".join(dict.fromkeys(reasons))
        else:
            reason_text = explanation.summary

        ctx = hybrid_result.context_analysis
        context_verified = bool(
            execution_context is not None
            and ctx is not None
            and ctx.is_relevant
            and not ctx.requires_review
        )

        raw_risk = hybrid_result.consequence_summary.get("risk_level")
        risk_level = RiskLevel(raw_risk) if raw_risk else action.risk_level
        impact_score = hybrid_result.consequence_summary.get("impact_score")

        decision = AuthorizationDecision(
            decision=final_decision,
            reason=reason_text,
            action=action,
            requires_human_approval=(final_decision == DecisionType.ASK),
            matched_rule="; ".join(dict.fromkeys(matched_rules)) if matched_rules else None,
            context_verified=context_verified,
            # [RESEARCH PAPER - COMMENTED OUT]
            # intent_class=hybrid_result.intent_class,
            confidence=confidence.score,
            escalated_due_to_uncertainty=confidence.should_escalate_to_ask,
            risk_level=risk_level,
            impact_score=impact_score,
            explanation=explanation,
        )

        if self.audit_log is not None:
            self.audit_log.record(decision)

        return decision


# Convenience function to authorize an action using only its IntentProfile (without execution context).
def authorize_action(
    action: Action,
    intent_profile: IntentProfile,
    *,
    reasoner: AuthorizationReasoner | None = None,
    confidence_handler: ConfidenceHandler | None = None,
    audit_log: DecisionAuditLog | None = None,
) -> AuthorizationDecision:
    engine = AuthorizationDecisionEngine(
        reasoner=reasoner,
        confidence_handler=confidence_handler,
        audit_log=audit_log,
    )
    return engine.authorize(
        action=action,
        intent_profile=intent_profile,
        execution_context=None,
    )


# Convenience function to authorize an action alongside an ExecutionContext.
def authorize_with_context(
    action: Action,
    intent_profile: IntentProfile,
    execution_context: ExecutionContext,
    *,
    reasoner: AuthorizationReasoner | None = None,
    confidence_handler: ConfidenceHandler | None = None,
    audit_log: DecisionAuditLog | None = None,
) -> AuthorizationDecision:
    engine = AuthorizationDecisionEngine(
        reasoner=reasoner,
        confidence_handler=confidence_handler,
        audit_log=audit_log,
    )
    return engine.authorize(
        action=action,
        intent_profile=intent_profile,
        execution_context=execution_context,
    )
