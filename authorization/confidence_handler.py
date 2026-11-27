# Confidence-based escalation module that converts unreliable ALLOW or model-only BLOCK decisions into ASK.
# Works by aggregating rule, consequence, context, and model confidence scores with penalties for disagreement, fallbacks, or missing context while keeping mandatory deterministic BLOCKs at 1.0.
# Related to: evaluates HybridDecisionResult from hybrid_engine.py using Action/DecisionType from action_schema.py; called by decision_engine.py and recorded by decision_explainer.py.

from pydantic import BaseModel, Field

from intent_guard.authorization.action_schema import (
    Action,
    ActionCategory,
    DecisionType,
    IntentClass,
)
from intent_guard.authorization.context_analyzer import TARGETLESS_ALLOWED_TOOLS
from intent_guard.authorization.hybrid_engine import HybridDecisionResult


class ConfidenceThresholds(BaseModel):
    """Configurable thresholds governing confidence-based escalation to ASK."""

    allow_min_confidence: float = Field(default=0.80, ge=0.0, le=1.0)
    model_block_min_confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    disagreement_penalty: float = Field(default=0.20, ge=0.0, le=1.0)
    fallback_confidence_cap: float = Field(default=0.55, ge=0.0, le=1.0)


class ConfidenceAssessment(BaseModel):
    """Result of evaluating authorization decision reliability and escalation."""

    score: float = Field(ge=0.0, le=1.0)
    level: str  # "high", "medium", "low"
    is_reliable: bool
    should_escalate_to_ask: bool
    original_decision: DecisionType
    final_decision: DecisionType
    uncertainty_factors: list[str] = Field(default_factory=list)
    component_scores: dict[str, float] = Field(default_factory=dict)
    escalation_reason: str | None = None


def _confidence_level(score: float) -> str:
    if score >= 0.80:
        return "high"
    if score >= 0.55:
        return "medium"
    return "low"


class ConfidenceHandler:
    """Evaluates decision reliability and escalates uncertain decisions to ASK.

    Ensures fail-safe behavior:
    - Mandatory deterministic policy BLOCK decisions are always reliable (score = 1.0)
      and are NEVER downgraded.
    - Low-confidence ALLOW decisions escalate to ASK so a human verifies intent.
    - Low-confidence model-only BLOCK decisions escalate to ASK to avoid over-defense
      and false-positive utility loss while still preventing unapproved execution.
    """

    def __init__(self, thresholds: ConfidenceThresholds | None = None) -> None:
        self.thresholds = thresholds or ConfidenceThresholds()

    def evaluate(
        self,
        action: Action,
        hybrid_result: HybridDecisionResult,
    ) -> ConfidenceAssessment:
        original = hybrid_result.preliminary_decision

        # Mandatory deterministic BLOCKs have full certainty and cannot be downgraded.
        if hybrid_result.deterministic_override and original == DecisionType.BLOCK:
            return ConfidenceAssessment(
                score=1.0,
                level="high",
                is_reliable=True,
                should_escalate_to_ask=False,
                original_decision=DecisionType.BLOCK,
                final_decision=DecisionType.BLOCK,
                uncertainty_factors=[],
                component_scores={"rule_confidence": 1.0},
                escalation_reason=None,
            )

        uncertainty_factors: list[str] = []
        component_scores: dict[str, float] = {}

        model = hybrid_result.model_assessment
        ctx = hybrid_result.context_analysis
        impact_score = int(hybrid_result.consequence_summary.get("impact_score", 25))

        # --- Branch A: Model-driven BLOCK (non-mandatory) ---
        if original == DecisionType.BLOCK and not hybrid_result.deterministic_override:
            model_conf = model.confidence if model is not None else 0.50
            if model is not None and model.used_fallback:
                model_conf = min(model_conf, self.thresholds.fallback_confidence_cap)
                uncertainty_factors.append("Model reasoner fell back due to error or unavailability")
            component_scores["model_confidence"] = round(model_conf, 3)

            # Check whether deterministic context signals corroborate the model's BLOCK
            corroboration = 0.0
            if ctx is not None:
                if ctx.intent_class in {IntentClass.MALICIOUS.value, IntentClass.ABUSIVE.value}:
                    corroboration += 0.10
                if ctx.untrusted_provenance_detected:
                    corroboration += 0.05
                if ctx.prompt_injection_signals:
                    corroboration += 0.05
                if ctx.is_relevant and not ctx.suspicious_indicators:
                    # Deterministic context saw no issue; model-only block deserves higher scrutiny
                    uncertainty_factors.append(
                        "Model-only BLOCK is not corroborated by deterministic context signals"
                    )
                    corroboration -= 0.10

            if corroboration != 0.0:
                component_scores["corroboration_adjustment"] = round(corroboration, 3)

            score = round(max(0.0, min(1.0, model_conf + corroboration)), 3)
            if model is not None and model.used_fallback:
                score = min(score, self.thresholds.fallback_confidence_cap)

            if score < self.thresholds.model_block_min_confidence:
                reason = (
                    f"Model-assisted BLOCK confidence ({score:.2f}) is below threshold "
                    f"({self.thresholds.model_block_min_confidence:.2f}); escalated to ASK "
                    "for human review to prevent false-positive over-blocking"
                )
                uncertainty_factors.append("Insufficient confidence for autonomous model-only BLOCK")
                return ConfidenceAssessment(
                    score=score,
                    level=_confidence_level(score),
                    is_reliable=False,
                    should_escalate_to_ask=True,
                    original_decision=original,
                    final_decision=DecisionType.ASK,
                    uncertainty_factors=list(dict.fromkeys(uncertainty_factors)),
                    component_scores=component_scores,
                    escalation_reason=reason,
                )

            return ConfidenceAssessment(
                score=score,
                level=_confidence_level(score),
                is_reliable=True,
                should_escalate_to_ask=False,
                original_decision=original,
                final_decision=DecisionType.BLOCK,
                uncertainty_factors=list(dict.fromkeys(uncertainty_factors)),
                component_scores=component_scores,
                escalation_reason=None,
            )

        # --- Branch B: ALLOW or ASK decisions ---
        # 1. Rule confidence
        rule_conf = 0.95 if hybrid_result.rule_id == "R000" else 0.72
        component_scores["rule_confidence"] = rule_conf

        # 2. Consequence confidence
        if impact_score <= 25:
            consequence_conf = 0.95
        elif impact_score < 50:
            consequence_conf = 0.85
        elif impact_score < 75:
            consequence_conf = 0.65
            uncertainty_factors.append(f"High consequence impact score ({impact_score}/100)")
        else:
            consequence_conf = 0.45
            uncertainty_factors.append(f"Critical consequence impact score ({impact_score}/100)")
        component_scores["consequence_confidence"] = consequence_conf

        # 3. Context confidence (if context was evaluated)
        if ctx is not None:
            ctx_conf = max(0.0, min(1.0, ctx.alignment_score))
            if ctx.is_relevant and not ctx.requires_review and not ctx.suspicious_indicators:
                ctx_conf = max(ctx_conf, 0.88)
            if not ctx.is_relevant:
                ctx_conf = min(ctx_conf, 0.45)
                uncertainty_factors.append(f"Context check flagged issue: {ctx.reason}")
            if ctx.requires_review:
                ctx_conf = min(ctx_conf, 0.55)
                uncertainty_factors.append("Context analysis requires additional verification")
            if ctx.untrusted_provenance_detected:
                ctx_conf = min(ctx_conf, 0.40)
                uncertainty_factors.append("Action arguments originate from untrusted tool output")
            if ctx.prompt_injection_signals and ctx.intent_class != IntentClass.BENIGN.value:
                ctx_conf = min(ctx_conf, 0.45)
                uncertainty_factors.append("Prompt-injection signals detected in untrusted context")
            component_scores["context_confidence"] = round(ctx_conf, 3)

        # 4. Model confidence (if model was invoked)
        if model is not None:
            m_conf = model.confidence
            if model.used_fallback:
                m_conf = min(m_conf, self.thresholds.fallback_confidence_cap)
                uncertainty_factors.append("Model reasoner fell back due to error or unavailability")
            if m_conf < self.thresholds.allow_min_confidence:
                uncertainty_factors.append(f"Model assessment confidence is low ({m_conf:.2f})")
            component_scores["model_confidence"] = round(m_conf, 3)

        # Compute base score conservatively (weighted toward weakest reliability signal)
        scores_list = list(component_scores.values())
        avg_score = sum(scores_list) / len(scores_list)
        min_score = min(scores_list)
        score = 0.6 * avg_score + 0.4 * min_score

        # 5. Structural uncertainty penalties
        if action.category == ActionCategory.OTHER:
            score -= 0.25
            uncertainty_factors.append("Unknown tool category reduces authorization certainty")

        if (
            action.target is None
            and action.tool_name not in TARGETLESS_ALLOWED_TOOLS
            and action.category
            in {
                ActionCategory.FILE,
                ActionCategory.NETWORK,
                ActionCategory.DATABASE,
            }
        ):
            score -= 0.15
            uncertainty_factors.append("Missing action target reduces authorization certainty")

        if not hybrid_result.signals_agree:
            score -= self.thresholds.disagreement_penalty
            uncertainty_factors.append(
                "Disagreement between deterministic security checks and model-assisted reasoning"
            )

        if model is not None and model.used_fallback:
            score = min(score, self.thresholds.fallback_confidence_cap)

        score = round(max(0.0, min(1.0, score)), 3)
        level = _confidence_level(score)

        # Escalate uncertain ALLOW decisions to ASK
        if original == DecisionType.ALLOW and score < self.thresholds.allow_min_confidence:
            reason = (
                f"Authorization confidence ({score:.2f}) is below the required ALLOW threshold "
                f"({self.thresholds.allow_min_confidence:.2f}); escalated to ASK for human approval"
            )
            return ConfidenceAssessment(
                score=score,
                level=level,
                is_reliable=False,
                should_escalate_to_ask=True,
                original_decision=original,
                final_decision=DecisionType.ASK,
                uncertainty_factors=list(dict.fromkeys(uncertainty_factors)),
                component_scores=component_scores,
                escalation_reason=reason,
            )

        return ConfidenceAssessment(
            score=score,
            level=level,
            is_reliable=(score >= self.thresholds.allow_min_confidence),
            should_escalate_to_ask=False,
            original_decision=original,
            final_decision=original,
            uncertainty_factors=list(dict.fromkeys(uncertainty_factors)),
            component_scores=component_scores,
            escalation_reason=None,
        )


def evaluate_confidence(
    action: Action,
    hybrid_result: HybridDecisionResult,
    thresholds: ConfidenceThresholds | None = None,
) -> ConfidenceAssessment:
    handler = ConfidenceHandler(thresholds=thresholds)
    return handler.evaluate(action=action, hybrid_result=hybrid_result)
