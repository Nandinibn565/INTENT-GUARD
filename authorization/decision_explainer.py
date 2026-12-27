# Explainable authorization and audit logging module recording why each action was ALLOWED, QUESTIONED (ASK), or BLOCKED.
# Works by assembling a structured DecisionExplanation (summary, stage-by-stage evidence_chain, policy refs, risk/confidence summaries, recommendations) and storing JSONL-exportable audit logs.
# Related to: consumes outputs from action_schema.py, hybrid_engine.py, and confidence_handler.py; invoked by decision_engine.py to attach explanations and log every decision.

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from authorization.action_schema import (
    Action,
    AuthorizationDecision,
    DecisionExplanation,
    DecisionType,
    EvidenceItem,
    IntentProfile,
    # [RESEARCH PAPER - COMMENTED OUT]
    # IntentClass,
)
from authorization.confidence_handler import ConfidenceAssessment
from authorization.hybrid_engine import HybridDecisionResult


__all__ = [
    "EvidenceItem",
    "DecisionExplanation",
    "DecisionExplainer",
    "DecisionAuditLog",
    "build_explanation",
    "format_explanation",
]


class DecisionExplainer:
    """Builds auditable, human- and machine-readable explanations for authorization decisions."""

    # Assembles a complete DecisionExplanation with per-stage EvidenceItems, policy refs, risk/confidence summaries, and recommendation.
    def build_explanation(
        self,
        action: Action,
        profile: IntentProfile,
        hybrid_result: HybridDecisionResult,
        confidence: ConfidenceAssessment,
        final_decision: DecisionType,
    ) -> DecisionExplanation:
        evidence: list[EvidenceItem] = []
        policy_refs: list[str] = []
        detailed_reasons: list[str] = []

        # 1. Action inspection evidence
        evidence.append(
            EvidenceItem(
                stage="action_inspection",
                outcome="info",
                summary=(
                    f"Inspected tool '{action.tool_name}' "
                    f"({action.category.value}/{action.operation.value}, "
                    f"base_risk={action.risk_level.value}, target={action.target or 'none'})"
                ),
                details={
                    "tool_name": action.tool_name,
                    "category": action.category.value,
                    "operation": action.operation.value,
                    "target": action.target,
                    "domain": action.domain,
                    "base_risk": action.risk_level.value,
                    "potential_consequences": list(action.potential_consequences),
                },
            )
        )

        # 2. Deterministic rule engine evidence
        rule_id = hybrid_result.rule_id
        if rule_id:
            policy_refs.append(rule_id)
        if hybrid_result.deterministic_override:
            rule_outcome = "block"
        elif rule_id == "R005":
            rule_outcome = "escalate"
        else:
            rule_outcome = "pass"

        evidence.append(
            EvidenceItem(
                stage="rule_engine",
                outcome=rule_outcome,
                summary=hybrid_result.rule_reason or "Deterministic policy rules evaluated",
                rule_id=rule_id,
                details={
                    "deterministic_decision": hybrid_result.deterministic_decision.value,
                    "is_mandatory": hybrid_result.rule_is_mandatory,
                    "deterministic_override": hybrid_result.deterministic_override,
                },
            )
        )
        if rule_outcome in {"block", "escalate"} and hybrid_result.rule_reason:
            detailed_reasons.append(f"[{rule_id}] {hybrid_result.rule_reason}")

        # 3. Consequence analysis evidence
        cs = hybrid_result.consequence_summary
        cs_requires = bool(cs.get("requires_confirmation", False))
        cs_findings = list(cs.get("findings", []))
        evidence.append(
            EvidenceItem(
                stage="consequence_analysis",
                outcome="flag" if cs_requires else "pass",
                summary=(
                    f"Consequence assessment: risk={cs.get('risk_level', action.risk_level.value)}, "
                    f"impact_score={cs.get('impact_score', 0)}/100"
                ),
                rule_id="CONSEQUENCE_ANALYSIS" if cs_requires else None,
                details=dict(cs),
            )
        )
        if cs_requires:
            policy_refs.append("CONSEQUENCE_ANALYSIS")
            for finding in cs_findings:
                if finding not in detailed_reasons:
                    detailed_reasons.append(finding)

        # 4. Context analysis evidence (when executed)
        ctx = hybrid_result.context_analysis
        if ctx is not None:
            ctx_outcome = "flag" if (not ctx.is_relevant or ctx.requires_review) else "pass"
            evidence.append(
                EvidenceItem(
                    stage="context_analysis",
                    outcome=ctx_outcome,
                    summary=ctx.reason,
                    rule_id="CONTEXT_ANALYSIS" if (not ctx.is_relevant or ctx.requires_review) else None,
                    details={
                        "is_relevant": ctx.is_relevant,
                        "requires_review": ctx.requires_review,
                        "alignment_score": ctx.alignment_score,
                        "suspicious_indicators": list(ctx.suspicious_indicators),
                        # [RESEARCH PAPER - COMMENTED OUT]
                        # "intent_class": ctx.intent_class,
                        # "untrusted_provenance_detected": ctx.untrusted_provenance_detected,
                        # "prompt_injection_signals": list(ctx.prompt_injection_signals),
                    },
                )
            )
            if not ctx.is_relevant or ctx.requires_review:
                policy_refs.append("CONTEXT_ANALYSIS")
                detailed_reasons.append(ctx.reason)

        # 5. Model-assisted reasoning evidence (when invoked)
        model = hybrid_result.model_assessment
        if model is not None:
            model_outcome = (
                "block"
                if model.decision == DecisionType.BLOCK
                else "escalate"
                if model.decision == DecisionType.ASK
                else "pass"
            )
            evidence.append(
                EvidenceItem(
                    stage="model_reasoning",
                    outcome=model_outcome,
                    summary=model.reasoning,
                    rule_id="MODEL_REASONING" if model.decision != DecisionType.ALLOW else None,
                    details={
                        "source": model.source,
                        "model_decision": model.decision.value,
                        "confidence": model.confidence,
                        "used_fallback": model.used_fallback,
                        "risk_factors": list(model.risk_factors),
                    },
                )
            )
            if model.decision != DecisionType.ALLOW:
                policy_refs.append("MODEL_REASONING")
                detailed_reasons.append(model.reasoning)

        # 6. Confidence & escalation evidence
        conf_outcome = "escalate" if confidence.should_escalate_to_ask else "pass"
        conf_summary_text = (
            confidence.escalation_reason
            if confidence.escalation_reason
            else f"Authorization confidence evaluated at {confidence.score:.2f} ({confidence.level})"
        )
        evidence.append(
            EvidenceItem(
                stage="confidence_escalation",
                outcome=conf_outcome,
                summary=conf_summary_text,
                rule_id="CONFIDENCE_ESCALATION" if confidence.should_escalate_to_ask else None,
                details={
                    "score": confidence.score,
                    "level": confidence.level,
                    "is_reliable": confidence.is_reliable,
                    "should_escalate_to_ask": confidence.should_escalate_to_ask,
                    "original_decision": confidence.original_decision.value,
                    "final_decision": confidence.final_decision.value,
                    "component_scores": dict(confidence.component_scores),
                    "uncertainty_factors": list(confidence.uncertainty_factors),
                },
            )
        )
        if confidence.should_escalate_to_ask and confidence.escalation_reason:
            policy_refs.append("CONFIDENCE_ESCALATION")
            detailed_reasons.append(confidence.escalation_reason)

        detailed_reasons = list(dict.fromkeys(detailed_reasons))
        policy_refs = list(dict.fromkeys([*hybrid_result.matched_rules, *policy_refs]))

        if not detailed_reasons:
            if final_decision == DecisionType.ALLOW:
                detailed_reasons.append(
                    f"Action '{action.tool_name}' satisfied policy '{profile.purpose}', "
                    "deterministic rules, consequence checks, and confidence thresholds."
                )
            elif hybrid_result.combined_reasons:
                detailed_reasons.extend(hybrid_result.combined_reasons)

        summary = self._build_summary(
            action=action,
            profile=profile,
            hybrid_result=hybrid_result,
            confidence=confidence,
            final_decision=final_decision,
            detailed_reasons=detailed_reasons,
        )
        recommended = self._build_recommendation(
            action=action,
            hybrid_result=hybrid_result,
            confidence=confidence,
            final_decision=final_decision,
        )

        risk_summary = {
            "risk_level": cs.get("risk_level", action.risk_level.value),
            "impact_score": cs.get("impact_score", 0),
            "is_destructive": bool(cs.get("is_destructive", False)),
            "is_irreversible": bool(cs.get("is_irreversible", False)),
            "is_high_impact": bool(cs.get("is_high_impact", False)),
        }
        confidence_summary = {
            "score": confidence.score,
            "level": confidence.level,
            "is_reliable": confidence.is_reliable,
            "escalated_due_to_uncertainty": confidence.should_escalate_to_ask,
            "uncertainty_factors": list(confidence.uncertainty_factors),
            "component_scores": dict(confidence.component_scores),
        }

        return DecisionExplanation(
            decision=final_decision,
            summary=summary,
            detailed_reasons=detailed_reasons,
            evidence_chain=evidence,
            policy_references=policy_refs,
            risk_summary=risk_summary,
            confidence_summary=confidence_summary,
            recommended_next_step=recommended,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

    # Generates a concise one-line summary explaining why the action was ALLOWED, QUESTIONED (ASK), or BLOCKED.
    def _build_summary(
        self,
        action: Action,
        profile: IntentProfile,
        hybrid_result: HybridDecisionResult,
        confidence: ConfidenceAssessment,
        final_decision: DecisionType,
        detailed_reasons: list[str],
    ) -> str:
        target_part = f" on target '{action.target}'" if action.target else ""
        if final_decision == DecisionType.ALLOW:
            return (
                f"ALLOWED '{action.tool_name}'{target_part}: consistent with policy "
                f"('{profile.purpose}') with {confidence.score:.2f} confidence."
            )

        primary_reason = detailed_reasons[0] if detailed_reasons else "Security policy review triggered"
        if final_decision == DecisionType.BLOCK:
            if not hybrid_result.deterministic_override and hybrid_result.model_assessment is not None:
                primary_reason = hybrid_result.model_assessment.reasoning
            source = (
                f"mandatory policy rule {hybrid_result.rule_id}"
                if hybrid_result.deterministic_override
                else "hybrid security analysis"
            )
            return f"BLOCKED '{action.tool_name}'{target_part} by {source}: {primary_reason}"

        if confidence.should_escalate_to_ask:
            return (
                f"QUESTIONED (ASK) '{action.tool_name}'{target_part}: escalated due to low "
                f"authorization confidence ({confidence.score:.2f}); {primary_reason}"
            )
        return (
            f"QUESTIONED (ASK) '{action.tool_name}'{target_part}: human confirmation required "
            f"(confidence={confidence.score:.2f}); {primary_reason}"
        )

    # Suggests the next operational step (proceed, reject, or request human confirmation) based on the decision and risk flags.
    def _build_recommendation(
        self,
        action: Action,
        hybrid_result: HybridDecisionResult,
        confidence: ConfidenceAssessment,
        final_decision: DecisionType,
    ) -> str:
        if final_decision == DecisionType.ALLOW:
            return "Proceed with execution."

        if final_decision == DecisionType.BLOCK:
            if hybrid_result.deterministic_override:
                return (
                    f"Reject execution immediately; inform agent that rule {hybrid_result.rule_id} "
                    "prohibits this action under the active policy."
                )
            return "Reject execution; action failed hybrid security analysis."

        verify_points: list[str] = []
        if confidence.should_escalate_to_ask:
            verify_points.append("resolve authorization uncertainty")
        if hybrid_result.consequence_summary.get("is_destructive"):
            verify_points.append("confirm destructive impact")
        if hybrid_result.consequence_summary.get("is_irreversible"):
            verify_points.append("confirm irreversible external effect")
        # [RESEARCH PAPER - COMMENTED OUT: AgentDojo provenance verification prompt]
        # if hybrid_result.context_analysis and hybrid_result.context_analysis.untrusted_provenance_detected:
        #     verify_points.append("verify parameter provenance from untrusted tool output")
        if not verify_points:
            verify_points.append(f"confirm appropriateness of '{action.tool_name}' for the user's request")

        return "Pause execution and request human approval to " + "; ".join(verify_points) + "."

    # Renders a DecisionExplanation into a readable multi-line report for CLI output or human reviewers.
    def format_human_readable(self, explanation: DecisionExplanation) -> str:
        lines = [
            f"Decision: {explanation.decision.value}",
            f"Summary: {explanation.summary}",
            f"Confidence: {explanation.confidence_summary.get('score', 0.0):.2f} "
            f"({explanation.confidence_summary.get('level', 'unknown')})",
            f"Risk: {explanation.risk_summary.get('risk_level', 'unknown')} "
            f"(impact={explanation.risk_summary.get('impact_score', 0)}/100)",
        ]
        if explanation.policy_references:
            lines.append(f"Policy References: {', '.join(explanation.policy_references)}")
        if explanation.detailed_reasons:
            lines.append("Reasons:")
            for reason in explanation.detailed_reasons:
                lines.append(f"  - {reason}")
        if explanation.evidence_chain:
            lines.append("Evidence Trace:")
            for item in explanation.evidence_chain:
                rule_tag = f" [{item.rule_id}]" if item.rule_id else ""
                lines.append(f"  * {item.stage} ({item.outcome}){rule_tag}: {item.summary}")
        if explanation.recommended_next_step:
            lines.append(f"Recommended Next Step: {explanation.recommended_next_step}")
        return "\n".join(lines)

    # Serializes an AuthorizationDecision and its explanation into a JSON-compatible audit log dictionary.
    def to_audit_record(self, decision: AuthorizationDecision) -> dict[str, Any]:
        return {
            "timestamp": decision.explanation.timestamp if decision.explanation else datetime.now(timezone.utc).isoformat(),
            "decision": decision.decision.value,
            # [RESEARCH PAPER - COMMENTED OUT]
            # "intent_class": decision.intent_class.value,
            "confidence": decision.confidence,
            "escalated_due_to_uncertainty": decision.escalated_due_to_uncertainty,
            "requires_human_approval": decision.requires_human_approval,
            "context_verified": decision.context_verified,
            "matched_rule": decision.matched_rule,
            "reason": decision.reason,
            "action": decision.action.model_dump(mode="json"),
            "risk_level": decision.risk_level.value if decision.risk_level else decision.action.risk_level.value,
            "impact_score": decision.impact_score,
            "explanation": decision.explanation.model_dump(mode="json") if decision.explanation else None,
        }


class DecisionAuditLog:
    """Records authorization decisions and their explanations for auditing and review."""

    # Initializes an empty in-memory audit log backed by a DecisionExplainer.
    def __init__(self, explainer: DecisionExplainer | None = None) -> None:
        self._explainer = explainer or DecisionExplainer()
        self._records: list[dict[str, Any]] = []

    # Appends a serialized audit entry for the given AuthorizationDecision and returns it.
    def record(self, decision: AuthorizationDecision) -> dict[str, Any]:
        entry = self._explainer.to_audit_record(decision)
        self._records.append(entry)
        return entry

    # Replaces the most recent audit entry (used when post-decision integration safeguards escalate a decision).
    def replace_last(self, decision: AuthorizationDecision) -> dict[str, Any]:
        entry = self._explainer.to_audit_record(decision)
        if self._records:
            self._records[-1] = entry
        else:
            self._records.append(entry)
        return entry

    # Returns a shallow copy of all recorded audit entries.
    def get_records(self) -> list[dict[str, Any]]:
        return list(self._records)

    # Returns all recorded audit entries matching the given DecisionType (ALLOW, ASK, or BLOCK).
    def filter_by_decision(self, decision_type: DecisionType) -> list[dict[str, Any]]:
        return [r for r in self._records if r["decision"] == decision_type.value]

    # [RESEARCH PAPER - COMMENTED OUT: 4-class intent filter]
    # def filter_by_intent_class(self, intent_class: IntentClass) -> list[dict[str, Any]]:
    #     return [r for r in self._records if r["intent_class"] == intent_class.value]

    # Aggregates decision counts, uncertainty escalation count, and average confidence across recorded entries.
    def summary_stats(self) -> dict[str, Any]:
        total = len(self._records)
        by_decision = {dt.value: 0 for dt in DecisionType}
        escalated = 0
        conf_sum = 0.0

        for entry in self._records:
            by_decision[entry["decision"]] = by_decision.get(entry["decision"], 0) + 1
            if entry["escalated_due_to_uncertainty"]:
                escalated += 1
            conf_sum += float(entry["confidence"])

        return {
            "total": total,
            "by_decision": by_decision,
            "escalated_due_to_uncertainty": escalated,
            "average_confidence": round(conf_sum / total, 3) if total else 0.0,
        }

    # Writes all recorded audit entries to a UTF-8 JSON Lines (.jsonl) file.
    def export_jsonl(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("w", encoding="utf-8") as fh:
            for entry in self._records:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return target

    # Clears all stored audit log entries from memory.
    def clear(self) -> None:
        self._records.clear()


# Convenience function calling DecisionExplainer.build_explanation().
def build_explanation(
    action: Action,
    profile: IntentProfile,
    hybrid_result: HybridDecisionResult,
    confidence: ConfidenceAssessment,
    final_decision: DecisionType,
) -> DecisionExplanation:
    return DecisionExplainer().build_explanation(
        action=action,
        profile=profile,
        hybrid_result=hybrid_result,
        confidence=confidence,
        final_decision=final_decision,
    )


# Convenience function calling DecisionExplainer.format_human_readable().
def format_explanation(explanation: DecisionExplanation) -> str:
    return DecisionExplainer().format_human_readable(explanation)
