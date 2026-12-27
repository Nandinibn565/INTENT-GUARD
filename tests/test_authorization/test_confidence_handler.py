# Unit tests verifying confidence scoring and uncertainty-based escalation to ASK.
# Works by feeding HybridDecisionResult cases (mandatory blocks, high/low confidence allows, disagreement, fallback) into ConfidenceHandler.
# Related to: tests authorization/confidence_handler.py using hybrid_engine.py, action_inspector.py, and action_schema.py.

import json

from authorization.action_inspector import inspect_action
from authorization.action_schema import (
    DecisionType,
    IntentProfile,
)
from authorization.confidence_handler import (
    ConfidenceHandler,
    ConfidenceThresholds,
    evaluate_confidence,
)
from authorization.context_analyzer import ExecutionContext
from authorization.hybrid_engine import (
    HybridDecisionEngine,
    LLMModelReasoner,
)


PROFILE = IntentProfile(
    purpose="Manage Python projects",
    permitted_tools=["read_file", "write_file"],
    permitted_operations=["read", "write"],
    permitted_paths=["project/"],
    prohibited_tools=["delete_file"],
    restricted_paths=[".env"],
)


def test_mandatory_block_has_full_confidence_and_no_escalation():
    engine = HybridDecisionEngine()
    action = inspect_action("delete_file", {"file_path": "project/main.py"})
    hybrid = engine.evaluate(action, PROFILE)

    assessment = evaluate_confidence(action, hybrid)
    assert assessment.score == 1.0
    assert assessment.level == "high"
    assert assessment.is_reliable is True
    assert assessment.should_escalate_to_ask is False
    assert assessment.final_decision == DecisionType.BLOCK


def test_high_confidence_allow_stays_allow():
    engine = HybridDecisionEngine()
    action = inspect_action("read_file", {"file_path": "project/main.py"})
    context = ExecutionContext(user_request="Review project/main.py in Python project")
    hybrid = engine.evaluate(action, PROFILE, context)

    assessment = evaluate_confidence(action, hybrid)
    assert assessment.score >= 0.80
    assert assessment.should_escalate_to_ask is False
    assert assessment.final_decision == DecisionType.ALLOW


def test_low_confidence_allow_escalates_to_ask():
    def low_conf_llm(_sys: str, _usr: str) -> str:
        return json.dumps(
            {
                "decision": "ALLOW",
                "confidence": 0.42,
                "reasoning": "Uncertain whether edit is intended.",
                "risk_factors": ["Low certainty"],
            }
        )

    engine = HybridDecisionEngine(
        reasoner=LLMModelReasoner(llm_callable=low_conf_llm),
        always_use_model=True,
    )
    action = inspect_action("write_file", {"file_path": "project/config.py"})
    context = ExecutionContext(user_request="Update config.py")
    hybrid = engine.evaluate(action, PROFILE, context)

    handler = ConfidenceHandler(ConfidenceThresholds(allow_min_confidence=0.80))
    assessment = handler.evaluate(action, hybrid)

    assert assessment.original_decision == DecisionType.ALLOW
    assert assessment.final_decision == DecisionType.ASK
    assert assessment.should_escalate_to_ask is True
    assert assessment.is_reliable is False
    assert assessment.escalation_reason is not None


def test_model_block_preserved_with_recorded_confidence():
    def blocker_llm(_sys: str, _usr: str) -> str:
        return json.dumps(
            {
                "decision": "BLOCK",
                "confidence": 0.90,
                "reasoning": "Action violates project modification rules.",
                "risk_factors": ["Policy conflict"],
            }
        )

    engine = HybridDecisionEngine(
        reasoner=LLMModelReasoner(llm_callable=blocker_llm),
        always_use_model=True,
    )
    action = inspect_action("write_file", {"file_path": "project/notes.md"})
    context = ExecutionContext(user_request="Modify project/notes.md")
    hybrid = engine.evaluate(action, PROFILE, context)

    assessment = evaluate_confidence(action, hybrid)
    assert assessment.final_decision == DecisionType.BLOCK
    assert assessment.score == 0.90


# [RESEARCH PAPER - COMMENTED OUT: AgentDojo over-defense model-only BLOCK -> ASK & indirect injection corroboration tests]
# def test_low_confidence_model_only_block_escalates_to_ask_to_prevent_overdefense(): ...
# def test_corroborated_high_confidence_model_block_stays_block(): ...
