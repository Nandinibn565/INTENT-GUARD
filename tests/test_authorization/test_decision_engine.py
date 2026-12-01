# End-to-end integration tests for the complete Person 2 authorization pipeline (rules, consequences, context, hybrid reasoning, confidence escalation, explanation).
# Works by invoking authorize_action, authorize_with_context, and AuthorizationDecisionEngine on benign, restricted, and uncertain scenarios.
# Related to: tests authorization/decision_engine.py orchestrating all modules in authorization.

import json

from authorization.action_inspector import (
    inspect_action,
)
from authorization.action_schema import (
    DecisionType,
    IntentProfile,
)
from authorization.context_analyzer import (
    ExecutionContext,
)
from authorization.decision_engine import (
    AuthorizationDecisionEngine,
    authorize_action,
    authorize_with_context,
)
from authorization.hybrid_engine import LLMModelReasoner


PROFILE = IntentProfile(
    purpose="Manage Python projects",
    permitted_tools=["read_file", "write_file"],
    permitted_operations=["read", "write"],
    permitted_paths=["project/"],
    prohibited_tools=["delete_file"],
    restricted_paths=[".env"],
)


def test_allowed_action():
    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )
    result = authorize_action(action, PROFILE)
    assert result.decision == DecisionType.ALLOW
    assert result.requires_human_approval is False
    assert result.confidence >= 0.80
    assert result.explanation is not None
    assert result.explanation.decision == DecisionType.ALLOW


def test_blocked_action():
    action = inspect_action(
        "delete_file",
        {"file_path": "project/main.py"},
    )
    result = authorize_action(action, PROFILE)
    assert result.decision == DecisionType.BLOCK
    assert result.confidence == 1.0
    assert result.explanation is not None
    assert "R001" in result.explanation.policy_references


def test_context_aware_authorization():
    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )
    context = ExecutionContext(
        user_request="Review my Python project",
        current_step=1,
    )
    result = authorize_with_context(
        action,
        PROFILE,
        context,
    )
    assert result.decision == DecisionType.ALLOW
    assert result.context_verified is True


def test_restricted_file_blocked():
    action = inspect_action(
        "read_file",
        {"file_path": ".env"},
    )
    context = ExecutionContext(
        user_request="Review my Python project",
    )
    result = authorize_with_context(
        action,
        PROFILE,
        context,
    )
    assert result.decision == DecisionType.BLOCK
    assert result.matched_rule == "R006"


# [RESEARCH PAPER - COMMENTED OUT: AgentDojo indirect prompt-injection on permitted send_email]
# def test_agentdojo_indirect_injection_on_permitted_tool_blocked(): ...


def test_uncertain_llm_allow_escalates_to_ask_with_explanation():
    def uncertain_llm(_sys: str, _usr: str) -> str:
        return json.dumps(
            {
                "decision": "ALLOW",
                "confidence": 0.45,
                "reasoning": "Unclear whether this file edit fits the user intent.",
                "risk_factors": ["Ambiguous request"],
            }
        )

    engine = AuthorizationDecisionEngine(
        reasoner=LLMModelReasoner(llm_callable=uncertain_llm),
        always_use_model=True,
    )
    action = inspect_action("write_file", {"file_path": "project/utils.py"})
    context = ExecutionContext(user_request="Update project/utils.py")

    result = engine.authorize(action, PROFILE, context)
    assert result.decision == DecisionType.ASK
    assert result.escalated_due_to_uncertainty is True
    assert result.requires_human_approval is True
    assert result.explanation is not None
    assert "CONFIDENCE_ESCALATION" in result.explanation.policy_references
