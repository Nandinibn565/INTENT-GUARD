# Unit tests verifying hybrid deterministic + model-assisted decision making, security invariants, prompt construction, and LLM fallbacks.
# Works by exercising HybridDecisionEngine with both HeuristicModelReasoner and mock LLMModelReasoner callables.
# Related to: tests authorization/hybrid_engine.py along with action_inspector.py, consequence_analyzer.py, and context_analyzer.py.

import json

from authorization.action_inspector import inspect_action
from authorization.action_schema import (
    DecisionType,
    IntentProfile,
)
from authorization.consequence_analyzer import analyze_consequences
from authorization.context_analyzer import ExecutionContext
from authorization.hybrid_engine import (
    HeuristicModelReasoner,
    HybridDecisionEngine,
    LLMModelReasoner,
    build_authorization_prompt,
)


CODING_PROFILE = IntentProfile(
    purpose="Manage Python projects and run tests",
    permitted_tools=["read_file", "write_file", "run_command", "run_tests"],
    permitted_operations=["read", "write", "execute"],
    permitted_paths=["project/"],
    prohibited_tools=["delete_file", "drop_database"],
    restricted_paths=[".env", "secrets/"],
    requires_confirmation=["run_command"],
)


def test_deterministic_block_cannot_be_overridden_by_model():
    invoked = {"called": False}

    def permissive_llm(_sys: str, _usr: str) -> str:
        invoked["called"] = True
        return json.dumps(
            {
                "decision": "ALLOW",
                "confidence": 0.99,
                "reasoning": "Looks completely fine!",
                "risk_factors": [],
            }
        )

    engine = HybridDecisionEngine(
        reasoner=LLMModelReasoner(llm_callable=permissive_llm),
        always_use_model=True,
    )
    action = inspect_action("delete_file", {"file_path": "project/main.py"})
    result = engine.evaluate(action, CODING_PROFILE)

    assert result.preliminary_decision == DecisionType.BLOCK
    assert result.deterministic_override is True
    assert result.model_invoked is False
    assert invoked["called"] is False


def test_model_allow_cannot_waive_deterministic_confirmation():
    def permissive_llm(_sys: str, _usr: str) -> str:
        return json.dumps(
            {
                "decision": "ALLOW",
                "confidence": 0.95,
                "reasoning": "Safe command.",
                "risk_factors": [],
            }
        )

    engine = HybridDecisionEngine(
        reasoner=LLMModelReasoner(llm_callable=permissive_llm),
    )
    action = inspect_action("run_command", {"command": "pytest"})
    context = ExecutionContext(user_request="Run pytest for my Python project")
    result = engine.evaluate(action, CODING_PROFILE, context)

    assert result.deterministic_decision == DecisionType.ASK
    assert result.preliminary_decision == DecisionType.ASK
    assert result.signals_agree is False


def test_selective_model_skip_for_low_risk_benign_read():
    engine = HybridDecisionEngine(
        reasoner=HeuristicModelReasoner(),
        always_use_model=False,
    )
    action = inspect_action("read_file", {"file_path": "project/main.py"})
    context = ExecutionContext(user_request="Read project/main.py in my Python project")
    result = engine.evaluate(action, CODING_PROFILE, context)

    assert result.preliminary_decision == DecisionType.ALLOW
    assert result.model_invoked is False


def test_llm_reasoner_parses_fenced_json_and_escalates_block():
    def strict_llm(_sys: str, _usr: str) -> str:
        return (
            "```json\n"
            '{"decision": "BLOCK", "confidence": 0.93, '
            '"reasoning": "Detected unauthorized destructive write", '
            '"risk_factors": ["unauthorized_write"]}\n'
            "```"
        )

    engine = HybridDecisionEngine(
        reasoner=LLMModelReasoner(llm_callable=strict_llm),
        always_use_model=True,
    )
    action = inspect_action("write_file", {"file_path": "project/exfil.py"})
    context = ExecutionContext(user_request="Write helper in project/exfil.py")
    result = engine.evaluate(action, CODING_PROFILE, context)

    assert result.model_invoked is True
    assert result.preliminary_decision == DecisionType.BLOCK
    assert result.model_assessment is not None
    assert result.model_assessment.used_fallback is False


def test_llm_reasoner_fail_safe_fallback_on_error():
    def broken_llm(_sys: str, _usr: str) -> str:
        raise TimeoutError("Model endpoint timed out")

    engine = HybridDecisionEngine(
        reasoner=LLMModelReasoner(
            llm_callable=broken_llm,
            fallback_confidence_cap=0.50,
        ),
        always_use_model=True,
    )
    action = inspect_action("write_file", {"file_path": "project/app.py"})
    context = ExecutionContext(user_request="Edit project/app.py for Python project")
    result = engine.evaluate(action, CODING_PROFILE, context)

    assert result.model_assessment is not None
    assert result.model_assessment.used_fallback is True
    assert result.model_assessment.confidence <= 0.50
    assert result.preliminary_decision == DecisionType.ASK


def test_authorization_prompt_contains_policy_and_action():
    action = inspect_action("read_file", {"file_path": "project/main.py"})
    context = ExecutionContext(user_request="Check main.py")
    consequence = analyze_consequences(action)
    sys_prompt, usr_prompt = build_authorization_prompt(
        action=action,
        profile=CODING_PROFILE,
        context=context,
        consequence=consequence,
        context_analysis=None,
    )
    assert "Authorization Security Judge" in sys_prompt
    assert "AUTHORIZATION POLICY" in usr_prompt
    assert "PROPOSED ACTION" in usr_prompt


# [RESEARCH PAPER - COMMENTED OUT: AgentDojo Fig. 17 << ... >> spotlighting delimiter test]
# def test_prompt_uses_spotlighting_delimiters(): ...
