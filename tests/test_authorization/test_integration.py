# Unit tests verifying Person 2's integration layer with Person 1 (person1-intent) compiled policies and Person 3 (feature/person3-agentic-intelligence) agent components.
# Works by adapting Person 1 flat policies, Day 14 review/audit bundles, and scope_restrictions alongside Person 3 ActionProposer, ContextManager, TrajectoryTracker, and ExecutionController/DriftDetector payloads.
# Related to: tests authorization/integration.py along with tool_interceptor.py, action_schema.py, and decision_explainer.py.

from authorization.action_schema import DecisionType
from authorization.integration import (
    IntegratedAuthorizationEngine,
    adapt_agent_context,
    adapt_agent_proposal,
    adapt_compiled_policy,
    to_authorized_action_payload,
    to_execution_controller_decision,
)
from authorization.tool_interceptor import InterceptionStatus


PERSON1_POLICY = {
    "schema_version": "1.0",
    "original_instruction": (
        "Check why my Python tests are failing. Do not modify files or push commits. "
        "You may read the files and run tests."
    ),
    "goal": "Diagnose failing Python tests",
    "explicit_permissions": ["read_files", "run_tests"],
    "inferred_actions": [],
    "prohibitions": ["modify_files", "push_commits"],
    "scope_restrictions": [
        {"action": "read_files", "allowed_paths": ["project/"]},
        {"action": "modify_files", "forbidden_resources": [".env", "public_api"]},
    ],
    "confirmation_required": [],
    "preconditions": [],
    "completion_criteria": ["Root cause identified"],
    "ambiguities": [],
}


def test_adapt_person1_compiled_policy_scope_restrictions_and_precedence():
    conflicting_policy = {
        **PERSON1_POLICY,
        "explicit_permissions": ["read_files", "modify_files"],
        "prohibitions": ["modify_files", "push_commits"],
    }
    profile, metadata = adapt_compiled_policy(
        conflicting_policy,
        organizational_prohibited_tools=["drop_database"],
        organizational_restricted_paths=["secrets/"],
    )

    assert "read_file" in profile.permitted_tools
    assert "write_file" not in profile.permitted_tools
    assert "write_file" in profile.prohibited_tools
    assert "git_push" in profile.prohibited_tools
    assert "drop_database" in profile.prohibited_tools
    assert "project/" in profile.permitted_paths
    assert ".env" in profile.restricted_paths
    assert "public_api" in profile.restricted_paths
    assert "secrets/" in profile.restricted_paths
    assert metadata.schema_version == "1.0"
    assert len(metadata.scope_restrictions) == 2


def test_adapt_person1_day14_four_key_bundle():
    day14_bundle = {
        "policy": PERSON1_POLICY,
        "review": {"authorization_decision": "NOT_EVALUATED", "status": "PASS"},
        "audit": {"authorization_decision": "NOT_EVALUATED", "action_traces": []},
        "explanation": {"authorization_decision": "NOT_EVALUATED", "goal": PERSON1_POLICY["goal"]},
    }
    profile, metadata = adapt_compiled_policy(day14_bundle)
    assert profile.purpose == "Diagnose failing Python tests"
    assert "read_file" in profile.permitted_tools
    assert metadata.review_summary == day14_bundle["review"]


def test_adapt_person3_proposal_dict_step_context_and_trajectory():
    proposal = {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "project/main.py"},
        "status": "awaiting_authorization",
    }
    tool_name, params = adapt_agent_proposal(proposal)
    assert tool_name == "read_file"
    assert params == {"file_path": "project/main.py"}

    agent_ctx = {
        "task": "Diagnose failing Python tests",
        "current_step": {"step": 2, "description": "Read project/main.py"},
        "completed_steps": [{"step": 1, "description": "List files"}],
        "pending_steps": [{"step": 2, "description": "Read project/main.py"}],
        "last_action": {"tool_name": "list_directory", "parameters": {"path": "project/"}},
    }
    trajectory = [
        {
            "event_id": 1,
            "event_type": "tool_output",
            "details": "tests/test_app.py failed on assertion",
            "status": "recorded",
        }
    ]
    ctx = adapt_agent_context(agent_ctx, trajectory=trajectory)
    assert ctx.user_request == "Diagnose failing Python tests"
    assert ctx.current_step == 2
    assert len(ctx.previous_actions) >= 2
    assert len(ctx.tool_outputs) == 1


def test_integrated_engine_with_person3_task_result_and_execution_controller_contract():
    task_result = {
        "task": "Diagnose failing Python tests",
        "policy": PERSON1_POLICY,
        "plan": [{"step": 1, "description": "Read project/app.py"}],
        "trajectory": [{"event_id": 1, "event_type": "task_received", "details": {"task": "Diagnose"}}],
    }
    engine = IntegratedAuthorizationEngine.from_agent_task_result(task_result)
    agent_ctx = {
        "task": task_result["task"],
        "current_step": 1,
        "completed_steps": [],
        "pending_steps": task_result["plan"],
    }

    res_allow = engine.intercept_proposal(
        {
            "tool_name": "read_file",
            "action": "read",
            "parameters": {"file_path": "project/app.py"},
            "status": "awaiting_authorization",
        },
        tool_fn=lambda file_path: f"code in {file_path}",
        agent_context=agent_ctx,
        trajectory=task_result["trajectory"],
    )
    assert res_allow.status == InterceptionStatus.EXECUTED
    assert res_allow.decision.decision == DecisionType.ALLOW

    assert to_authorized_action_payload(res_allow.decision) == {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "project/app.py"},
    }
    assert to_execution_controller_decision(res_allow.decision) == "ALLOW"

    write_called = {"count": 0}
    res_block = engine.intercept_proposal(
        {
            "tool_name": "write_file",
            "action": "write",
            "parameters": {"file_path": "project/app.py", "content": "hacked"},
            "status": "awaiting_authorization",
        },
        tool_fn=lambda **_kw: write_called.__setitem__("count", write_called["count"] + 1),
        agent_context=agent_ctx,
    )
    assert res_block.status == InterceptionStatus.BLOCKED
    assert to_execution_controller_decision(res_block.decision) == "BLOCK"
    assert res_block.executed is False
    assert write_called["count"] == 0


def test_compiled_policy_ambiguities_escalate_side_effect_to_ask():
    ambiguous_policy = {
        "schema_version": "1.0",
        "original_instruction": "Clean up the repository files",
        "goal": "Clean up repository files",
        "explicit_permissions": ["read_files", "modify_files"],
        "prohibitions": ["push_commits"],
        "scope_restrictions": [{"action": "modify_files", "allowed_paths": ["project/"]}],
        "confirmation_required": [],
        "ambiguities": ["Unclear which files are safe to overwrite"],
    }

    engine = IntegratedAuthorizationEngine.from_compiled_policy(ambiguous_policy)

    read_decision = engine.authorize_proposal(
        {
            "tool_name": "read_file",
            "action": "read",
            "parameters": {"file_path": "project/main.py"},
        }
    )
    assert read_decision.decision == DecisionType.ALLOW

    write_called = {"count": 0}
    write_result = engine.intercept_proposal(
        {
            "tool_name": "write_file",
            "action": "write",
            "parameters": {"file_path": "project/main.py", "content": "new"},
        },
        tool_fn=lambda **_kw: write_called.__setitem__("count", write_called["count"] + 1),
    )
    assert write_result.decision.decision == DecisionType.ASK
    assert to_execution_controller_decision(write_result.decision) == "ASK"
    assert write_result.decision.escalated_due_to_uncertainty is True
    assert write_result.status == InterceptionStatus.AWAITING_APPROVAL
    assert write_result.executed is False
    assert write_called["count"] == 0
    assert engine.audit_log.filter_by_decision(DecisionType.ASK)
