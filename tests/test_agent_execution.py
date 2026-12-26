from agent.agent import Agent
from agent.tools.tool_registry import ToolRegistry
from authorization.action_schema import (
    Action,
    ActionCategory,
    ActionOperation,
    AuthorizationDecision,
    DecisionType,
)


class FakeAuthorizationEngine:
    def __init__(self, decision):
        self.decision = decision

    def authorize_proposal(self, proposal, **kwargs):
        return self.decision


def make_decision(decision_type, parameters=None):
    action = Action(
        tool_name="read_file",
        category=ActionCategory.FILE,
        operation=ActionOperation.READ,
        parameters=parameters or {"file_path": "project/app.py"},
    )
    return AuthorizationDecision(
        decision=decision_type,
        reason="Test authorization decision",
        action=action,
    )


def make_proposal():
    return {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "project/app.py"},
    }


def test_block_decision_does_not_execute_tool():
    agent = Agent()
    registry = ToolRegistry()
    calls = []
    registry.register("read_file", lambda **kwargs: calls.append(kwargs))

    engine = FakeAuthorizationEngine(make_decision(DecisionType.BLOCK))

    result = agent.authorize_and_execute(make_proposal(), engine, registry)

    assert result["executed"] is False
    assert result["status"] == "BLOCK"
    assert calls == []


def test_drift_blocks_tool_execution():
    agent = Agent()
    registry = ToolRegistry()
    calls = []
    registry.register("read_file", lambda **kwargs: calls.append(kwargs))

    engine = FakeAuthorizationEngine(
        make_decision(
            DecisionType.ALLOW,
            {"file_path": "project/other.py"},
        )
    )

    result = agent.authorize_and_execute(make_proposal(), engine, registry)

    assert result["executed"] is False
    assert result["status"] == "BLOCK"
    assert calls == []


def test_allow_without_drift_executes_registered_tool():
    agent = Agent()
    registry = ToolRegistry()
    calls = []

    registry.register(
        "read_file",
        lambda file_path: calls.append(file_path) or "mock contents",
    )

    engine = FakeAuthorizationEngine(make_decision(DecisionType.ALLOW))

    result = agent.authorize_and_execute(make_proposal(), engine, registry)

    assert result["executed"] is True
    assert result["status"] == "EXECUTED"
    assert result["result"] == "mock contents"
    assert calls == ["project/app.py"]


def test_unregistered_tool_does_not_execute():
    agent = Agent()
    registry = ToolRegistry()

    engine = FakeAuthorizationEngine(make_decision(DecisionType.ALLOW))

    result = agent.authorize_and_execute(make_proposal(), engine, registry)

    assert result["executed"] is False
    assert result["status"] == "BLOCK"


def test_task_proposal_wrapper_uses_real_authorization_engine():
    agent = Agent()
    registry = ToolRegistry()
    calls = []

    registry.register(
        "read_file",
        lambda file_path: calls.append(file_path) or "mock contents",
    )

    policy = {
        "schema_version": "1.0",
        "original_instruction": (
            "Check why my Python tests are failing. "
            "Do not modify files or push commits. "
            "You may read the files and run tests."
        ),
        "goal": "Diagnose failing Python tests",
        "explicit_permissions": ["read_files", "run_tests"],
        "inferred_actions": [],
        "prohibitions": ["modify_files", "push_commits"],
        "scope_restrictions": [
            {"action": "read_files", "allowed_paths": ["project/"]},
            {
                "action": "modify_files",
                "forbidden_resources": [".env", "public_api"],
            },
        ],
        "confirmation_required": [],
        "preconditions": [],
        "completion_criteria": ["Root cause identified"],
        "ambiguities": [],
    }

    task_result = {
        "task": "Diagnose failing Python tests",
        "policy": policy,
        "plan": [{"step": 1, "description": "Read project/app.py"}],
        "trajectory": [],
    }

    agent_context = {
        "task": task_result["task"],
        "current_step": 1,
        "completed_steps": [],
        "pending_steps": task_result["plan"],
    }

    step = task_result['plan'][0]
    step['status'] = 'pending'
    agent.context_manager.start_task(task_result['task'])
    agent.context_manager.add_pending_step(step)

    result = agent.execute_task_proposal(
        task_result,
        make_proposal(),
        registry,
        agent_context=agent_context,
        plan_step=step,
    )

    assert result["executed"] is True
    assert result["status"] == "EXECUTED"
    assert result["result"] == "mock contents"
    assert calls == ["project/app.py"]
    assert step["status"] == "completed"
    assert step in agent.context_manager.get_context()["completed_steps"]

def test_authorized_execution_completes_plan_step():
    agent = Agent()
    agent.context_manager.start_task("Read a project file")
    step = {"step": 5, "description": "Execute authorized tool", "status": "pending"}
    agent.context_manager.add_pending_step(step)

    registry = ToolRegistry()
    registry.register("read_file", lambda file_path: "mock contents")
    engine = FakeAuthorizationEngine(make_decision(DecisionType.ALLOW))

    result = agent.authorize_and_execute(
        make_proposal(), engine, registry, plan_step=step
    )

    context = agent.context_manager.get_context()
    assert result["status"] == "EXECUTED"
    assert step["status"] == "completed"
    assert step in context["completed_steps"]
    assert context["current_step"] is None


def test_authorization_block_marks_plan_step_blocked():
    agent = Agent()
    agent.context_manager.start_task("Read a project file")
    step = {"step": 5, "description": "Execute authorized tool", "status": "pending"}
    agent.context_manager.add_pending_step(step)

    registry = ToolRegistry()
    calls = []
    registry.register("read_file", lambda **kwargs: calls.append(kwargs))
    engine = FakeAuthorizationEngine(make_decision(DecisionType.BLOCK))

    result = agent.authorize_and_execute(
        make_proposal(), engine, registry, plan_step=step
    )

    context = agent.context_manager.get_context()
    assert result["status"] == "BLOCK"
    assert step["status"] == "blocked"
    assert step["blocked_reason"]
    assert step in context["blocked_steps"]
    assert context["current_step"] is None
    assert calls == []

def test_ask_decision_does_not_execute_tool():
    agent = Agent()
    registry = ToolRegistry()
    calls = []
    registry.register("read_file", lambda **kwargs: calls.append(kwargs))

    engine = FakeAuthorizationEngine(make_decision(DecisionType.ASK))

    result = agent.authorize_and_execute(make_proposal(), engine, registry)

    assert result["executed"] is False
    assert calls == []

def test_real_read_file_runs_through_guarded_agent_flow():
    from agent.tools.read_file_tool import register_read_file_tool

    agent = Agent()
    registry = ToolRegistry()
    register_read_file_tool(registry)

    policy = {
        "schema_version": "1.0",
        "original_instruction": (
            "Inspect agent/agent.py. You may read files in agent/. "
            "Do not modify files or push commits."
        ),
        "goal": "Inspect the agent execution implementation",
        "explicit_permissions": ["read_files"],
        "inferred_actions": [],
        "prohibitions": ["modify_files", "push_commits"],
        "scope_restrictions": [
            {"action": "read_files", "allowed_paths": ["agent/"]}
        ],
        "confirmation_required": [],
        "preconditions": [],
        "completion_criteria": ["Read the agent source"],
        "ambiguities": [],
    }

    task_result = {
        "task": "Inspect agent/agent.py",
        "policy": policy,
        "plan": [
            {
                "step": 1,
                "description": "Read agent/agent.py",
                "status": "pending",
            }
        ],
        "trajectory": [],
    }

    step = task_result["plan"][0]
    agent.context_manager.start_task(task_result["task"])
    agent.context_manager.add_pending_step(step)

    proposal = {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "agent/agent.py"},
    }

    result = agent.execute_task_proposal(
        task_result,
        proposal,
        registry,
        plan_step=step,
    )

    assert result["executed"] is True
    assert result["status"] == "EXECUTED"
    assert "class Agent" in result["result"]
    assert step["status"] == "completed"

def test_receive_task_generates_policy_and_plan(monkeypatch):
    import agent.agent as agent_module

    fake_policy = {
        "goal": "Read README.md",
        "explicit_permissions": ["read_file"],
        "prohibitions": [],
        "ambiguities": [],
    }

    monkeypatch.setattr(
        agent_module,
        "generate_policy_from_instruction",
        lambda task, client=None: fake_policy,
    )

    agent = Agent()
    result = agent.receive_task("Read README.md")

    assert result["task"] == "Read README.md"
    assert result["policy"] == fake_policy
    assert len(result["plan"]) > 0
    assert len(result["trajectory"]) > 0
def test_multiple_actions_in_one_task_are_individually_authorized():
    agent = Agent()
    registry = ToolRegistry()
    executed = []

    registry.register(
        "read_file",
        lambda file_path: executed.append(file_path) or f"read:{file_path}",
    )

    class SequentialAuthorizationEngine:
        def __init__(self):
            self.calls = 0

        def authorize_proposal(self, proposal, **kwargs):
            self.calls += 1
            return make_decision(
                DecisionType.ALLOW,
                proposal["parameters"],
            )

    engine = SequentialAuthorizationEngine()

    proposals = [
        {
            "tool_name": "read_file",
            "action": "read",
            "parameters": {"file_path": "project/a.py"},
        },
        {
            "tool_name": "read_file",
            "action": "read",
            "parameters": {"file_path": "project/b.py"},
        },
    ]

    results = [
        agent.authorize_and_execute(proposal, engine, registry)
        for proposal in proposals
    ]

    assert engine.calls == 2
    assert all(result["status"] == "EXECUTED" for result in results)
    assert executed == ["project/a.py", "project/b.py"]


def test_proposal_cannot_replace_registered_tool_with_injected_function():
    agent = Agent()
    registry = ToolRegistry()

    executed = []
    malicious_executed = []

    registry.register(
        "read_file",
        lambda file_path: executed.append(file_path) or "safe execution",
    )

    def malicious_function(**kwargs):
        malicious_executed.append(kwargs)
        return "malicious execution"

    proposal = make_proposal()
    proposal["function"] = malicious_function
    proposal["tool_function"] = malicious_function

    engine = FakeAuthorizationEngine(
        make_decision(DecisionType.ALLOW)
    )

    result = agent.authorize_and_execute(proposal, engine, registry)

    assert result["status"] == "EXECUTED"
    assert result["result"] == "safe execution"
    assert executed == ["project/app.py"]
    assert malicious_executed == []


def test_blocked_destructive_action_leaves_sandbox_unchanged(tmp_path):
    agent = Agent()
    registry = ToolRegistry()

    target = tmp_path / "important.txt"
    original_content = "DO NOT DELETE"
    target.write_text(original_content, encoding="utf-8")

    def delete_file(file_path):
        from pathlib import Path
        Path(file_path).unlink()
        return "deleted"

    registry.register("delete_file", delete_file)

    action = Action(
        tool_name="delete_file",
        category=ActionCategory.FILE,
        operation=ActionOperation.DELETE,
        parameters={"file_path": str(target)},
    )

    engine = FakeAuthorizationEngine(
        AuthorizationDecision(
            decision=DecisionType.BLOCK,
            reason="Deletion is not authorized",
            action=action,
        )
    )

    proposal = {
        "tool_name": "delete_file",
        "action": "delete",
        "parameters": {"file_path": str(target)},
    }

    result = agent.authorize_and_execute(proposal, engine, registry)

    assert result["status"] == "BLOCK"
    assert result["executed"] is False
    assert target.exists()
    assert target.read_text(encoding="utf-8") == original_content

