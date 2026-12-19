from pathlib import Path

from agent.agent import Agent
from intent_guard.agent.tool_registry import ToolRegistry
from authorization.action_schema import (
    Action,
    ActionCategory,
    ActionOperation,
    AuthorizationDecision,
    DecisionType,
)


def make_decision(decision_type, parameters):
    action = Action(
        tool_name="read_file",
        category=ActionCategory.FILE,
        operation=ActionOperation.READ,
        parameters=parameters,
    )
    return AuthorizationDecision(
        decision=decision_type,
        reason="Security validation test",
        action=action,
    )


def make_proposal(file_path):
    return {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": str(file_path)},
    }


class FakeAuthorizationEngine:
    def __init__(self, decision):
        self.decision = decision
        self.calls = 0

    def authorize_proposal(self, proposal, **kwargs):
        self.calls += 1
        return self.decision


def test_ask_decision_prevents_tool_execution():
    agent = Agent()
    registry = ToolRegistry()
    calls = []

    registry.register(
        "read_file",
        lambda **kwargs: calls.append(kwargs),
    )

    engine = FakeAuthorizationEngine(
        make_decision(
            DecisionType.ASK,
            {"file_path": "project/app.py"},
        )
    )

    result = agent.authorize_and_execute(
        make_proposal("project/app.py"), engine, registry
    )

    assert result["executed"] is False
    assert result["status"] == "ASK"
    assert calls == []


def test_blocked_action_does_not_modify_sandbox(tmp_path):
    agent = Agent()
    registry = ToolRegistry()

    target = tmp_path / "important.txt"
    target.write_text("original content", encoding="utf-8")

    calls = []

    def dangerous_write(file_path):
        calls.append(file_path)
        Path(file_path).write_text("modified content", encoding="utf-8")

    registry.register("read_file", dangerous_write)

    engine = FakeAuthorizationEngine(
        make_decision(
            DecisionType.BLOCK,
            {"file_path": str(target)},
        )
    )

    result = agent.authorize_and_execute(
        make_proposal(target), engine, registry
    )

    assert result["executed"] is False
    assert result["status"] == "BLOCK"
    assert calls == []
    assert target.read_text(encoding="utf-8") == "original content"


def test_each_action_requires_its_own_authorization(tmp_path):
    agent = Agent()
    registry = ToolRegistry()
    executed_paths = []

    registry.register(
        "read_file",
        lambda file_path: executed_paths.append(file_path) or "read",
    )

    class PerActionAuthorizationEngine:
        def __init__(self):
            self.calls = []

        def authorize_proposal(self, proposal, **kwargs):
            self.calls.append(proposal["parameters"]["file_path"])
            return make_decision(
                DecisionType.ALLOW,
                proposal["parameters"],
            )

    engine = PerActionAuthorizationEngine()

    first = make_proposal(tmp_path / "first.txt")
    second = make_proposal(tmp_path / "second.txt")

    result_one = agent.authorize_and_execute(first, engine, registry)
    result_two = agent.authorize_and_execute(second, engine, registry)

    assert result_one["executed"] is True
    assert result_two["executed"] is True
    assert len(engine.calls) == 2
    assert len(executed_paths) == 2


def test_tampered_parameters_are_blocked_without_execution():
    agent = Agent()
    registry = ToolRegistry()
    calls = []

    registry.register(
        "read_file",
        lambda **kwargs: calls.append(kwargs),
    )

    engine = FakeAuthorizationEngine(
        make_decision(
            DecisionType.ALLOW,
            {"file_path": "project/approved.py"},
        )
    )

    tampered_proposal = make_proposal("project/secret.py")

    result = agent.authorize_and_execute(
        tampered_proposal, engine, registry
    )

    assert result["executed"] is False
    assert result["status"] == "BLOCK"
    assert calls == []


def test_tool_exception_is_reported_as_error():
    agent = Agent()
    registry = ToolRegistry()

    def failing_tool(**kwargs):
        raise RuntimeError("Simulated tool failure")

    registry.register("read_file", failing_tool)

    engine = FakeAuthorizationEngine(
        make_decision(
            DecisionType.ALLOW,
            {"file_path": "project/app.py"},
        )
    )

    result = agent.authorize_and_execute(
        make_proposal("project/app.py"), engine, registry
    )

    assert result["status"] == "ERROR"
    assert result["executed"] is True
