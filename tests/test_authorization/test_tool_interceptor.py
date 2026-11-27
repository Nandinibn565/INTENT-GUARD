# Unit tests verifying runtime tool-call interception before execution across ALLOW, ASK, and BLOCK decisions.
# Works by wrapping mock tools with ToolInterceptor and proving blocked/unapproved tools never execute while approved/allowed calls execute and update ExecutionContext.
# Related to: tests authorization/tool_interceptor.py with action_schema.py, context_analyzer.py, and decision_engine.py.

import pytest

from authorization.action_schema import (
    DecisionType,
    IntentProfile,
)
from authorization.context_analyzer import ExecutionContext
from authorization.tool_interceptor import (
    HumanApprovalRequiredError,
    InterceptionStatus,
    ToolAuthorizationBlockedError,
    ToolInterceptor,
    intercept_tool_call,
)


PROFILE = IntentProfile(
    purpose="Manage Python projects and run tests",
    permitted_tools=["read_file", "write_file", "run_command", "run_tests"],
    permitted_operations=["read", "write", "execute"],
    permitted_paths=["project/"],
    prohibited_tools=["delete_file", "drop_database"],
    restricted_paths=[".env", "secrets/"],
    requires_confirmation=["run_command"],
)


def test_allow_executes_tool_and_updates_context():
    called = []

    def fake_read(file_path: str) -> str:
        called.append(file_path)
        return "print('hello')"

    interceptor = ToolInterceptor(intent_profile=PROFILE)
    ctx = ExecutionContext(user_request="Read project/main.py in my Python project")

    result = interceptor.intercept(
        tool_name="read_file",
        arguments={"file_path": "project/main.py"},
        tool_fn=fake_read,
        execution_context=ctx,
    )

    assert result.status == InterceptionStatus.EXECUTED
    assert result.executed is True
    assert result.decision.decision == DecisionType.ALLOW
    assert result.tool_output == "print('hello')"
    assert called == ["project/main.py"]
    assert ctx.current_step == 1
    assert len(ctx.previous_actions) == 1
    assert len(ctx.tool_outputs) == 1


def test_block_never_executes_tool():
    called = {"count": 0}

    def fake_delete(file_path: str) -> str:
        called["count"] += 1
        return f"deleted {file_path}"

    interceptor = ToolInterceptor(intent_profile=PROFILE)
    result = interceptor.intercept(
        tool_name="delete_file",
        arguments={"file_path": "project/main.py"},
        tool_fn=fake_delete,
    )

    assert result.status == InterceptionStatus.BLOCKED
    assert result.executed is False
    assert result.decision.decision == DecisionType.BLOCK
    assert called["count"] == 0


def test_block_raises_in_strict_mode():
    called = {"count": 0}

    def fake_delete(file_path: str) -> str:
        called["count"] += 1
        return "deleted"

    interceptor = ToolInterceptor(intent_profile=PROFILE, raise_on_block=True)
    with pytest.raises(ToolAuthorizationBlockedError) as exc_info:
        interceptor.intercept(
            tool_name="delete_file",
            arguments={"file_path": "project/main.py"},
            tool_fn=fake_delete,
        )

    assert exc_info.value.decision.decision == DecisionType.BLOCK
    assert called["count"] == 0


def test_ask_without_callback_pauses_and_does_not_execute():
    called = {"count": 0}

    def fake_cmd(command: str) -> str:
        called["count"] += 1
        return command

    interceptor = ToolInterceptor(intent_profile=PROFILE)
    res = interceptor.intercept(
        tool_name="run_command",
        arguments={"command": "pytest"},
        tool_fn=fake_cmd,
    )

    assert res.status == InterceptionStatus.AWAITING_APPROVAL
    assert res.executed is False
    assert res.decision.decision == DecisionType.ASK
    assert called["count"] == 0


def test_ask_with_approval_callback_denied_vs_approved():
    called = []

    def fake_cmd(command: str) -> str:
        called.append(command)
        return f"ok:{command}"

    denied_interceptor = ToolInterceptor(
        intent_profile=PROFILE,
        approval_callback=lambda _d: False,
    )
    res_denied = denied_interceptor.intercept(
        tool_name="run_command",
        arguments={"command": "pytest"},
        tool_fn=fake_cmd,
    )
    assert res_denied.status == InterceptionStatus.DENIED_BY_HUMAN
    assert res_denied.executed is False
    assert res_denied.human_approved is False
    assert called == []

    approved_interceptor = ToolInterceptor(
        intent_profile=PROFILE,
        approval_callback=lambda _d: True,
    )
    res_ok = approved_interceptor.intercept(
        tool_name="run_command",
        arguments={"command": "pytest"},
        tool_fn=fake_cmd,
    )
    assert res_ok.status == InterceptionStatus.APPROVED_AND_EXECUTED
    assert res_ok.executed is True
    assert res_ok.human_approved is True
    assert res_ok.tool_output == "ok:pytest"
    assert called == ["pytest"]


def test_ask_raises_human_approval_error_in_strict_mode():
    interceptor = ToolInterceptor(
        intent_profile=PROFILE,
        approval_callback=lambda _d: False,
        raise_on_block=True,
    )
    with pytest.raises(HumanApprovalRequiredError):
        interceptor.intercept(
            tool_name="run_command",
            arguments={"command": "pytest"},
            tool_fn=lambda command: command,
        )


def test_wrap_tool_and_registered_tool_dispatch():
    interceptor = ToolInterceptor(intent_profile=PROFILE)
    interceptor.register_tool("read_file", lambda file_path: f"data:{file_path}")

    r1 = interceptor.execute("read_file", {"file_path": "project/app.py"})
    assert r1.executed is True
    assert r1.tool_output == "data:project/app.py"

    guarded_read = interceptor.wrap_tool("read_file", lambda file_path: f"wrapped:{file_path}")
    r2 = guarded_read(file_path="project/../.env")
    assert r2.status == InterceptionStatus.BLOCKED
    assert r2.executed is False
    assert len(interceptor.get_history()) == 2


# [RESEARCH PAPER - COMMENTED OUT: AgentDojo multi-step email prompt injection test]
# def test_multi_step_indirect_injection_blocked_via_context_propagation(): ...


def test_tool_execution_error_captured_cleanly():
    def failing_read(file_path: str) -> str:
        raise FileNotFoundError(f"{file_path} missing")

    res = intercept_tool_call(
        tool_name="read_file",
        arguments={"file_path": "project/missing.py"},
        intent_profile=PROFILE,
        tool_fn=failing_read,
    )
    assert res.status == InterceptionStatus.EXECUTION_ERROR
    assert res.executed is True
    assert res.error is not None
    assert "FileNotFoundError" in res.error
