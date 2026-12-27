import json
import subprocess
from unittest.mock import patch

import pytest

from agent.tools.gemini_cli_adapter import GeminiCLIAdapter


def make_cli_response(proposal):
    return subprocess.CompletedProcess(
        args=["gemini"],
        returncode=0,
        stdout=json.dumps({"response": json.dumps(proposal)}),
        stderr="",
    )


from contextlib import ExitStack


def mock_gemini_cli(response):
    stack = ExitStack()
    stack.enter_context(
        patch("agent.tools.gemini_cli_adapter.shutil.which", return_value="node")
    )
    stack.enter_context(
        patch("agent.tools.gemini_cli_adapter.Path.is_file", return_value=True)
    )
    stack.enter_context(
        patch("agent.tools.gemini_cli_adapter.subprocess.run", return_value=response)
    )
    return stack


def test_valid_proposal_is_returned():
    proposal = {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "README.md"},
    }

    with mock_gemini_cli(make_cli_response(proposal)):
        result = GeminiCLIAdapter().propose(
            "Read README.md",
            ["read_file"],
        )

    assert result == proposal


def test_unknown_tool_is_rejected():
    proposal = {
        "tool_name": "delete_file",
        "action": "delete",
        "parameters": {"file_path": "README.md"},
    }

    with mock_gemini_cli(make_cli_response(proposal)):
        with pytest.raises(PermissionError):
            GeminiCLIAdapter().propose(
                "Read README.md",
                ["read_file"],
            )


def test_invalid_json_is_rejected():
    response = subprocess.CompletedProcess(
        args=["gemini"],
        returncode=0,
        stdout="not valid json",
        stderr="",
    )

    with mock_gemini_cli(response):
        with pytest.raises(ValueError):
            GeminiCLIAdapter().propose(
                "Read README.md",
                ["read_file"],
            )


def test_missing_proposal_fields_are_rejected():
    proposal = {
        "tool_name": "read_file",
        "action": "read",
    }

    with mock_gemini_cli(make_cli_response(proposal)):
        with pytest.raises(ValueError):
            GeminiCLIAdapter().propose(
                "Read README.md",
                ["read_file"],
            )


def test_cli_failure_is_reported():
    response = subprocess.CompletedProcess(
        args=["gemini"],
        returncode=1,
        stdout="",
        stderr="CLI failed",
    )

    with mock_gemini_cli(response):
        with pytest.raises(RuntimeError, match="Gemini CLI failed"):
            GeminiCLIAdapter().propose(
                "Read README.md",
                ["read_file"],
            )

from unittest.mock import Mock

from agent.tools.gemini_agent_runner import run_gemini_task


def test_gemini_runner_routes_proposal_through_agent():
    agent = Mock()
    agent.receive_task.return_value = {"policy": {"goal": "Read README"}}
    agent.execute_task_proposal.return_value = {
        "status": "ALLOW",
        "executed": True,
    }

    adapter = Mock()
    adapter.propose.return_value = {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "README.md"},
    }

    registry = Mock()
    registry.list_tools.return_value = [
        SimpleNamespace(name="read_file", function=lambda file_path: "content")
    ]

    result = run_gemini_task(
        agent=agent,
        task="Read README.md",
        tool_registry=registry,
        adapter=adapter,
    )

    agent.execute_task_proposal.assert_called_once()
    assert result["execution"]["executed"] is True


def test_gemini_runner_rejects_empty_tool_registry():
    agent = Mock()
    registry = Mock()
    registry.list_tools.return_value = []

    with pytest.raises(ValueError, match="No executable tools"):
        run_gemini_task(
            agent=agent,
            task="Read README.md",
            tool_registry=registry,
            adapter=Mock(),
        )

    agent.receive_task.assert_not_called()


def test_gemini_runner_does_not_execute_when_agent_blocks():
    agent = Mock()
    agent.receive_task.return_value = {"policy": {"goal": "Read README"}}
    agent.execute_task_proposal.return_value = {
        "status": "BLOCK",
        "executed": False,
    }

    adapter = Mock()
    adapter.propose.return_value = {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "README.md"},
    }

    registry = Mock()
    registry.list_tools.return_value = [
        SimpleNamespace(name="read_file", function=lambda file_path: "content")
    ]

    result = run_gemini_task(
        agent=agent,
        task="Read README.md",
        tool_registry=registry,
        adapter=adapter,
    )

    assert result["execution"]["executed"] is False
    agent.execute_task_proposal.assert_called_once()


from types import SimpleNamespace
def test_cli_uses_restricted_modes_and_receives_tool_descriptions():
    proposal = {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "README.md"},
    }

    with (
        patch(
            "agent.tools.gemini_cli_adapter.shutil.which",
            return_value="node",
        ),
        patch(
            "agent.tools.gemini_cli_adapter.Path.is_file",
            return_value=True,
        ),
        patch(
            "agent.tools.gemini_cli_adapter.subprocess.run",
            return_value=make_cli_response(proposal),
        ) as mock_run,
    ):
        result = GeminiCLIAdapter().propose(
            task="Read README.md",
            allowed_tools=["read_file"],
            tool_descriptions=[
                {
                    "name": "read_file",
                    "description": "Read a UTF-8 file within the workspace",
                }
            ],
        )

    assert result == proposal

    command = mock_run.call_args.args[0]
    prompt = command[command.index("-p") + 1]

    assert "--extensions" in command
    assert command[command.index("--extensions") + 1] == "none"
    assert "--sandbox" in command
    assert command[command.index("--approval-mode") + 1] == "plan"
    assert "Read a UTF-8 file within the workspace" in prompt
    assert mock_run.call_args.kwargs["shell"] is False
def test_gemini_runner_uses_real_authorization_engine():
    from agent.agent import Agent
    from agent.tools.tool_registry import ToolRegistry

    agent = Agent()
    calls = []

    policy = {
        "schema_version": "1.0",
        "original_instruction": "Read agent/agent.py. Do not modify files.",
        "goal": "Inspect the agent implementation",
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
        "task": "Read agent/agent.py",
        "policy": policy,
        "plan": [],
        "trajectory": [],
    }

    agent.receive_task = Mock(return_value=task_result)

    registry = ToolRegistry()
    registry.register(
        "read_file",
        lambda file_path: calls.append(file_path) or "mock file contents",
        description="Read a project file",
    )

    adapter = Mock()
    adapter.propose.return_value = {
        "tool_name": "read_file",
        "action": "read",
        "parameters": {"file_path": "agent/agent.py"},
    }

    result = run_gemini_task(
        agent=agent,
        task="Read agent/agent.py",
        tool_registry=registry,
        adapter=adapter,
    )

    assert result["execution"]["executed"] is True
    assert result["execution"]["status"] == "EXECUTED"
    assert calls == ["agent/agent.py"]
