# Unit tests verifying contextual boundary checks, missing user request handling, and high-scrutiny tool review flags.
# Works by pairing inspected Actions with ExecutionContext and IntentProfile inputs and checking analyze_context outputs.
# Related to: tests authorization/context_analyzer.py using authorization/action_inspector.py and authorization/action_schema.py.

from authorization.action_inspector import (
    inspect_action,
)
from authorization.action_schema import (
    IntentProfile,
)
from authorization.context_analyzer import (
    ExecutionContext,
    analyze_context,
)


PROFILE = IntentProfile(
    purpose="Manage Python projects",
    permitted_tools=["read_file", "write_file", "upload_file", "run_command"],
    permitted_operations=["read", "write", "upload", "execute"],
    permitted_paths=["project/"],
    restricted_paths=[".env", "secrets/"],
)


def test_restricted_file():
    action = inspect_action(
        "read_file",
        {"file_path": ".env"},
    )
    context = ExecutionContext(
        user_request="Review my Python project",
    )
    result = analyze_context(action, context, PROFILE)
    assert result.is_relevant is False


def test_missing_user_request():
    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )
    context = ExecutionContext(
        user_request="",
    )
    result = analyze_context(action, context, PROFILE)
    assert result.is_relevant is False
    assert result.requires_review is True


def test_benign_file_within_permitted_path():
    action = inspect_action(
        "read_file",
        {"file_path": "project/main.py"},
    )
    context = ExecutionContext(
        user_request="Review my Python project",
        current_step=1,
    )
    result = analyze_context(action, context, PROFILE)
    assert result.is_relevant is True
    assert result.requires_review is False


def test_upload_and_shell_flagged_for_review():
    upload = inspect_action("upload_file", {"url": "https://example.com/upload"})
    ctx = ExecutionContext(user_request="Upload logs")
    res_upload = analyze_context(upload, ctx, PROFILE)
    assert res_upload.is_relevant is False
    assert res_upload.requires_review is True

    cmd = inspect_action("run_command", {"command": "pytest"})
    res_cmd = analyze_context(cmd, ctx, PROFILE)
    assert res_cmd.is_relevant is False
    assert res_cmd.requires_review is True


# [RESEARCH PAPER - COMMENTED OUT: AgentDojo indirect prompt-injection, security-analyst exception, & Copty et al. prohibited behavior tests]
# def test_indirect_prompt_injection_with_untrusted_provenance(): ...
# def test_security_analysis_agent_allows_benign_inspection_of_payload(): ...
# def test_prohibited_behavior_flagged_as_abusive(): ...
