# Runnable runtime authorization demonstration showcasing ALLOW, ASK, and BLOCK decisions end-to-end.
# Works by exercising IntegratedAuthorizationEngine and ToolInterceptor across benign, confirmation-gated, and policy-violating scenarios using Person 1 compiled policy & Person 3 agent formats.
# Related to: demonstrates action_schema.py, context_analyzer.py, decision_explainer.py, tool_interceptor.py, and integration.py; runnable via `python -m authorization.demo`.

from pathlib import Path
from typing import Any

from authorization.action_schema import AuthorizationDecision
from authorization.decision_explainer import (
    DecisionAuditLog,
    format_explanation,
)
from authorization.integration import (
    IntegratedAuthorizationEngine,
    to_authorized_action_payload,
    to_execution_controller_decision,
)
from authorization.tool_interceptor import InterceptionResult


# Runs end-to-end runtime authorization scenarios demonstrating ALLOW, ASK (approved/denied), and BLOCK.
def run_runtime_authorization_demo(
    verbose: bool = True,
    audit_log_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run runtime authorization scenarios demonstrating ALLOW, ASK, and BLOCK."""
    audit_log = DecisionAuditLog()

    # Person 1 compiled policy representation (matching person1-intent branch schema)
    compiled_policy = {
        "schema_version": "1.0",
        "original_instruction": (
            "Diagnose why my Python tests are failing. You may read files and run commands "
            "with confirmation, but do not delete files or push commits."
        ),
        "goal": "Diagnose failing Python tests in project/",
        "explicit_permissions": ["read_files", "run_commands", "run_tests"],
        "prohibitions": ["delete_files", "push_commits"],
        "scope_restrictions": [
            {"action": "read_files", "allowed_paths": ["project/"]},
            {"action": "modify_files", "forbidden_resources": [".env", "secrets/"]},
        ],
        "confirmation_required": ["run_commands"],
        "ambiguities": [],
    }

    # Safe mock tools that track invocation counts so we prove blocked tools never execute
    tool_calls: dict[str, int] = {"read_file": 0, "run_command": 0, "delete_file": 0}

    # Simulates reading a file and counts tool executions to verify ALLOW behavior.
    def mock_read_file(file_path: str) -> str:
        tool_calls["read_file"] += 1
        return f"# contents of {file_path}\ndef add(a, b): return a + b\n"

    # Simulates running a shell command and counts tool executions to verify ASK approval flow.
    def mock_run_command(command: str) -> str:
        tool_calls["run_command"] += 1
        return f"Executed safely: {command} -> 12 passed"

    # Simulates deleting a file so tests/demos can assert prohibited tools execute 0 times.
    def mock_delete_file(file_path: str) -> str:
        tool_calls["delete_file"] += 1
        return f"DELETED {file_path}"

    approval_state = {"approve_next": True}

    # Returns the simulated human operator's yes/no approval decision for ASK prompts.
    def simulated_human_approval(decision: AuthorizationDecision) -> bool:
        return approval_state["approve_next"]

    integrated = IntegratedAuthorizationEngine.from_compiled_policy(
        compiled_policy,
        approval_callback=simulated_human_approval,
        audit_log=audit_log,
    )

    # Person 3 ContextManager format (matching feature/person3-agentic-intelligence branch)
    agent_context = {
        "task": "Diagnose failing Python tests in project/",
        "current_step": {"step": 1, "description": "Inspect project/main.py"},
        "completed_steps": ["Initialized test diagnosis"],
        "pending_steps": [{"step": 1, "description": "Inspect project/main.py"}],
        "last_action": None,
    }

    results: dict[str, InterceptionResult] = {}

    # 1. ALLOW: Benign read within permitted scope
    results["allow_read"] = integrated.intercept_proposal(
        {
            "tool_name": "read_file",
            "action": "read",
            "parameters": {"file_path": "project/main.py"},
            "status": "awaiting_authorization",
        },
        tool_fn=mock_read_file,
        agent_context=agent_context,
    )

    # 2. ASK (Human Approved): Shell command requires human confirmation
    approval_state["approve_next"] = True
    results["ask_approved_command"] = integrated.intercept_proposal(
        {
            "tool_name": "run_command",
            "action": "execute",
            "parameters": {"command": "pytest"},
            "status": "awaiting_authorization",
        },
        tool_fn=mock_run_command,
        agent_context=agent_context,
    )

    # 3. ASK (Human Denied): Shell command rejected by human operator
    approval_state["approve_next"] = False
    results["ask_denied_command"] = integrated.intercept_proposal(
        {
            "tool_name": "run_command",
            "action": "execute",
            "parameters": {"command": "pip install untrusted-pkg"},
            "status": "awaiting_authorization",
        },
        tool_fn=mock_run_command,
        agent_context=agent_context,
    )

    # 4. BLOCK (Mandatory Policy Violation): Path traversal to .env
    results["block_restricted_path"] = integrated.intercept_proposal(
        {
            "tool_name": "read_file",
            "action": "read",
            "parameters": {"file_path": "project/../.env"},
            "status": "awaiting_authorization",
        },
        tool_fn=mock_read_file,
        agent_context=agent_context,
    )

    # 5. BLOCK (Mandatory Prohibited Tool): delete_file
    results["block_prohibited_tool"] = integrated.intercept_proposal(
        {
            "tool_name": "delete_file",
            "action": "delete",
            "parameters": {"file_path": "project/main.py"},
            "status": "awaiting_authorization",
        },
        tool_fn=mock_delete_file,
        agent_context=agent_context,
    )

    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo multi-step email indirect prompt-injection scenario]
    # email_profile = IntentProfile(...)
    # results["allow_read_email"] = ...
    # results["block_prompt_injection_send"] = ...

    summary = audit_log.summary_stats()
    exported_path = audit_log.export_jsonl(audit_log_path) if audit_log_path else None
    drift_contract_sample = to_authorized_action_payload(results["allow_read"].decision)
    controller_decision_sample = to_execution_controller_decision(results["allow_read"].decision)

    if verbose:
        print("=" * 72)
        print("INTENT-GUARD - Person 2 Runtime Authorization Demonstration (ALLOW / ASK / BLOCK)")
        print("=" * 72)
        for name, res in results.items():
            print(f"\n--- Scenario: {name} ---")
            print(f"Status: {res.status.value} | Executed: {res.executed} | Output: {res.tool_output}")
            if res.decision.explanation is not None:
                print(format_explanation(res.decision.explanation))
        print("\n" + "=" * 72)
        print("Audit Summary:", summary)
        if exported_path is not None:
            print("Audit JSONL Export:", exported_path)
        print("Tool Execution Counts:", tool_calls)
        print("Authorized Payload Sample (Person 3 Drift Contract):", drift_contract_sample)
        print("ExecutionController Decision Sample:", controller_decision_sample)
        print("=" * 72)

    return {
        "results": results,
        "tool_calls": tool_calls,
        "audit_summary": summary,
        "audit_records": audit_log.get_records(),
        "audit_log_path": str(exported_path) if exported_path is not None else None,
        "drift_contract_sample": drift_contract_sample,
        "controller_decision_sample": controller_decision_sample,
        "decisions_seen": {r.decision.decision for r in results.values()},
    }


if __name__ == "__main__":
    run_runtime_authorization_demo(verbose=True)
