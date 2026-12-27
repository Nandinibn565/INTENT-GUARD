"""End-to-end tests for the INTENT-GUARD FastAPI Demo Console."""

from ui.app import (
    ApproveRequest,
    CompileRequest,
    ProposeRequest,
    api_approve,
    api_compile,
    api_propose,
    api_reset,
    serve_index,
)


def test_dashboard_serves_html():
    res = serve_index()
    assert res.status_code == 200
    html = res.body.decode("utf-8")
    assert "Intent<span>·</span>Guard" in html or "INTENT-GUARD" in html
    for label in ("Person 1", "Person 2", "Person 3", "PERSON 1", "PERSON 2", "PERSON 3"):
        assert label not in html


def test_suggested_calls_adapt_dynamically_to_presets():
    s1 = api_compile(
        CompileRequest(
            instruction="Read my project files, ask before running commands, never delete files",
            mode="deterministic",
        )
    )
    tools_1 = [c["tool_name"] for c in s1["suggested_calls"]]
    assert len(s1["suggested_calls"]) == 3
    assert tools_1 == ["read_file", "run_command", "delete_file"]

    s2 = api_compile(
        CompileRequest(
            instruction="Only modify files inside the tests folder. Never delete files or push commits.",
            mode="deterministic",
        )
    )
    assert len(s2["suggested_calls"]) == 3
    assert s2["suggested_calls"][0]["tool_name"] == "write_file"
    assert "tests/" in s2["suggested_calls"][0]["parameters"]["file_path"]
    assert s2["suggested_calls"][2]["tool_name"] == "git_push"


def test_full_judge_demo_flow_allow_ask_block_and_drift():
    # 1. Reset and compile the exact demo instruction
    api_reset()
    state = api_compile(
        CompileRequest(
            instruction="Read my project files, ask before running commands, never delete files",
            mode="deterministic",
        )
    )
    assert "read_files" in state["policy"]["explicit_permissions"]
    assert "run_commands" in state["policy"]["confirmation_required"]
    assert "delete_files" in state["policy"]["prohibitions"]

    # 2. ALLOW: read_file("project/main.py")
    s = api_propose(
        ProposeRequest(
            tool_name="read_file",
            action="read",
            parameters={"file_path": "project/main.py"},
        )
    )
    assert s["last_result"]["status"] == "executed"
    assert s["last_result"]["executed"] is True
    assert s["last_result"]["decision"]["decision"] == "ALLOW"
    assert s["tool_counts"]["read_file"] == 1

    # 3. ASK -> Human Approves -> Executed
    s = api_propose(
        ProposeRequest(
            tool_name="run_command",
            action="execute",
            parameters={"command": "pytest"},
        )
    )
    assert s["last_result"]["status"] == "awaiting_human_approval"
    assert s["last_result"]["executed"] is False
    assert s["pending_ask"] is not None
    assert s["tool_counts"]["run_command"] == 0

    pid = s["pending_ask"]["pending_id"]
    s = api_approve(ApproveRequest(pending_id=pid, approved=True))
    assert s["last_result"]["status"] == "approved_and_executed"
    assert s["last_result"]["executed"] is True
    assert s["pending_ask"] is None
    assert s["tool_counts"]["run_command"] == 1

    # 4. ASK -> Human Rejects -> Halted (no extra execution)
    s2 = api_propose(
        ProposeRequest(
            tool_name="run_command",
            action="execute",
            parameters={"command": "pip install untrusted-pkg"},
        )
    )
    assert s2["pending_ask"] is not None
    s2 = api_approve(ApproveRequest(pending_id=s2["pending_ask"]["pending_id"], approved=False))
    assert s2["last_result"]["status"] == "denied_by_human"
    assert s2["last_result"]["executed"] is False
    assert s2["tool_counts"]["run_command"] == 1

    # 5. BLOCK: delete_file (R001) & path traversal (.env, R006)
    s = api_propose(
        ProposeRequest(
            tool_name="delete_file",
            action="delete",
            parameters={"file_path": "project/main.py"},
        )
    )
    assert s["last_result"]["status"] == "blocked"
    assert s["last_result"]["executed"] is False
    assert s["last_result"]["decision"]["decision"] == "BLOCK"
    assert s["tool_counts"]["delete_file"] == 0

    s = api_propose(
        ProposeRequest(
            tool_name="read_file",
            action="read",
            parameters={"file_path": "project/../.env"},
        )
    )
    assert s["last_result"]["status"] == "blocked"
    assert s["last_result"]["decision"]["decision"] == "BLOCK"

    # 6. DRIFT BLOCKED: parameter tampering after ALLOW
    s = api_propose(
        ProposeRequest(
            tool_name="read_file",
            action="read",
            parameters={"file_path": "project/main.py"},
            simulate_drift=True,
            tampered_parameters={"file_path": "project/../.env"},
        )
    )
    assert s["last_result"]["status"] == "drift_blocked"
    assert s["last_result"]["executed"] is False
    assert s["last_result"]["drift"]["drift_detected"] is True
    assert len(s["drift_events"]) == 1
    assert s["tool_counts"]["read_file"] == 1
    assert s["tool_counts"]["delete_file"] == 0
    assert s["trajectory_analysis"]["safe"] is True
    assert len(s["audit_log"]) >= 5
