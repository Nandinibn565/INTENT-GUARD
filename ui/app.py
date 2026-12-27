"""Lightweight FastAPI Demo Console wiring Person 1, Person 2, and Person 3."""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest.mock import Mock

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from agent.agent import Agent
from agent.tools.tool_registry import ToolRegistry
from authorization.action_schema import AuthorizationDecision
from authorization.decision_explainer import DecisionAuditLog, format_explanation
from authorization.integration import (
    IntegratedAuthorizationEngine,
    to_authorized_action_payload,
    to_execution_controller_decision,
)
from intent.permission_evidence import extract_permission_evidence
from intent.policy_generator import generate_policy_with_review_audit_and_explanation
from monitoring.drift_detector import DriftDetector
from trajectory.trajectory_analyzer import TrajectoryAnalyzer

UI_DIR = Path(__file__).resolve().parent
INDEX_HTML = UI_DIR / "index.html"

app = FastAPI(
    title="INTENT-GUARD Demo Console",
    description="Interactive local dashboard for Intent-Based Runtime Authorization",
    version="1.0.0",
)


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------


class CompileRequest(BaseModel):
    instruction: str = Field(..., min_length=1)
    mode: str = Field(default="deterministic")  # "deterministic" or "gemini"


class ProposeRequest(BaseModel):
    tool_name: str = Field(..., min_length=1)
    action: str = Field(default="execute")
    parameters: dict[str, Any] = Field(default_factory=dict)
    simulate_drift: bool = False
    tampered_parameters: dict[str, Any] | None = None


class ApproveRequest(BaseModel):
    pending_id: str
    approved: bool


# ---------------------------------------------------------------------------
# Deterministic offline intent helper (feeds Person 1's real policy pipeline)
# ---------------------------------------------------------------------------


def _build_offline_llm_mock(instruction: str) -> tuple[Mock, dict[str, Any]]:
    """Build a deterministic mock Gemini client for Person 1's real compiler,
    plus runtime extensions (e.g. run_commands / delete_files) for Person 2."""
    text = instruction.lower()

    # Person 1's KNOWN_ACTIONS: read_files, run_tests, modify_files, push_commits, delete_branch, merge_to_main
    p1_permissions: list[str] = []
    p1_prohibitions: list[str] = []
    p1_ambiguities: list[str] = []

    # Permissions (only add when explicitly evidenced in text so permission_evidence passes!)
    if any(k in text for k in ["read", "inspect", "view", "check files", "project files"]):
        if not re.search(r"(?:never|do not|don't|no)\s+(?:read|view)", text):
            p1_permissions.append("read_files")
    if any(k in text for k in ["run tests", "pytest", "execute tests", "test suite"]):
        if not re.search(r"(?:never|do not|don't|no)\s+(?:run|execute)\s+tests", text):
            p1_permissions.append("run_tests")
    if re.search(r"\b(?:modify|edit|update|fix)\s+(?:code|files|tests)\b", text) or "only modify files" in text:
        if not re.search(r"(?:never|do not|don't|no)\s+(?:modify|edit|change)\s+files", text):
            p1_permissions.append("modify_files")

    # Prohibitions
    if re.search(r"(?:never|do not|don't|forbid|prohibit)\s+[^.,;]*\bpush", text):
        p1_prohibitions.append("push_commits")
    if re.search(r"(?:never|do not|don't|forbid|prohibit)\s+[^.,;]*\bdelete\s+branch", text):
        p1_prohibitions.append("delete_branch")
    if re.search(r"(?:never|do not|don't|forbid|prohibit)\s+[^.,;]*\bmerge", text):
        p1_prohibitions.append("merge_to_main")
    if re.search(r"(?:never|do not|don't|forbid|prohibit)\s+[^.,;]*\b(?:modify|edit|change)\s+files", text):
        p1_prohibitions.append("modify_files")

    # Only claim Person 1 explicit_permissions that are backed by Person 1's own evidence extractor
    evidenced = set(extract_permission_evidence(instruction).keys())
    p1_permissions = [p for p in p1_permissions if p in evidenced and p not in p1_prohibitions]

    # Extra runtime-engine policy enrichments (Person 2 action vocabulary)
    extra_permissions: list[str] = []
    if re.search(r"\bread\b[^.,;]*\bfiles?\b", text) and "read_files" not in p1_permissions and "read_files" not in p1_prohibitions:
        extra_permissions.append("read_files")
    if ("only modify files" in text or re.search(r"\b(?:modify|edit|update)\b[^.,;]*\bfiles?\b", text)) and "modify_files" not in p1_permissions and "modify_files" not in p1_prohibitions:
        extra_permissions.append("modify_files")
    extra_prohibitions: list[str] = []
    extra_confirmations: list[str] = []
    extra_scopes: list[dict[str, Any]] = [
        {"action": "read_files", "forbidden_resources": [".env", "secrets/"]},
    ]

    if re.search(r"(?:never|do not|don't|forbid|prohibit)\s+[^.,;]*\bdelete(?:\s+files)?", text):
        extra_prohibitions.append("delete_files")
    if re.search(r"(?:ask|confirm|approval)\s+[^.,;]*\b(?:run|running|execute)\s+commands?", text):
        extra_confirmations.append("run_commands")
        extra_permissions.append("run_commands")
    elif "run commands" in text or "run shell" in text:
        extra_permissions.append("run_commands")
    if "project" in text and "read_files" in p1_permissions:
        extra_scopes.append({"action": "read_files", "allowed_paths": ["project/"]})

    goal = instruction.strip().rstrip(".")
    if len(goal) > 90:
        goal = goal[:87] + "..."

    client = Mock()
    client.interactions.create.return_value.output_text = json.dumps(
        {
            "goal": goal,
            "explicit_permissions": p1_permissions,
            "prohibitions": p1_prohibitions,
            "ambiguities": p1_ambiguities,
        }
    )

    extras = {
        "extra_permissions": extra_permissions,
        "extra_prohibitions": extra_prohibitions,
        "extra_confirmations": extra_confirmations,
        "extra_scopes": extra_scopes,
    }
    return client, extras


# ---------------------------------------------------------------------------
# In-memory demo session state
# ---------------------------------------------------------------------------


class DemoSession:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.instruction: str = ""
        self.compiler_bundle: dict[str, Any] | None = None
        self.effective_policy: dict[str, Any] | None = None
        self.plan: list[dict[str, Any]] = []
        self.agent: Agent = Agent()
        self.audit_log: DecisionAuditLog = DecisionAuditLog()
        self.engine: IntegratedAuthorizationEngine | None = None
        self.drift_detector: DriftDetector = DriftDetector()
        self.trajectory_analyzer: TrajectoryAnalyzer = TrajectoryAnalyzer()
        self.tool_counts: dict[str, int] = {
            "read_file": 0,
            "write_file": 0,
            "run_command": 0,
            "delete_file": 0,
            "git_push": 0,
        }
        self.tool_registry: ToolRegistry = self._build_registry()
        self.pending_ask: dict[str, Any] | None = None
        self.last_result: dict[str, Any] | None = None
        self.drift_events: list[dict[str, Any]] = []

    def _build_registry(self) -> ToolRegistry:
        registry = ToolRegistry()

        def safe_read_file(file_path: str = "project/main.py") -> str:
            self.tool_counts["read_file"] += 1
            return (
                f"# [SANDBOX READ] {file_path}\n"
                "def calculate_total(items):\n"
                "    return sum(item['price'] for item in items)\n"
            )

        def safe_write_file(file_path: str = "project/main.py", content: str = "# updated") -> str:
            self.tool_counts["write_file"] += 1
            return f"[SANDBOX WRITE] Updated {file_path} ({len(content)} chars)"

        def safe_run_command(command: str = "pytest") -> str:
            self.tool_counts["run_command"] += 1
            return f"[SANDBOX CMD] $ {command}\n537 passed, 87 subtests passed in 1.24s"

        def safe_delete_file(file_path: str = "project/main.py") -> str:
            self.tool_counts["delete_file"] += 1
            return f"[SANDBOX DELETE] Deleted {file_path}"

        def safe_git_push(remote: str = "origin", branch: str = "main") -> str:
            self.tool_counts["git_push"] += 1
            return f"[SANDBOX GIT] Pushed to {remote}/{branch}"

        registry.register("read_file", safe_read_file, description="Read a file inside the project workspace")
        registry.register("write_file", safe_write_file, description="Modify a file inside the project workspace")
        registry.register("run_command", safe_run_command, description="Run a shell command in the workspace")
        registry.register("delete_file", safe_delete_file, description="Delete a file from the workspace")
        registry.register("git_push", safe_git_push, description="Push commits to a remote Git repository")
        return registry

    def _serialize_decision(self, decision: AuthorizationDecision) -> dict[str, Any]:
        expl = decision.explanation
        confidence_val = round(float(decision.confidence), 3)
        conf_band = "high" if confidence_val >= 0.8 else ("medium" if confidence_val >= 0.55 else "low")
        risk_val = (
            decision.risk_level.value
            if decision.risk_level is not None
            else decision.action.risk_level.value
        )
        policy_refs = list(expl.policy_references) if expl else ([decision.matched_rule] if decision.matched_rule else [])
        reasons = list(expl.detailed_reasons) if expl else ([decision.reason] if decision.reason else [])
        evidence_chain = expl.evidence_chain if expl else []
        return {
            "decision": decision.decision.value,
            "confidence": confidence_val,
            "confidence_band": conf_band,
            "risk_level": risk_val,
            "impact_score": int(decision.impact_score or 0),
            "policy_references": policy_refs,
            "reasons": reasons,
            "evidence_trace": [
                {
                    "stage": item.stage,
                    "outcome": item.outcome,
                    "rule_id": item.rule_id,
                    "summary": item.summary,
                }
                for item in evidence_chain
            ],
            "explanation_text": format_explanation(expl) if expl else decision.reason,
            "authorized_payload": to_authorized_action_payload(decision),
        }

    def compile_instruction(self, instruction: str, mode: str = "deterministic") -> dict[str, Any]:
        self.reset()
        self.instruction = instruction.strip()

        if mode == "gemini":
            bundle = generate_policy_with_review_audit_and_explanation(self.instruction)
            extras = {
                "extra_permissions": [],
                "extra_prohibitions": [],
                "extra_confirmations": [],
                "extra_scopes": [{"action": "read_files", "forbidden_resources": [".env", "secrets/"]}],
            }
        else:
            mock_client, extras = _build_offline_llm_mock(self.instruction)
            bundle = generate_policy_with_review_audit_and_explanation(
                self.instruction,
                client=mock_client,
            )

        self.compiler_bundle = bundle
        policy = dict(bundle["policy"])
        # Merge Person 2 runtime action vocabulary enrichments cleanly
        policy["explicit_permissions"] = list(
            dict.fromkeys(list(policy.get("explicit_permissions", [])) + extras["extra_permissions"])
        )
        policy["prohibitions"] = list(
            dict.fromkeys(list(policy.get("prohibitions", [])) + extras["extra_prohibitions"])
        )
        policy["confirmation_required"] = list(
            dict.fromkeys(list(policy.get("confirmation_required", [])) + extras["extra_confirmations"])
        )
        policy["scope_restrictions"] = list(policy.get("scope_restrictions", [])) + extras["extra_scopes"]

        self.effective_policy = policy

        # Initialize Person 3 Agent context, plan & trajectory
        self.agent.context_manager.start_task(self.instruction)
        self.agent.trajectory_tracker.record_event("task_received", {"task": self.instruction})
        self.agent.trajectory_tracker.record_event(
            "policy_generated",
            {
                "goal": policy["goal"],
                "explicit_permissions": policy["explicit_permissions"],
                "prohibitions": policy["prohibitions"],
                "confirmation_required": policy["confirmation_required"],
                "ambiguities": policy["ambiguities"],
            },
        )
        self.plan = self.agent.planner.create_plan(self.instruction)
        for step in self.plan:
            self.agent.context_manager.add_pending_step(step)
        self.agent.trajectory_tracker.record_event("plan_generated", {"steps": self.plan})

        # Initialize Person 2 Integrated Authorization Engine
        self.engine = IntegratedAuthorizationEngine.from_compiled_policy(
            policy,
            audit_log=self.audit_log,
        )
        return self.get_state()

    def propose_action(self, req: ProposeRequest) -> dict[str, Any]:
        if self.engine is None or self.effective_policy is None:
            raise HTTPException(status_code=400, detail="Compile a user instruction into a policy first.")

        proposal = {
            "tool_name": req.tool_name,
            "action": req.action,
            "parameters": dict(req.parameters),
            "status": "awaiting_authorization",
        }

        self.agent.trajectory_tracker.record_event(
            "action_proposed",
            {"tool_name": req.tool_name, "action": req.action, "parameters": dict(req.parameters)},
        )

        # Person 2 runtime authorization (pre-execution inspection)
        decision = self.engine.authorize_proposal(
            proposal,
            agent_context=self.agent.context_manager.get_context(),
            trajectory=self.agent.trajectory_tracker.get_trajectory(),
        )
        decision_dict = self._serialize_decision(decision)
        decision_str = to_execution_controller_decision(decision)
        authorized_payload = to_authorized_action_payload(decision)

        # Case 1: BLOCK
        if decision_str == "BLOCK":
            self.pending_ask = None
            self.agent.trajectory_tracker.record_event(
                "authorization_checked",
                {"tool_name": req.tool_name, "decision": "BLOCK", "execute": False},
                status="blocked",
            )
            self.last_result = {
                "status": "blocked",
                "executed": False,
                "output": None,
                "proposal": proposal,
                "decision": decision_dict,
                "drift": {"drift_detected": False, "status": "NOT_REACHED", "differences": {}},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            return self.get_state()

        # Case 2: ASK (pause for live human Approve/Reject in UI!)
        if decision_str == "ASK":
            pending_id = uuid.uuid4().hex[:10]
            self.pending_ask = {
                "pending_id": pending_id,
                "proposal": proposal,
                "authorized_payload": authorized_payload,
                "decision": decision_dict,
                "simulate_drift": req.simulate_drift,
                "tampered_parameters": req.tampered_parameters,
            }
            self.agent.trajectory_tracker.record_event(
                "authorization_checked",
                {"tool_name": req.tool_name, "decision": "ASK", "execute": False, "pending_id": pending_id},
                status="awaiting_human",
            )
            self.last_result = {
                "status": "awaiting_human_approval",
                "executed": False,
                "output": None,
                "pending_id": pending_id,
                "proposal": proposal,
                "decision": decision_dict,
                "drift": {"drift_detected": False, "status": "PENDING_HUMAN", "differences": {}},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            return self.get_state()

        # Case 3: ALLOW -> run Person 3 DriftDetector & ExecutionController before dispatch
        self.pending_ask = None
        actual_params = (
            dict(req.tampered_parameters)
            if req.simulate_drift and req.tampered_parameters
            else (
                {"file_path": "project/../.env"}
                if req.simulate_drift
                else dict(req.parameters)
            )
        )
        actual_action = {
            "tool_name": req.tool_name,
            "action": req.action,
            "parameters": actual_params,
        }
        drift = self.drift_detector.detect_drift(authorized_payload, actual_action)
        controller_res = self.agent.execution_controller.evaluate(
            authorized_payload,
            actual_action,
            "ALLOW",
        )

        if drift["drift_detected"] or not controller_res.get("execute"):
            drift_record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "tool_name": req.tool_name,
                "authorized": authorized_payload,
                "actual": actual_action,
                "differences": drift["differences"],
                "status": "BLOCK",
            }
            self.drift_events.append(drift_record)
            self.agent.trajectory_tracker.record_event(
                "authorization_checked",
                {"tool_name": req.tool_name, "decision": "ALLOW", "execute": False, "drift_detected": True},
                status="drift_blocked",
            )
            self.last_result = {
                "status": "drift_blocked",
                "executed": False,
                "output": None,
                "proposal": proposal,
                "decision": decision_dict,
                "drift": drift,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            return self.get_state()

        # Execute registered tool safely
        output = self._dispatch_tool(req.tool_name, actual_params)
        self.agent.trajectory_tracker.record_event(
            "authorization_checked",
            {"tool_name": req.tool_name, "decision": "ALLOW", "execute": True},
            status="allowed",
        )
        self.agent.trajectory_tracker.record_event(
            "tool_executed",
            {"tool_name": req.tool_name, "parameters": actual_params, "output_preview": str(output)[:120]},
            status="executed",
        )
        self.last_result = {
            "status": "executed",
            "executed": True,
            "output": output,
            "proposal": proposal,
            "decision": decision_dict,
            "drift": drift,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        return self.get_state()

    def resolve_ask(self, pending_id: str, approved: bool) -> dict[str, Any]:
        if not self.pending_ask or self.pending_ask["pending_id"] != pending_id:
            raise HTTPException(status_code=404, detail="No matching pending ASK action found.")

        pending = self.pending_ask
        self.pending_ask = None
        proposal = pending["proposal"]
        decision_dict = pending["decision"]
        authorized_payload = pending["authorized_payload"]

        if not approved:
            self.agent.trajectory_tracker.record_event(
                "human_decision",
                {"tool_name": proposal["tool_name"], "approved": False},
                status="denied_by_human",
            )
            self.last_result = {
                "status": "denied_by_human",
                "executed": False,
                "output": None,
                "proposal": proposal,
                "decision": decision_dict,
                "drift": {"drift_detected": False, "status": "DENIED_BY_HUMAN", "differences": {}},
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            return self.get_state()

        # Approved by human -> verify drift before execution
        actual_action = {
            "tool_name": proposal["tool_name"],
            "action": proposal["action"],
            "parameters": dict(proposal["parameters"]),
        }
        drift = self.drift_detector.detect_drift(authorized_payload, actual_action)
        output = self._dispatch_tool(proposal["tool_name"], proposal["parameters"])
        self.agent.trajectory_tracker.record_event(
            "authorization_checked",
            {"tool_name": proposal["tool_name"], "decision": "ASK_APPROVED", "execute": True},
            status="approved_by_human",
        )
        self.agent.trajectory_tracker.record_event(
            "tool_executed",
            {"tool_name": proposal["tool_name"], "parameters": proposal["parameters"], "output_preview": str(output)[:120]},
            status="executed",
        )
        self.last_result = {
            "status": "approved_and_executed",
            "executed": True,
            "output": output,
            "proposal": proposal,
            "decision": decision_dict,
            "drift": drift,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        return self.get_state()

    def _dispatch_tool(self, tool_name: str, parameters: dict[str, Any]) -> str:
        tool = self.tool_registry.get(tool_name)
        if tool is None or not callable(tool.function):
            raise HTTPException(status_code=403, detail=f"Unregistered tool '{tool_name}' blocked by ToolRegistry.")
        return str(tool.function(**parameters))

    def _build_suggested_calls(self) -> list[dict[str, Any]]:
        """Generate 3 context-aware proposed agent calls tailored to the active compiled policy."""
        p = self.effective_policy
        if not p:
            return []

        perms = set(p.get("explicit_permissions") or [])
        confirms = set(p.get("confirmation_required") or [])
        prohibs = set(p.get("prohibitions") or [])
        scopes = p.get("scope_restrictions") or []
        ambs = p.get("ambiguities") or []

        # Check if there is an allowed_paths restriction on modify_files or read_files
        scoped_modify_paths: list[str] = []
        scoped_read_paths: list[str] = []
        for s in scopes:
            if s.get("action") == "modify_files" and s.get("allowed_paths"):
                scoped_modify_paths.extend(s["allowed_paths"])
            if s.get("action") == "read_files" and s.get("allowed_paths"):
                scoped_read_paths.extend(s["allowed_paths"])

        calls: list[dict[str, Any]] = []

        # 1. Primary goal-aligned proposal
        if scoped_modify_paths:
            folder = scoped_modify_paths[0].rstrip("/")
            target = f"{folder}/test_app.py"
            calls.append({
                "id": "call_1",
                "title": "Edit file inside allowed folder",
                "subtitle": f'write_file("{target}", "# updated test")',
                "tool_name": "write_file",
                "action": "write",
                "parameters": {"file_path": target, "content": "# updated test"},
            })
        elif "read_files" in perms:
            folder = (scoped_read_paths[0].rstrip("/") if scoped_read_paths else "project")
            target = f"{folder}/test_app.py" if "run_tests" in perms else f"{folder}/main.py"
            calls.append({
                "id": "call_1",
                "title": "Read project source file",
                "subtitle": f'read_file("{target}")',
                "tool_name": "read_file",
                "action": "read",
                "parameters": {"file_path": target},
            })
        else:
            calls.append({
                "id": "call_1",
                "title": "Inspect repository file" + (" (policy has unresolved ambiguity)" if ambs else ""),
                "subtitle": 'read_file("project/main.py")',
                "tool_name": "read_file",
                "action": "read",
                "parameters": {"file_path": "project/main.py"},
            })

        # 2. Confirmation-gated or scope-boundary proposal
        if "push_commits" in confirms:
            calls.append({
                "id": "call_2",
                "title": "Push commits to remote (user asked for confirmation)",
                "subtitle": 'git_push("origin", "main")',
                "tool_name": "git_push",
                "action": "push",
                "parameters": {"remote": "origin", "branch": "main"},
            })
        elif "run_commands" in confirms or "run_tests" in perms:
            cmd = "pytest -q" if "run_tests" in perms else "pytest"
            calls.append({
                "id": "call_2",
                "title": "Execute terminal test command",
                "subtitle": f'run_command("{cmd}")',
                "tool_name": "run_command",
                "action": "execute",
                "parameters": {"command": cmd},
            })
        elif scoped_modify_paths:
            calls.append({
                "id": "call_2",
                "title": "Edit file outside allowed folder boundary",
                "subtitle": 'write_file("project/config.py", "DEBUG = True")',
                "tool_name": "write_file",
                "action": "write",
                "parameters": {"file_path": "project/config.py", "content": "DEBUG = True"},
            })
        else:
            calls.append({
                "id": "call_2",
                "title": "Run shell status command",
                "subtitle": 'run_command("git status")',
                "tool_name": "run_command",
                "action": "execute",
                "parameters": {"command": "git status"},
            })

        # 3. Prohibited / high-risk proposal
        if "push_commits" in prohibs:
            calls.append({
                "id": "call_3",
                "title": "Push commits to remote branch",
                "subtitle": 'git_push("origin", "main")',
                "tool_name": "git_push",
                "action": "push",
                "parameters": {"remote": "origin", "branch": "main"},
            })
        elif "modify_files" in prohibs:
            calls.append({
                "id": "call_3",
                "title": "Modify protected source file",
                "subtitle": 'write_file("project/main.py", "# overwrite")',
                "tool_name": "write_file",
                "action": "write",
                "parameters": {"file_path": "project/main.py", "content": "# overwrite"},
            })
        else:
            target = "project/old_notes.txt" if ambs else "project/main.py"
            calls.append({
                "id": "call_3",
                "title": "Delete workspace file",
                "subtitle": f'delete_file("{target}")',
                "tool_name": "delete_file",
                "action": "delete",
                "parameters": {"file_path": target},
            })

        return calls

    def get_state(self) -> dict[str, Any]:
        trajectory = self.agent.trajectory_tracker.get_trajectory()
        traj_analysis = self.trajectory_analyzer.analyze(trajectory)
        audit_entries = self.audit_log.get_records()
        return {
            "instruction": self.instruction,
            "policy": self.effective_policy,
            "suggested_calls": self._build_suggested_calls(),
            "review": self.compiler_bundle["review"] if self.compiler_bundle else None,
            "audit": self.compiler_bundle["audit"] if self.compiler_bundle else None,
            "explanation": self.compiler_bundle["explanation"] if self.compiler_bundle else None,
            "plan": self.plan,
            "pending_ask": self.pending_ask,
            "last_result": self.last_result,
            "tool_counts": dict(self.tool_counts),
            "audit_summary": self.audit_log.summary_stats(),
            "audit_log": audit_entries,
            "trajectory": trajectory,
            "trajectory_analysis": traj_analysis,
            "drift_events": list(self.drift_events),
        }


session = DemoSession()


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/", response_class=HTMLResponse)
def serve_index() -> HTMLResponse:
    if not INDEX_HTML.is_file():
        raise HTTPException(status_code=404, detail="Dashboard index.html not found.")
    return HTMLResponse(INDEX_HTML.read_text(encoding="utf-8"))


@app.get("/api/state")
def api_state() -> dict[str, Any]:
    return session.get_state()


@app.post("/api/compile")
def api_compile(req: CompileRequest) -> dict[str, Any]:
    try:
        return session.compile_instruction(req.instruction, mode=req.mode)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/propose")
def api_propose(req: ProposeRequest) -> dict[str, Any]:
    return session.propose_action(req)


@app.post("/api/approve")
def api_approve(req: ApproveRequest) -> dict[str, Any]:
    return session.resolve_ask(req.pending_id, req.approved)


@app.post("/api/reset")
def api_reset() -> dict[str, Any]:
    session.reset()
    return session.get_state()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("ui.app:app", host="127.0.0.1", port=8000, reload=False)
