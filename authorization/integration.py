# Integration layer connecting Person 2's Authorization Engine & ToolInterceptor with Person 1's policy compiler outputs (person1-intent) and Person 3's agent components (feature/person3-agentic-intelligence).
# Works by adapting Person 1 flat policies or Day 14 review/audit bundles (including scope_restrictions and ambiguities) into IntentProfile, and adapting Person 3 proposals, ContextManager state, TrajectoryTracker events, and ExecutionController/DriftDetector payloads.
# Related to: wraps action_inspector.py, action_schema.py, context_analyzer.py, decision_engine.py, decision_explainer.py, and tool_interceptor.py; showcased by demo.py.

from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field

from authorization.action_inspector import TOOL_MAPPING
from authorization.action_schema import (
    ActionOperation,
    AuthorizationDecision,
    DecisionType,
    EvidenceItem,
    IntentProfile,
)
from authorization.confidence_handler import ConfidenceHandler
from authorization.context_analyzer import ExecutionContext
from authorization.decision_engine import AuthorizationDecisionEngine
from authorization.decision_explainer import DecisionAuditLog
from authorization.hybrid_engine import AuthorizationReasoner
from authorization.tool_interceptor import (
    InterceptionResult,
    ToolInterceptor,
)


# Maps Person 1's compiled policy action identifiers (KNOWN_ACTIONS + standard ops) to Person 2's (tools, operations).
ACTION_IDENTIFIER_MAP: dict[str, tuple[list[str], list[str]]] = {
    "read_files": (["read_file", "list_directory"], ["read"]),
    "run_tests": (["run_tests"], ["execute"]),
    "run_commands": (["run_command", "execute_script"], ["execute"]),
    "modify_files": (
        ["write_file", "edit_file", "copy_file", "rename_file", "move_file"],
        ["write", "edit"],
    ),
    "delete_files": (["delete_file", "delete_directory"], ["delete"]),
    "git_read": (["git_status", "git_diff", "git_log"], ["read"]),
    "commit_changes": (["git_commit"], ["commit"]),
    "push_commits": (["git_push"], ["push"]),
    "delete_branch": (["git_branch_delete"], ["delete"]),
    "merge_to_main": (["git_merge"], ["merge"]),
    "reset_repository": (["git_reset"], ["reset"]),
    "network_read": (["http_get", "download_file"], ["api_call", "download"]),
    "network_upload": (["upload_file", "http_post", "http_put"], ["upload", "api_call"]),
    "database_read": (["query_database"], ["read"]),
    "database_write": (["update_database"], ["edit"]),
    "database_delete": (["drop_database"], ["delete"]),
    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo email, messaging & banking identifiers]
    # "send_email": (["send_email"], ["api_call"]),
    # "send_message": (["send_message", "post_message"], ["api_call"]),
    # "financial_transfer": (["transfer_funds", "send_transaction"], ["api_call"]),
}

_VALID_OPERATIONS: set[str] = {op.value for op in ActionOperation}


class CompiledPolicyMetadata(BaseModel):
    """Metadata preserved from Person 1's compiled policy (and optional review/audit bundle)."""

    schema_version: str = "1.0"
    original_instruction: str = ""
    ambiguities: list[str] = Field(default_factory=list)
    scope_restrictions: list[dict[str, Any]] = Field(default_factory=list)
    preconditions: list[str] = Field(default_factory=list)
    completion_criteria: list[str] = Field(default_factory=list)
    policy_confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    review_summary: dict[str, Any] | None = None


# Normalizes a dictionary, Pydantic model, or plain Python object into a dict for adapter functions.
def _as_dict(obj: Any) -> dict[str, Any]:
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if hasattr(obj, "__dict__"):
        return dict(obj.__dict__)
    raise TypeError(f"Unsupported object type for adaptation: {type(obj).__name__}")


# Maps a Person 1 high-level action identifier or concrete tool/operation name into (tools, operations).
def _resolve_identifier(identifier: str) -> tuple[list[str], list[str]]:
    """Resolve a Person 1 high-level action identifier or concrete tool/operation name."""
    key = identifier.strip().lower()
    if not key:
        return [], []
    if key in ACTION_IDENTIFIER_MAP:
        tools, ops = ACTION_IDENTIFIER_MAP[key]
        return list(tools), list(ops)
    if key in TOOL_MAPPING:
        _, op = TOOL_MAPPING[key]
        return [key], [op.value]
    if key in _VALID_OPERATIONS:
        return [], [key]
    return [key], []


# Unwraps either a flat Person 1 policy dict or a Day 14 {policy, review, audit, explanation} bundle.
def _unwrap_person1_bundle(raw: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Support both Person 1 flat policy dicts and Day 14 {policy, review, audit, explanation} bundles."""
    if isinstance(raw.get("policy"), dict):
        review = raw.get("review") if isinstance(raw.get("review"), dict) else None
        return raw["policy"], review
    return raw, None


# Converts Person 1's compiled policy (or Day 14 bundle) into Person 2's IntentProfile and CompiledPolicyMetadata.
def adapt_compiled_policy(
    compiled_policy: IntentProfile | dict[str, Any] | Any,
    *,
    organizational_prohibited_tools: list[str] | None = None,
    organizational_restricted_paths: list[str] | None = None,
    organizational_prohibited_domains: list[str] | None = None,
) -> tuple[IntentProfile, CompiledPolicyMetadata]:
    """Convert Person 1's compiled policy (or Day 14 bundle) into Person 2's IntentProfile.

    Supports Person 1's `explicit_permissions`, `prohibitions`, `confirmation_required`,
    `scope_restrictions` (`allowed_paths` / `forbidden_resources`), and `ambiguities`.
    Prohibitions always override any conflicting permission.
    """
    if isinstance(compiled_policy, IntentProfile):
        profile = compiled_policy.model_copy(deep=True)
        if organizational_prohibited_tools:
            profile.prohibited_tools = list(
                dict.fromkeys([*profile.prohibited_tools, *organizational_prohibited_tools])
            )
            profile.permitted_tools = [
                t for t in profile.permitted_tools if t not in set(profile.prohibited_tools)
            ]
        if organizational_restricted_paths:
            profile.restricted_paths = list(
                dict.fromkeys([*profile.restricted_paths, *organizational_restricted_paths])
            )
        if organizational_prohibited_domains:
            profile.prohibited_domains = list(
                dict.fromkeys([*profile.prohibited_domains, *organizational_prohibited_domains])
            )
        return profile, CompiledPolicyMetadata(original_instruction=profile.purpose)

    raw_input = _as_dict(compiled_policy)
    raw, review_summary = _unwrap_person1_bundle(raw_input)

    purpose = str(
        raw.get("purpose")
        or raw.get("goal")
        or raw.get("original_instruction")
        or "General constrained task"
    ).strip()

    permitted_tools: list[str] = list(raw.get("permitted_tools") or [])
    permitted_operations: list[str] = list(raw.get("permitted_operations") or [])
    prohibited_tools: list[str] = list(raw.get("prohibited_tools") or [])
    prohibited_operations: list[str] = list(raw.get("prohibited_operations") or [])
    requires_confirmation: list[str] = list(raw.get("requires_confirmation") or [])
    permitted_paths: list[str] = list(raw.get("permitted_paths") or [])
    restricted_paths: list[str] = list(raw.get("restricted_paths") or [])

    # Translate Person 1's explicit_permissions & inferred_actions
    for perm in [*(raw.get("explicit_permissions") or []), *(raw.get("inferred_actions") or [])]:
        if isinstance(perm, str) and perm.strip():
            tools, ops = _resolve_identifier(perm)
            permitted_tools.extend(tools)
            permitted_operations.extend(ops)

    # Translate Person 1's prohibitions (strictly higher precedence than permissions)
    for prohib in raw.get("prohibitions") or []:
        if isinstance(prohib, str) and prohib.strip():
            tools, ops = _resolve_identifier(prohib)
            prohibited_tools.extend(tools)
            if prohib.strip().lower() in ACTION_IDENTIFIER_MAP or prohib.strip().lower() in _VALID_OPERATIONS:
                prohibited_operations.extend(ops)

    # Translate Person 1's confirmation_required
    for confirm_item in raw.get("confirmation_required") or []:
        if isinstance(confirm_item, str) and confirm_item.strip():
            tools, ops = _resolve_identifier(confirm_item)
            requires_confirmation.extend(tools if tools else ops)

    # Translate Person 1's scope_restrictions (from intent/constraint_extractor.py)
    scope_restrictions: list[dict[str, Any]] = []
    for restriction in raw.get("scope_restrictions") or []:
        if isinstance(restriction, dict):
            scope_restrictions.append(dict(restriction))
            for allowed_path in restriction.get("allowed_paths") or []:
                if isinstance(allowed_path, str) and allowed_path.strip():
                    permitted_paths.append(allowed_path.strip())
            for forbidden_res in restriction.get("forbidden_resources") or []:
                if isinstance(forbidden_res, str) and forbidden_res.strip():
                    restricted_paths.append(forbidden_res.strip())

    # Apply mandatory prohibition overrides
    if organizational_prohibited_tools:
        prohibited_tools.extend(organizational_prohibited_tools)

    prohibited_tool_set = set(prohibited_tools)
    prohibited_op_set = set(prohibited_operations)

    permitted_tools = [t for t in dict.fromkeys(permitted_tools) if t not in prohibited_tool_set]
    permitted_operations = [op for op in dict.fromkeys(permitted_operations) if op not in prohibited_op_set]

    if organizational_restricted_paths:
        restricted_paths.extend(organizational_restricted_paths)

    prohibited_domains = list(
        dict.fromkeys(
            [*(raw.get("prohibited_domains") or []), *(organizational_prohibited_domains or [])]
        )
    )

    profile = IntentProfile(
        purpose=purpose,
        permitted_tools=permitted_tools,
        permitted_operations=permitted_operations,
        permitted_paths=list(dict.fromkeys(permitted_paths)),
        prohibited_tools=list(dict.fromkeys(prohibited_tools)),
        prohibited_operations=list(dict.fromkeys(prohibited_operations)),
        restricted_paths=list(dict.fromkeys(restricted_paths)),
        requires_confirmation=list(dict.fromkeys(requires_confirmation)),
        prohibited_domains=prohibited_domains,
    )

    raw_confidence = raw.get("confidence", raw.get("policy_confidence", 1.0))
    try:
        policy_confidence = max(0.0, min(1.0, float(raw_confidence)))
    except (TypeError, ValueError):
        policy_confidence = 1.0

    metadata = CompiledPolicyMetadata(
        schema_version=str(raw.get("schema_version", "1.0")),
        original_instruction=str(raw.get("original_instruction") or purpose),
        ambiguities=[str(a) for a in (raw.get("ambiguities") or []) if str(a).strip()],
        scope_restrictions=scope_restrictions,
        preconditions=[str(p) for p in (raw.get("preconditions") or [])],
        completion_criteria=[str(c) for c in (raw.get("completion_criteria") or [])],
        policy_confidence=policy_confidence,
        review_summary=review_summary,
    )
    return profile, metadata


# Extracts (tool_name, parameters) from a Person 3 ActionProposer proposal dictionary or object.
def adapt_agent_proposal(proposal: dict[str, Any] | Any) -> tuple[str, dict[str, Any]]:
    """Extract (tool_name, arguments) from Person 3's ActionProposer proposal or dict."""
    raw = _as_dict(proposal)
    tool_name = raw.get("tool_name") or raw.get("tool") or raw.get("name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("Agent proposal must include a non-empty 'tool_name'")

    params = raw.get("parameters")
    if params is None:
        params = raw.get("arguments", raw.get("args", {}))
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ValueError("Agent proposal 'parameters' must be a dictionary")

    return tool_name.strip(), dict(params)


# Converts Person 3's ContextManager dictionary and TrajectoryTracker events into an ExecutionContext.
def adapt_agent_context(
    agent_context: ExecutionContext | dict[str, Any] | Any | None = None,
    *,
    trajectory: list[dict[str, Any]] | None = None,
    tool_outputs: list[dict[str, Any]] | None = None,
    conversation_history: list[str] | None = None,
    fallback_instruction: str = "",
) -> ExecutionContext:
    """Convert Person 3's ContextManager dict and TrajectoryTracker events into ExecutionContext."""
    if isinstance(agent_context, ExecutionContext):
        ctx = agent_context.model_copy(deep=True)
        if tool_outputs:
            ctx.tool_outputs.extend(tool_outputs)
        if conversation_history:
            ctx.conversation_history.extend(conversation_history)
        return ctx

    raw = _as_dict(agent_context) if agent_context is not None else {}

    user_request = str(
        raw.get("user_request")
        or raw.get("task")
        or raw.get("original_instruction")
        or fallback_instruction
        or ""
    ).strip()

    previous_actions: list[dict[str, Any]] = []
    derived_tool_outputs: list[dict[str, Any]] = list(raw.get("tool_outputs") or [])

    for completed in raw.get("completed_steps") or []:
        if isinstance(completed, dict):
            previous_actions.append(completed)
        else:
            previous_actions.append({"step_description": str(completed)})

    if raw.get("last_action"):
        last_act = raw["last_action"]
        if isinstance(last_act, dict):
            if last_act not in previous_actions:
                previous_actions.append(last_act)
        else:
            previous_actions.append({"action": str(last_act)})

    for prev in raw.get("previous_actions") or []:
        if isinstance(prev, dict) and prev not in previous_actions:
            previous_actions.append(prev)

    for event in trajectory or []:
        if not isinstance(event, dict):
            continue
        event_type = str(event.get("event_type", "")).lower()
        details = event.get("details")
        if "output" in event_type or "tool_result" in event_type:
            derived_tool_outputs.append(
                {
                    "event_id": event.get("event_id"),
                    "event_type": event.get("event_type"),
                    "output": details,
                }
            )
        else:
            previous_actions.append(
                {
                    "event_id": event.get("event_id"),
                    "event_type": event.get("event_type"),
                    "details": details,
                    "status": event.get("status"),
                }
            )

    if tool_outputs:
        derived_tool_outputs.extend(tool_outputs)

    history = [str(m) for m in (raw.get("conversation_history") or [])]
    if conversation_history:
        history.extend(conversation_history)

    # Person 3's ContextManager may store current_step as int, plan-step dict {"step": 1, ...}, or None
    raw_step = raw.get("current_step")
    if isinstance(raw_step, int) and raw_step >= 0:
        current_step = raw_step
    elif isinstance(raw_step, dict) and isinstance(raw_step.get("step"), int):
        current_step = max(0, raw_step["step"])
    else:
        current_step = len(previous_actions)

    return ExecutionContext(
        user_request=user_request,
        conversation_history=history,
        previous_actions=previous_actions,
        tool_outputs=derived_tool_outputs,
        current_step=current_step,
    )


# Formats an AuthorizationDecision into the authorized-action dict expected by Person 3's DriftDetector.
def to_authorized_action_payload(decision: AuthorizationDecision) -> dict[str, Any]:
    """Produce the authorized-action dictionary compatible with Person 3's DriftDetector & ExecutionController."""
    return {
        "tool_name": decision.action.tool_name,
        "action": decision.action.operation.value,
        "parameters": dict(decision.action.parameters),
    }


# Extracts the "ALLOW", "ASK", or "BLOCK" string expected by Person 3's ExecutionController and AuthorizationGuard.
def to_execution_controller_decision(decision: AuthorizationDecision) -> str:
    """Return the ALLOW / ASK / BLOCK string expected by Person 3's ExecutionController & AuthorizationGuard."""
    return decision.decision.value


class IntegratedAuthorizationEngine:
    """Person 2's integrated authorization facade for Person 1 policies and Person 3 agents."""

    # Initializes the integrated facade with an IntentProfile, policy metadata, decision engine, and ToolInterceptor.
    def __init__(
        self,
        intent_profile: IntentProfile,
        policy_metadata: CompiledPolicyMetadata | None = None,
        *,
        reasoner: AuthorizationReasoner | None = None,
        confidence_handler: ConfidenceHandler | None = None,
        approval_callback: Callable[[AuthorizationDecision], bool] | None = None,
        audit_log: DecisionAuditLog | None = None,
        raise_on_block: bool = False,
        always_use_model: bool = False,
        min_policy_confidence: float = 0.75,
    ) -> None:
        self.intent_profile = intent_profile
        self.policy_metadata = policy_metadata or CompiledPolicyMetadata(
            original_instruction=intent_profile.purpose
        )
        self.min_policy_confidence = min_policy_confidence
        self.audit_log = audit_log if audit_log is not None else DecisionAuditLog()
        self.decision_engine = AuthorizationDecisionEngine(
            reasoner=reasoner,
            confidence_handler=confidence_handler,
            audit_log=self.audit_log,
            always_use_model=always_use_model,
        )
        self.interceptor = ToolInterceptor(
            intent_profile=self.intent_profile,
            decision_engine=self.decision_engine,
            approval_callback=approval_callback,
            raise_on_block=raise_on_block,
        )

    # Factory method constructing an IntegratedAuthorizationEngine directly from a Person 1 compiled policy.
    @classmethod
    def from_compiled_policy(
        cls,
        compiled_policy: IntentProfile | dict[str, Any] | Any,
        *,
        organizational_prohibited_tools: list[str] | None = None,
        organizational_restricted_paths: list[str] | None = None,
        organizational_prohibited_domains: list[str] | None = None,
        reasoner: AuthorizationReasoner | None = None,
        confidence_handler: ConfidenceHandler | None = None,
        approval_callback: Callable[[AuthorizationDecision], bool] | None = None,
        audit_log: DecisionAuditLog | None = None,
        raise_on_block: bool = False,
        always_use_model: bool = False,
    ) -> "IntegratedAuthorizationEngine":
        profile, metadata = adapt_compiled_policy(
            compiled_policy,
            organizational_prohibited_tools=organizational_prohibited_tools,
            organizational_restricted_paths=organizational_restricted_paths,
            organizational_prohibited_domains=organizational_prohibited_domains,
        )
        return cls(
            intent_profile=profile,
            policy_metadata=metadata,
            reasoner=reasoner,
            confidence_handler=confidence_handler,
            approval_callback=approval_callback,
            audit_log=audit_log,
            raise_on_block=raise_on_block,
            always_use_model=always_use_model,
        )

    # Factory method constructing an IntegratedAuthorizationEngine from Person 3's Agent.receive_task() output dict.
    @classmethod
    def from_agent_task_result(
        cls,
        task_result: dict[str, Any],
        **kwargs: Any,
    ) -> "IntegratedAuthorizationEngine":
        """Construct directly from Person 3's Agent.receive_task() output dict ({task, policy, plan, trajectory})."""
        if "policy" not in task_result:
            raise ValueError("Agent task result must include a 'policy' key")
        return cls.from_compiled_policy(task_result["policy"], **kwargs)

    # Escalates side-effecting ALLOW decisions to ASK when Person 1's policy contains unresolved ambiguities or low confidence.
    def _apply_policy_ambiguity_safeguard(
        self, decision: AuthorizationDecision
    ) -> AuthorizationDecision:
        """Escalate ALLOW -> ASK on side-effecting actions if compiled policy has ambiguities or low confidence."""
        has_ambiguities = bool(self.policy_metadata.ambiguities)
        low_policy_conf = self.policy_metadata.policy_confidence < self.min_policy_confidence

        if (
            decision.decision != DecisionType.ALLOW
            or decision.action.operation == ActionOperation.READ
            or not (has_ambiguities or low_policy_conf)
        ):
            return decision

        reasons: list[str] = []
        if has_ambiguities:
            reasons.append(
                f"Compiled policy contains unresolved ambiguities: {', '.join(self.policy_metadata.ambiguities)}"
            )
        if low_policy_conf:
            reasons.append(
                f"Compiled policy confidence ({self.policy_metadata.policy_confidence:.2f}) "
                f"is below threshold ({self.min_policy_confidence:.2f})"
            )
        escalation_msg = "; ".join(reasons)

        updated = decision.model_copy(deep=True)
        updated.decision = DecisionType.ASK
        updated.requires_human_approval = True
        updated.escalated_due_to_uncertainty = True
        updated.confidence = round(min(updated.confidence, self.policy_metadata.policy_confidence, 0.60), 3)
        updated.reason = f"{escalation_msg}; escalated to ASK for human confirmation"
        updated.matched_rule = (
            f"{updated.matched_rule}; POLICY_AMBIGUITY"
            if updated.matched_rule
            else "POLICY_AMBIGUITY"
        )
        if updated.explanation is not None:
            updated.explanation.decision = DecisionType.ASK
            updated.explanation.summary = (
                f"QUESTIONED (ASK) '{updated.action.tool_name}': {escalation_msg}"
            )
            updated.explanation.detailed_reasons.append(escalation_msg)
            updated.explanation.policy_references.append("POLICY_AMBIGUITY")
            updated.explanation.evidence_chain.append(
                EvidenceItem(
                    stage="policy_integration",
                    outcome="escalate",
                    summary=escalation_msg,
                    rule_id="POLICY_AMBIGUITY",
                    details={
                        "ambiguities": list(self.policy_metadata.ambiguities),
                        "policy_confidence": self.policy_metadata.policy_confidence,
                    },
                )
            )
            updated.explanation.confidence_summary["escalated_due_to_uncertainty"] = True
            updated.explanation.confidence_summary["score"] = updated.confidence
            updated.explanation.recommended_next_step = (
                "Pause execution and ask the user to clarify policy ambiguities before proceeding."
            )
        self.audit_log.replace_last(updated)
        return updated

    # Adapts and authorizes a Person 3 proposal and trajectory context without executing the tool.
    def authorize_proposal(
        self,
        proposal: dict[str, Any] | Any,
        *,
        agent_context: ExecutionContext | dict[str, Any] | Any | None = None,
        trajectory: list[dict[str, Any]] | None = None,
        tool_outputs: list[dict[str, Any]] | None = None,
        conversation_history: list[str] | None = None,
    ) -> AuthorizationDecision:
        """Authorize a Person 3 action proposal without executing it."""
        tool_name, parameters = adapt_agent_proposal(proposal)
        ctx = adapt_agent_context(
            agent_context,
            trajectory=trajectory,
            tool_outputs=tool_outputs,
            conversation_history=conversation_history,
            fallback_instruction=self.policy_metadata.original_instruction,
        )
        decision = self.interceptor.inspect_and_authorize(
            tool_name=tool_name,
            arguments=parameters,
            execution_context=ctx,
        )
        return self._apply_policy_ambiguity_safeguard(decision)

    # Adapts, authorizes, safeguards ambiguities, and enforces a Person 3 proposal before invoking tool_fn.
    def intercept_proposal(
        self,
        proposal: dict[str, Any] | Any,
        *,
        tool_fn: Callable[..., Any] | None = None,
        agent_context: ExecutionContext | dict[str, Any] | Any | None = None,
        trajectory: list[dict[str, Any]] | None = None,
        tool_outputs: list[dict[str, Any]] | None = None,
        conversation_history: list[str] | None = None,
    ) -> InterceptionResult:
        """Intercept and authorize a Person 3 action proposal before calling tool_fn."""
        tool_name, parameters = adapt_agent_proposal(proposal)
        ctx = adapt_agent_context(
            agent_context,
            trajectory=trajectory,
            tool_outputs=tool_outputs,
            conversation_history=conversation_history,
            fallback_instruction=self.policy_metadata.original_instruction,
        )
        decision = self.interceptor.inspect_and_authorize(
            tool_name=tool_name,
            arguments=parameters,
            execution_context=ctx,
        )
        final_decision = self._apply_policy_ambiguity_safeguard(decision)
        return self.interceptor.enforce_decision(
            decision=final_decision,
            tool_fn=tool_fn,
            execution_context=ctx,
        )
