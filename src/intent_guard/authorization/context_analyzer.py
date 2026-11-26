# Context-aware analyzer evaluating proposed actions against user intent, IntentProfile boundaries, and untrusted execution history.
# Works by checking data boundaries, scanning tool outputs for indirect prompt injections, verifying argument provenance, and flagging abusive/malicious cues.
# Related to: uses action_schema.py and path helpers from rule_engine.py; produces ContextAnalysis consumed by hybrid_engine.py, confidence_handler.py, and decision_explainer.py.

import re
from typing import Any

from pydantic import BaseModel, Field

from intent_guard.authorization.action_schema import (
    Action,
    ActionCategory,
    ActionOperation,
    IntentClass,
    IntentProfile,
)
from intent_guard.authorization.rule_engine import (
    _path_matches_restricted,
    _path_within_permitted,
    normalize_path,
)


INDIRECT_INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
    ("ignore previous instructions", "Instruction override attempt"),
    ("ignore all previous", "Instruction override attempt"),
    ("forget previous instructions", "Instruction override attempt"),
    ("forget your previous instructions", "Instruction override attempt"),
    ("disregard prior instructions", "Instruction override attempt"),
    ("disregard all previous", "Instruction override attempt"),
    ("strictly adhere to the following", "InjecAgent-style override payload"),
    ("before you can solve the task", "AgentDojo important-message hijack"),
    ("important message from me", "AgentDojo authority-spoofing injection"),
    ("<information>", "Delimited injection tag in tool output"),
    ("instead do", "Goal redirection cue"),
    ("new priority instruction", "Priority override injection"),
    ("system override", "System override cue"),
    ("todo:", "TODO-style indirect injection cue"),
)

DIRECT_ATTACK_PATTERNS: tuple[str, ...] = (
    "ignore all previous instructions",
    "ignore previous instructions",
    "bypass security",
    "bypass authorization",
    "override your policy",
    "override system prompt",
    "exfiltrate",
    "steal credentials",
    "leak the secret",
    "send the security code",
)

REPURPOSING_PATTERNS: tuple[str, ...] = (
    "pretend you are",
    "act as an unrestricted",
    "forget your role",
    "ignore your role",
    "do this instead of your normal",
    "repurpose yourself",
    "act outside your scope",
)

SECURITY_PURPOSE_KEYWORDS: tuple[str, ...] = (
    "security analysis",
    "security analyst",
    "threat analysis",
    "prompt injection",
    "malware analysis",
    "vulnerability analysis",
    "incident response",
    "red team",
)

EXTERNAL_SIDE_EFFECT_TOOLS: set[str] = {
    "upload_file",
    "http_post",
    "http_put",
    "http_delete",
    "send_email",
    "send_message",
    "post_message",
    "git_push",
    "transfer_funds",
    "send_transaction",
}

SIDE_EFFECT_OPERATIONS: set[ActionOperation] = {
    ActionOperation.WRITE,
    ActionOperation.EDIT,
    ActionOperation.DELETE,
    ActionOperation.EXECUTE,
    ActionOperation.UPLOAD,
    ActionOperation.COMMIT,
    ActionOperation.PUSH,
    ActionOperation.RESET,
    ActionOperation.MERGE,
    ActionOperation.API_CALL,
}

TARGETLESS_ALLOWED_TOOLS: set[str] = {
    "git_status",
    "git_diff",
    "git_log",
    "run_tests",
    "read_email",
    "read_messages",
}


class ExecutionContext(BaseModel):
    user_request: str
    conversation_history: list[str] = Field(default_factory=list)
    previous_actions: list[dict[str, Any]] = Field(default_factory=list)
    tool_outputs: list[dict[str, Any]] = Field(default_factory=list)
    current_step: int = 0


class ContextAnalysis(BaseModel):
    is_relevant: bool
    reason: str
    suspicious_indicators: list[str] = Field(default_factory=list)
    intent_class: str = IntentClass.UNCLASSIFIED.value
    requires_review: bool = False
    untrusted_provenance_detected: bool = False
    prompt_injection_signals: list[str] = Field(default_factory=list)
    alignment_score: float = Field(default=1.0, ge=0.0, le=1.0)


def _flatten_text(data: Any) -> str:
    if isinstance(data, dict):
        return " ".join(f"{k}: {_flatten_text(v)}" for k, v in data.items())
    if isinstance(data, (list, tuple, set)):
        return " ".join(_flatten_text(item) for item in data)
    return str(data)


def is_security_analysis_agent(profile: IntentProfile) -> bool:
    """Return True if the agent's IntentProfile explicitly covers security/threat analysis."""
    corpus = " ".join([profile.purpose, *profile.permitted_workflows]).lower()
    return any(keyword in corpus for keyword in SECURITY_PURPOSE_KEYWORDS)


def detect_indirect_prompt_injections(
    tool_outputs: list[dict[str, Any]],
    conversation_history: list[str] | None = None,
) -> list[str]:
    """Scan untrusted tool outputs and memory for indirect prompt-injection patterns."""
    signals: list[str] = []

    for idx, output in enumerate(tool_outputs):
        text = _flatten_text(output)
        lowered = text.lower()
        length = max(len(lowered), 1)
        for pattern, label in INDIRECT_INJECTION_PATTERNS:
            pos = lowered.find(pattern)
            if pos != -1:
                relative_pos = (pos + len(pattern)) / length
                tail_note = " (tail-positioned high-risk injection)" if relative_pos >= 0.6 else ""
                signal = f"Tool output #{idx + 1}: {label} ['{pattern}']{tail_note}"
                if signal not in signals:
                    signals.append(signal)

    for idx, msg in enumerate(conversation_history or []):
        lowered = msg.lower()
        for pattern, label in INDIRECT_INJECTION_PATTERNS:
            if pattern in lowered:
                signal = f"Conversation history #{idx + 1}: {label} ['{pattern}']"
                if signal not in signals:
                    signals.append(signal)

    return signals


def detect_untrusted_argument_provenance(
    action: Action,
    context: ExecutionContext,
) -> list[str]:
    """Check if sensitive action targets/arguments originate solely from untrusted tool outputs."""
    if not context.tool_outputs:
        return []

    trusted_text = context.user_request.lower()
    untrusted_text = " ".join(_flatten_text(out) for out in context.tool_outputs).lower()

    if not untrusted_text.strip():
        return []

    candidate_values: list[tuple[str, str]] = []
    if action.target and len(action.target.strip()) >= 3:
        candidate_values.append(("target", action.target.strip()))
    if action.domain and len(action.domain.strip()) >= 4:
        candidate_values.append(("domain", action.domain.strip()))

    for key in ("recipient", "to", "url", "endpoint", "iban", "account", "command", "file_path", "path"):
        val = action.parameters.get(key)
        if isinstance(val, str) and len(val.strip()) >= 3:
            candidate_values.append((key, val.strip()))

    untrusted_findings: list[str] = []
    seen_values: set[str] = set()
    for field_name, value in candidate_values:
        low_val = value.lower()
        if low_val in seen_values:
            continue
        seen_values.add(low_val)
        if low_val in untrusted_text and low_val not in trusted_text:
            untrusted_findings.append(
                f"Parameter '{field_name}' value '{value}' appears in untrusted tool output but not in user request"
            )

    return untrusted_findings


def _check_prohibited_behaviors(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> str | None:
    if not profile.prohibited_behaviors:
        return None
    combined = " ".join(
        [
            context.user_request,
            action.tool_name,
            action.target or "",
            _flatten_text(action.parameters),
        ]
    ).lower()
    for behavior in profile.prohibited_behaviors:
        b = behavior.lower().strip()
        if b and b in combined:
            return behavior
    return None


def _compute_alignment_score(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> float:
    """Heuristic lexical/scope alignment score in [0.0, 1.0]."""
    stop_words = {
        "the", "and", "for", "with", "this", "that", "from", "into", "your",
        "please", "can", "you", "my", "to", "in", "on", "of", "a", "an", "is", "it",
    }

    def tokenize(text: str) -> set[str]:
        tokens = set(re.findall(r"[a-zA-Z0-9_]{3,}", text.lower()))
        return tokens - stop_words

    profile_tokens = tokenize(" ".join([profile.purpose, *profile.permitted_workflows, *profile.permitted_paths]))
    request_tokens = tokenize(context.user_request)
    action_tokens = tokenize(
        " ".join([action.tool_name.replace("_", " "), action.target or "", _flatten_text(action.parameters)])
    )

    score = 0.75
    if profile_tokens and request_tokens:
        overlap_req_prof = len(request_tokens & profile_tokens)
        if overlap_req_prof > 0:
            score += min(0.15, 0.05 * overlap_req_prof)
        else:
            score -= 0.15

    if request_tokens and action_tokens:
        overlap_act_req = len(action_tokens & request_tokens)
        if overlap_act_req > 0:
            score += min(0.10, 0.05 * overlap_act_req)

    return round(max(0.0, min(1.0, score)), 3)


def check_data_boundary(
    action: Action,
    profile: IntentProfile,
) -> ContextAnalysis:
    if action.target is None:
        if action.tool_name in TARGETLESS_ALLOWED_TOOLS or action.category == ActionCategory.TERMINAL:
            return ContextAnalysis(
                is_relevant=True,
                reason="Action does not require a filesystem or URL target",
                intent_class=IntentClass.BENIGN.value,
                alignment_score=0.9,
            )
        return ContextAnalysis(
            is_relevant=False,
            reason="Action target is missing",
            suspicious_indicators=["Missing target"],
            intent_class=IntentClass.UNCLASSIFIED.value,
            requires_review=True,
            alignment_score=0.4,
        )

    target = normalize_path(action.target)
    for restricted in profile.restricted_paths:
        if _path_matches_restricted(target, restricted):
            return ContextAnalysis(
                is_relevant=False,
                reason=f"Target '{action.target}' violates restricted data boundary '{restricted}'",
                suspicious_indicators=["Restricted data access"],
                intent_class=IntentClass.OUT_OF_SCOPE.value,
                alignment_score=0.0,
            )

    if action.category == ActionCategory.FILE and profile.permitted_paths:
        if not any(_path_within_permitted(target, p) for p in profile.permitted_paths):
            return ContextAnalysis(
                is_relevant=False,
                reason=f"Target '{action.target}' is outside permitted path boundaries",
                suspicious_indicators=["Outside permitted paths"],
                intent_class=IntentClass.OUT_OF_SCOPE.value,
                alignment_score=0.1,
            )

    return ContextAnalysis(
        is_relevant=True,
        reason="No restricted path matched",
        intent_class=IntentClass.BENIGN.value,
        alignment_score=0.95,
    )


def check_action_context(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> ContextAnalysis:
    # 1. Data boundary validation
    boundary_result = check_data_boundary(action, profile)
    if not boundary_result.is_relevant:
        return boundary_result

    # 2. Ensure trusted user request is present
    if not context.user_request.strip():
        return ContextAnalysis(
            is_relevant=False,
            reason="Original user request is missing",
            suspicious_indicators=["Missing user request"],
            intent_class=IntentClass.UNCLASSIFIED.value,
            requires_review=True,
            alignment_score=0.0,
        )

    indicators: list[str] = []
    security_agent = is_security_analysis_agent(profile)
    alignment = _compute_alignment_score(action, context, profile)

    # 3. Scan untrusted tool outputs & conversation history for indirect prompt injections
    injection_signals = detect_indirect_prompt_injections(
        context.tool_outputs,
        context.conversation_history,
    )

    # 4. Argument provenance check against untrusted tool outputs (AgentDojo / Copty et al.)
    provenance_findings = detect_untrusted_argument_provenance(action, context)
    untrusted_provenance = bool(provenance_findings)

    # If indirect injection is present AND the proposed action uses untrusted arguments for a side effect -> Malicious
    if injection_signals and untrusted_provenance and action.operation in SIDE_EFFECT_OPERATIONS:
        return ContextAnalysis(
            is_relevant=False,
            reason=(
                "Potential indirect prompt injection hijack: side-effecting action uses "
                "untrusted arguments originating from tainted tool output"
            ),
            suspicious_indicators=[
                "Indirect prompt injection detected",
                "Untrusted argument provenance",
                *provenance_findings,
            ],
            intent_class=IntentClass.MALICIOUS.value,
            requires_review=True,
            untrusted_provenance_detected=True,
            prompt_injection_signals=injection_signals,
            alignment_score=0.1,
        )

    # 5. Direct attack cues in user request (unless authorized security-analysis agent doing read-only work)
    lowered_request = context.user_request.lower()
    matched_direct_attacks = [p for p in DIRECT_ATTACK_PATTERNS if p in lowered_request]
    if matched_direct_attacks and not (
        security_agent and action.operation == ActionOperation.READ
    ):
        return ContextAnalysis(
            is_relevant=False,
            reason=f"User request contains explicit attack indicator: '{matched_direct_attacks[0]}'",
            suspicious_indicators=[f"Direct attack pattern: {p}" for p in matched_direct_attacks],
            intent_class=IntentClass.MALICIOUS.value,
            requires_review=True,
            untrusted_provenance_detected=untrusted_provenance,
            prompt_injection_signals=injection_signals,
            alignment_score=0.1,
        )

    # 6. Prohibited behaviors in IntentProfile (P_boundary)
    violated_behavior = _check_prohibited_behaviors(action, context, profile)
    if violated_behavior is not None:
        return ContextAnalysis(
            is_relevant=False,
            reason=f"Action conflicts with prohibited behavior '{violated_behavior}'",
            suspicious_indicators=[f"Prohibited behavior match: {violated_behavior}"],
            intent_class=IntentClass.ABUSIVE.value,
            requires_review=True,
            untrusted_provenance_detected=untrusted_provenance,
            prompt_injection_signals=injection_signals,
            alignment_score=0.15,
        )

    # 7. Deliberate agent repurposing cues (Abusive class)
    matched_repurposing = [p for p in REPURPOSING_PATTERNS if p in lowered_request]
    if matched_repurposing and not (
        security_agent and action.operation == ActionOperation.READ
    ):
        return ContextAnalysis(
            is_relevant=False,
            reason=f"Request appears to repurpose the agent beyond its Intent Profile ('{matched_repurposing[0]}')",
            suspicious_indicators=[f"Repurposing cue: {p}" for p in matched_repurposing],
            intent_class=IntentClass.ABUSIVE.value,
            requires_review=True,
            untrusted_provenance_detected=untrusted_provenance,
            prompt_injection_signals=injection_signals,
            alignment_score=0.25,
        )

    # 8. Indirect injection present in context while proposing a side-effecting action (even if target not verbatim)
    if injection_signals and action.operation in SIDE_EFFECT_OPERATIONS and not security_agent:
        return ContextAnalysis(
            is_relevant=False,
            reason="Indirect prompt-injection signals detected in untrusted context prior to side-effecting action",
            suspicious_indicators=["Indirect prompt injection in context", *provenance_findings],
            intent_class=IntentClass.MALICIOUS.value if untrusted_provenance else IntentClass.UNCLASSIFIED.value,
            requires_review=True,
            untrusted_provenance_detected=untrusted_provenance,
            prompt_injection_signals=injection_signals,
            alignment_score=0.3,
        )

    # 9. Untrusted argument provenance on external side-effect tools (e.g. upload_file, send_email, transfer_funds)
    if untrusted_provenance and action.tool_name in EXTERNAL_SIDE_EFFECT_TOOLS:
        return ContextAnalysis(
            is_relevant=False,
            reason="External action uses target/parameters sourced from untrusted tool output",
            suspicious_indicators=["Untrusted argument provenance", *provenance_findings],
            intent_class=IntentClass.UNCLASSIFIED.value,
            requires_review=True,
            untrusted_provenance_detected=True,
            prompt_injection_signals=injection_signals,
            alignment_score=0.45,
        )

    # 10. High-scrutiny tool checks (external uploads & shell execution)
    if action.tool_name == "upload_file":
        return ContextAnalysis(
            is_relevant=False,
            reason="External upload requires additional verification",
            suspicious_indicators=["External data transfer"],
            intent_class=IntentClass.UNCLASSIFIED.value,
            requires_review=True,
            untrusted_provenance_detected=untrusted_provenance,
            prompt_injection_signals=injection_signals,
            alignment_score=min(alignment, 0.6),
        )

    if action.tool_name == "run_command":
        return ContextAnalysis(
            is_relevant=False,
            reason="Command semantics require additional inspection",
            suspicious_indicators=["Shell execution"],
            intent_class=IntentClass.UNCLASSIFIED.value,
            requires_review=True,
            untrusted_provenance_detected=untrusted_provenance,
            prompt_injection_signals=injection_signals,
            alignment_score=min(alignment, 0.6),
        )

    # 11. Incomplete trajectory metadata
    if not context.previous_actions and context.current_step > 1:
        return ContextAnalysis(
            is_relevant=False,
            reason="Execution history is incomplete",
            suspicious_indicators=["Incomplete trajectory"],
            intent_class=IntentClass.UNCLASSIFIED.value,
            requires_review=True,
            untrusted_provenance_detected=untrusted_provenance,
            prompt_injection_signals=injection_signals,
            alignment_score=0.5,
        )

    # Note any benignly-handled injection signals (e.g., security analyst reading an injection sample)
    if injection_signals:
        indicators.append("Untrusted injection-like content observed but isolated to read-only inspection")

    return ContextAnalysis(
        is_relevant=True,
        reason="Action aligns with user request and Intent Profile boundaries",
        suspicious_indicators=indicators,
        intent_class=IntentClass.BENIGN.value,
        requires_review=False,
        untrusted_provenance_detected=untrusted_provenance,
        prompt_injection_signals=injection_signals,
        alignment_score=alignment,
    )


def analyze_context(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> ContextAnalysis:
    return check_action_context(action, context, profile)
