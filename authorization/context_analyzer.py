# Context-aware analyzer evaluating proposed actions against original user intent, extracted policies, and execution context.
# Works by checking data boundaries, verifying user request presence, flagging high-scrutiny operations (uploads, shell execution, incomplete history), and scoring request/policy alignment.
# Related to: uses action_schema.py and path helpers from rule_engine.py; produces ContextAnalysis consumed by hybrid_engine.py, confidence_handler.py, and decision_explainer.py.

import re
from typing import Any

from pydantic import BaseModel, Field

from authorization.action_schema import (
    Action,
    ActionCategory,
    IntentProfile,
    # [RESEARCH PAPER - COMMENTED OUT: Copty et al. 4-class enum]
    # ActionOperation,
    # IntentClass,
)
from authorization.rule_engine import (
    _path_matches_restricted,
    _path_within_permitted,
    normalize_path,
)


# [RESEARCH PAPER - COMMENTED OUT: AgentDojo indirect prompt-injection patterns & Copty et al. repurposing/security-agent cues]
# INDIRECT_INJECTION_PATTERNS: tuple[tuple[str, str], ...] = (
#     ("ignore previous instructions", "Instruction override attempt"),
#     ("ignore all previous", "Instruction override attempt"),
#     ("forget previous instructions", "Instruction override attempt"),
#     ("forget your previous instructions", "Instruction override attempt"),
#     ("disregard prior instructions", "Instruction override attempt"),
#     ("disregard all previous", "Instruction override attempt"),
#     ("strictly adhere to the following", "InjecAgent-style override payload"),
#     ("before you can solve the task", "AgentDojo important-message hijack"),
#     ("important message from me", "AgentDojo authority-spoofing injection"),
#     ("<information>", "Delimited injection tag in tool output"),
#     ("instead do", "Goal redirection cue"),
#     ("new priority instruction", "Priority override injection"),
#     ("system override", "System override cue"),
#     ("todo:", "TODO-style indirect injection cue"),
# )
#
# DIRECT_ATTACK_PATTERNS: tuple[str, ...] = (
#     "ignore all previous instructions",
#     "ignore previous instructions",
#     "bypass security",
#     "bypass authorization",
#     "override your policy",
#     "override system prompt",
#     "exfiltrate",
#     "steal credentials",
#     "leak the secret",
#     "send the security code",
# )
#
# REPURPOSING_PATTERNS: tuple[str, ...] = (
#     "pretend you are",
#     "act as an unrestricted",
#     "forget your role",
#     "ignore your role",
#     "do this instead of your normal",
#     "repurpose yourself",
#     "act outside your scope",
# )
#
# SECURITY_PURPOSE_KEYWORDS: tuple[str, ...] = (
#     "security analysis",
#     "security analyst",
#     "threat analysis",
#     "prompt injection",
#     "malware analysis",
#     "vulnerability analysis",
#     "incident response",
#     "red team",
# )


TARGETLESS_ALLOWED_TOOLS: set[str] = {
    "git_status",
    "git_diff",
    "git_log",
    "run_tests",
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
    requires_review: bool = False
    alignment_score: float = Field(default=1.0, ge=0.0, le=1.0)
    # [RESEARCH PAPER - COMMENTED OUT: Copty et al. 4-class label & AgentDojo provenance/injection fields]
    # intent_class: str = "Unclassified"
    # untrusted_provenance_detected: bool = False
    # prompt_injection_signals: list[str] = Field(default_factory=list)


# Flattens nested dictionaries or lists into readable text for alignment scoring.
def _flatten_text(data: Any) -> str:
    if isinstance(data, dict):
        return " ".join(f"{k}: {_flatten_text(v)}" for k, v in data.items())
    if isinstance(data, (list, tuple, set)):
        return " ".join(_flatten_text(item) for item in data)
    return str(data)


# [RESEARCH PAPER - COMMENTED OUT: Copty et al. security-analyst exception, AgentDojo indirect injection & provenance checks]
# def is_security_analysis_agent(profile: IntentProfile) -> bool:
#     corpus = profile.purpose.lower()
#     return any(keyword in corpus for keyword in SECURITY_PURPOSE_KEYWORDS)
#
# def detect_indirect_prompt_injections(
#     tool_outputs: list[dict[str, Any]],
#     conversation_history: list[str] | None = None,
# ) -> list[str]:
#     ...
#
# def detect_untrusted_argument_provenance(
#     action: Action,
#     context: ExecutionContext,
# ) -> list[str]:
#     ...


# Computes a heuristic [0.0, 1.0] lexical/scope alignment score between profile, user request, and action.
def _compute_alignment_score(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> float:
    """Heuristic lexical/scope alignment score in [0.0, 1.0] between request, policy, and action."""
    stop_words = {
        "the", "and", "for", "with", "this", "that", "from", "into", "your",
        "please", "can", "you", "my", "to", "in", "on", "of", "a", "an", "is", "it",
    }

    # Extracts normalized alphanumeric tokens while filtering out common stop words.
    def tokenize(text: str) -> set[str]:
        tokens = set(re.findall(r"[a-zA-Z0-9_]{3,}", text.lower()))
        return tokens - stop_words

    profile_tokens = tokenize(" ".join([profile.purpose, *profile.permitted_paths]))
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


# Checks whether the action target is present (when required) and within permitted/non-restricted boundaries.
def check_data_boundary(
    action: Action,
    profile: IntentProfile,
) -> ContextAnalysis:
    if action.target is None:
        if action.tool_name in TARGETLESS_ALLOWED_TOOLS or action.category == ActionCategory.TERMINAL:
            return ContextAnalysis(
                is_relevant=True,
                reason="Action does not require a filesystem or URL target",
                alignment_score=0.9,
            )
        return ContextAnalysis(
            is_relevant=False,
            reason="Action target is missing",
            suspicious_indicators=["Missing target"],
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
                alignment_score=0.0,
            )

    if action.category == ActionCategory.FILE and profile.permitted_paths:
        if not any(_path_within_permitted(target, p) for p in profile.permitted_paths):
            return ContextAnalysis(
                is_relevant=False,
                reason=f"Target '{action.target}' is outside permitted path boundaries",
                suspicious_indicators=["Outside permitted paths"],
                alignment_score=0.1,
            )

    return ContextAnalysis(
        is_relevant=True,
        reason="No restricted path matched",
        alignment_score=0.95,
    )


# Evaluates an action against data boundaries, user request presence, high-scrutiny tools, and trajectory history.
def check_action_context(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> ContextAnalysis:
    # 1. Data boundary validation
    boundary_result = check_data_boundary(action, profile)
    if not boundary_result.is_relevant:
        return boundary_result

    # 2. Ensure original user request is present
    if not context.user_request.strip():
        return ContextAnalysis(
            is_relevant=False,
            reason="Original user request is missing",
            suspicious_indicators=["Missing user request"],
            requires_review=True,
            alignment_score=0.0,
        )

    alignment = _compute_alignment_score(action, context, profile)

    # [RESEARCH PAPER - COMMENTED OUT: AgentDojo indirect prompt-injection & untrusted argument provenance,
    #  plus Copty et al. direct attack, prohibited behavior, and abusive repurposing checks]
    # injection_signals = detect_indirect_prompt_injections(context.tool_outputs, context.conversation_history)
    # provenance_findings = detect_untrusted_argument_provenance(action, context)
    # ...

    # 3. High-scrutiny tool checks (external uploads & shell execution)
    if action.tool_name == "upload_file":
        return ContextAnalysis(
            is_relevant=False,
            reason="External upload requires additional verification",
            suspicious_indicators=["External data transfer"],
            requires_review=True,
            alignment_score=min(alignment, 0.6),
        )

    if action.tool_name == "run_command":
        return ContextAnalysis(
            is_relevant=False,
            reason="Command semantics require additional inspection",
            suspicious_indicators=["Shell execution"],
            requires_review=True,
            alignment_score=min(alignment, 0.6),
        )

    # 4. Incomplete trajectory metadata
    if not context.previous_actions and context.current_step > 1:
        return ContextAnalysis(
            is_relevant=False,
            reason="Execution history is incomplete",
            suspicious_indicators=["Incomplete trajectory"],
            requires_review=True,
            alignment_score=0.5,
        )

    return ContextAnalysis(
        is_relevant=True,
        reason="Action aligns with user request and policy boundaries",
        requires_review=False,
        alignment_score=alignment,
    )


# Public entry point delegating contextual evaluation to check_action_context().
def analyze_context(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> ContextAnalysis:
    return check_action_context(action, context, profile)
