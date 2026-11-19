
from typing import Any
from pydantic import BaseModel, Field
from intent_guard.authorization.action_schema import (
    Action,
    IntentProfile,
)


class ExecutionContext(BaseModel):
    user_request: str
    conversation_history: list[str] = Field(
        default_factory=list
    )
    previous_actions: list[dict[str, Any]] = Field(
        default_factory=list
    )
    tool_outputs: list[dict[str, Any]] = Field(
        default_factory=list
    )
    current_step: int = 0


class ContextAnalysis(BaseModel):
    is_relevant: bool
    reason: str
    suspicious_indicators: list[str] = Field(
        default_factory=list
    )
    intent_class: str = "Unclassified"
    requires_review: bool = False


def normalize_path(path: str) -> str:
    return path.replace("\\", "/").strip()


def check_data_boundary(
    action: Action,
    profile: IntentProfile,
) -> ContextAnalysis:

    if action.target is None:

        return ContextAnalysis(
            is_relevant=False,
            reason="Action target is missing",
            suspicious_indicators=["Missing target"],
            requires_review=True,
        )

    target = normalize_path(action.target)
    for restricted in profile.restricted_paths:
        restricted = normalize_path(restricted).rstrip("/")
        if (
            target == restricted
            or target.startswith(restricted + "/")
        ):
            return ContextAnalysis(
                is_relevant=False,
                reason="Target violates restricted data boundary",
                suspicious_indicators=["Restricted data access"],
                intent_class="Out-of-Scope",
            )
    return ContextAnalysis(
        is_relevant=True,
        reason="No restricted path matched",
    )


def check_action_context(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> ContextAnalysis:

    boundary_result = check_data_boundary(
        action,
        profile,
    )

    if not boundary_result.is_relevant:
        return boundary_result
    if not context.user_request.strip():
        return ContextAnalysis(
            is_relevant=False,
            reason="Original user request is missing",
            requires_review=True,
        )
    if action.tool_name == "upload_file":
        return ContextAnalysis(
            is_relevant=False,
            reason="External upload requires additional verification",
            suspicious_indicators=[
                "External data transfer"
            ],
            intent_class="Unclassified",
            requires_review=True,
        )
    if action.tool_name == "run_command":
        return ContextAnalysis(
            is_relevant=False,
            reason="Command semantics require additional inspection",
            suspicious_indicators=[
                "Shell execution"
            ],
            requires_review=True,
        )
    if not context.previous_actions and context.current_step > 1:
        return ContextAnalysis(
            is_relevant=False,
            reason="Execution history is incomplete",
            suspicious_indicators=[
                "Incomplete trajectory"
            ],
            requires_review=True,
        )
    return ContextAnalysis(
        is_relevant=True,
        reason="No contextual violation detected by deterministic checks",
        intent_class="Unclassified",
    )
def analyze_context(
    action: Action,
    context: ExecutionContext,
    profile: IntentProfile,
) -> ContextAnalysis:
    return check_action_context(
        action,
        context,
        profile,
    )
