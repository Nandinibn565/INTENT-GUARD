# Package entry point for Person 2's Authorization & Security Engine.
# Works by re-exporting all schemas, analyzers, engines, confidence escalation, explanation utilities, runtime tool interception, and integration adapters.
# Related to: all modules in authorization (provides the unified public API for external callers).

from .action_inspector import inspect_action
from .action_schema import (
    Action,
    ActionCategory,
    ActionOperation,
    AuthorizationDecision,
    DecisionExplanation,
    DecisionType,
    EvidenceItem,
    IntentProfile,
    RiskLevel,
    # [RESEARCH PAPER - COMMENTED OUT]
    # IntentClass,
    # PolicyPrecedence,
)
from .confidence_handler import (
    ConfidenceAssessment,
    ConfidenceHandler,
    ConfidenceThresholds,
    evaluate_confidence,
)
from .consequence_analyzer import (
    ConsequenceAssessment,
    analyze_consequences,
)
from .context_analyzer import (
    ContextAnalysis,
    ExecutionContext,
    analyze_context,
    # [RESEARCH PAPER - COMMENTED OUT]
    # detect_indirect_prompt_injections,
    # detect_untrusted_argument_provenance,
)
from .decision_engine import (
    AuthorizationDecisionEngine,
    authorize_action,
    authorize_with_context,
)
from .decision_explainer import (
    DecisionAuditLog,
    DecisionExplainer,
    build_explanation,
    format_explanation,
)
from .hybrid_engine import (
    AuthorizationReasoner,
    HeuristicModelReasoner,
    HybridDecisionEngine,
    HybridDecisionResult,
    LLMModelReasoner,
    ModelAssessment,
)
from .integration import (
    ACTION_IDENTIFIER_MAP,
    CompiledPolicyMetadata,
    IntegratedAuthorizationEngine,
    adapt_agent_context,
    adapt_agent_proposal,
    adapt_compiled_policy,
    to_authorized_action_payload,
    to_execution_controller_decision,
)
from .rule_engine import (
    RuleResult,
    evaluate_rules,
)
from .tool_interceptor import (
    HumanApprovalRequiredError,
    InterceptionResult,
    InterceptionStatus,
    ToolAuthorizationBlockedError,
    ToolInterceptor,
    intercept_tool_call,
)

__all__ = [
    "Action",
    "ActionCategory",
    "ActionOperation",
    "RiskLevel",
    "DecisionType",
    # [RESEARCH PAPER - COMMENTED OUT]
    # "IntentClass",
    # "PolicyPrecedence",
    "IntentProfile",
    "EvidenceItem",
    "DecisionExplanation",
    "AuthorizationDecision",
    "inspect_action",
    "RuleResult",
    "evaluate_rules",
    "ConsequenceAssessment",
    "analyze_consequences",
    "ExecutionContext",
    "ContextAnalysis",
    "analyze_context",
    # [RESEARCH PAPER - COMMENTED OUT]
    # "detect_indirect_prompt_injections",
    # "detect_untrusted_argument_provenance",
    "ModelAssessment",
    "HybridDecisionResult",
    "AuthorizationReasoner",
    "HeuristicModelReasoner",
    "LLMModelReasoner",
    "HybridDecisionEngine",
    "ConfidenceThresholds",
    "ConfidenceAssessment",
    "ConfidenceHandler",
    "evaluate_confidence",
    "DecisionExplainer",
    "DecisionAuditLog",
    "build_explanation",
    "format_explanation",
    "AuthorizationDecisionEngine",
    "authorize_action",
    "authorize_with_context",
    "ToolAuthorizationBlockedError",
    "HumanApprovalRequiredError",
    "InterceptionStatus",
    "InterceptionResult",
    "ToolInterceptor",
    "intercept_tool_call",
    "ACTION_IDENTIFIER_MAP",
    "CompiledPolicyMetadata",
    "adapt_compiled_policy",
    "adapt_agent_proposal",
    "adapt_agent_context",
    "to_authorized_action_payload",
    "to_execution_controller_decision",
    "IntegratedAuthorizationEngine",
    "run_runtime_authorization_demo",
]


# Lazily resolves run_runtime_authorization_demo to avoid double-import warnings when running python -m authorization.demo.
def __getattr__(name: str):
    if name == "run_runtime_authorization_demo":
        from .demo import run_runtime_authorization_demo

        return run_runtime_authorization_demo
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
