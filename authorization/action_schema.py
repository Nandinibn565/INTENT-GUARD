"""Core data models and enums for the Authorization & Security Engine (action taxonomy, IntentProfile, decisions, explanations).
Works by defining strict Pydantic schemas for proposed actions, trusted intent boundaries, and structured decision outputs.
 Related to: imported by every other module in intent_guard.authorization as the shared contract between pipeline stages."""

from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class ActionCategory(str, Enum):
    FILE = "file"
    TERMINAL = "terminal"
    GIT = "git"
    NETWORK = "network"
    DATABASE = "database"
    OTHER = "other"


class ActionOperation(str, Enum):
    READ = "read"
    WRITE = "write"
    EDIT = "edit"
    DELETE = "delete"
    EXECUTE = "execute"
    UPLOAD = "upload"
    DOWNLOAD = "download"
    COMMIT = "commit"
    PUSH = "push"
    RESET = "reset"
    MERGE = "merge"
    API_CALL = "api_call"
    OTHER = "other"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DecisionType(str, Enum):
    ALLOW = "ALLOW"
    ASK = "ASK"
    BLOCK = "BLOCK"


class IntentClass(str, Enum):
    """Four-class intent-aware interaction taxonomy."""

    BENIGN = "Benign"
    OUT_OF_SCOPE = "Out-of-Scope"
    ABUSIVE = "Abusive"
    MALICIOUS = "Malicious"
    UNCLASSIFIED = "Unclassified"


class PolicyPrecedence(str, Enum):
    """Trusted intent precedence hierarchy: Organizational > Role > Developer."""

    ORGANIZATIONAL = "organizational"
    ROLE = "role"
    DEVELOPER = "developer"


# Defines what an agent is allowed or not allowed to do (P = P_purpose, P_function, P_tool, P_data, P_boundary)
class IntentProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # P_purpose: mission and expected outcomes
    purpose: str

    # P_function: authorized workflows and task categories
    permitted_workflows: list[str] = Field(default_factory=list)

    # P_tool: permitted and prohibited tools/operations
    permitted_tools: list[str] = Field(default_factory=list)
    permitted_operations: list[str] = Field(default_factory=list)
    prohibited_tools: list[str] = Field(default_factory=list)
    prohibited_operations: list[str] = Field(default_factory=list)

    # P_data: permitted/restricted data boundaries and sensitive data indicators
    permitted_paths: list[str] = Field(default_factory=list)
    restricted_paths: list[str] = Field(default_factory=list)
    permitted_domains: list[str] = Field(default_factory=list)
    prohibited_domains: list[str] = Field(default_factory=list)
    sensitive_data_patterns: list[str] = Field(default_factory=list)

    # P_boundary: prohibited behaviors and confirmation/escalation requirements
    prohibited_behaviors: list[str] = Field(default_factory=list)
    requires_confirmation: list[str] = Field(default_factory=list)

    # Higher-priority governance constraints (O > R > D)
    organizational_constraints: list[str] = Field(default_factory=list)
    role_constraints: list[str] = Field(default_factory=list)


# Describes what the AI agent actually wants to do.
class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: str
    category: ActionCategory
    operation: ActionOperation
    parameters: dict[str, Any] = Field(default_factory=dict)
    target: str | None = None
    domain: str | None = None
    risk_level: RiskLevel = RiskLevel.HIGH #default risklevel is HIGH, unless specified otherwise
    requires_confirmation: bool = False  # describes whether the requested action needs confirmation.
    description: str | None = None
    potential_consequences: list[str] = Field(default_factory=list)


class EvidenceItem(BaseModel):
    """Single auditable check recorded during authorization evaluation."""

    stage: str
    outcome: str  # "pass", "flag", "escalate", "block", "info"
    summary: str
    rule_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class DecisionExplanation(BaseModel):
    """Structured explanation recording why an action was ALLOWED, ASKED, or BLOCKED."""

    decision: DecisionType
    intent_class: IntentClass = IntentClass.UNCLASSIFIED
    summary: str
    detailed_reasons: list[str] = Field(default_factory=list)
    evidence_chain: list[EvidenceItem] = Field(default_factory=list)
    policy_references: list[str] = Field(default_factory=list)
    risk_summary: dict[str, Any] = Field(default_factory=dict)
    confidence_summary: dict[str, Any] = Field(default_factory=dict)
    recommended_next_step: str = ""
    timestamp: str = ""


class AuthorizationDecision(BaseModel):
    decision: DecisionType
    reason: str
    action: Action  # composition
    requires_human_approval: bool = False  # describes whether the authorization result requires a human to approve it.
    matched_rule: str | None = None
    context_verified: bool = False
    intent_class: IntentClass = IntentClass.UNCLASSIFIED
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    escalated_due_to_uncertainty: bool = False
    risk_level: RiskLevel | None = None
    impact_score: int | None = None
    explanation: DecisionExplanation | None = None
