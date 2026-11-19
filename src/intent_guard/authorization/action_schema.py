
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, ConfigDict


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


class IntentProfile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    purpose: str
    permitted_tools: list[str] = Field(default_factory=list)
    permitted_operations: list[str] = Field(default_factory=list)
    permitted_paths: list[str] = Field(default_factory=list)
    prohibited_tools: list[str] = Field(default_factory=list)
    prohibited_operations: list[str] = Field(default_factory=list)
    restricted_paths: list[str] = Field(default_factory=list)
    requires_confirmation: list[str] = Field(default_factory=list)
    prohibited_domains: list[str] = Field(default_factory=list)


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool_name: str
    category: ActionCategory
    operation: ActionOperation
    parameters: dict[str, Any] = Field(default_factory=dict)
    target: str | None = None
    risk_level: RiskLevel = RiskLevel.HIGH
    requires_confirmation: bool = False
    description: str | None = None


class AuthorizationDecision(BaseModel):

    decision: DecisionType
    reason: str
    action: Action
    requires_human_approval: bool = False
    matched_rule: str | None = None
    context_verified: bool = False
