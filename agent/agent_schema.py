from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now():
    return datetime.now(timezone.utc).isoformat()


@dataclass
class TaskSchema:
    task_id: str
    goal: str
    steps: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class AgentStateSchema:
    status: str = "idle"
    current_step: Any = None
    completed_steps: list[Any] = field(default_factory=list)
    pending_steps: list[Any] = field(default_factory=list)
    blocked_steps: list[Any] = field(default_factory=list)


@dataclass
class ActionHistoryEntry:
    action: dict[str, Any]
    status: str
    timestamp: str = field(default_factory=utc_now)


@dataclass
class ExecutionContextSchema:
    task: TaskSchema | None = None
    state: AgentStateSchema = field(default_factory=AgentStateSchema)
    action_history: list[ActionHistoryEntry] = field(default_factory=list)
    state_transitions: list[dict[str, Any]] = field(default_factory=list)
