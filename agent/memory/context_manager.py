from copy import deepcopy
from datetime import datetime, timezone
from agent.agent_schema import ActionHistoryEntry, AgentStateSchema, ExecutionContextSchema, TaskSchema


class ContextManager:
    def __init__(self):
        self.context = {}

    def _record_transition(self, step, old_status, new_status):
        self.context.setdefault("state_transitions", []).append({
            "step": deepcopy(step),
            "from": old_status,
            "to": new_status,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })

    def record_action(self, action, status="recorded"):
        if not isinstance(action, dict):
            raise ValueError("Action must be a dictionary.")

        entry = {
            "action": deepcopy(action),
            "status": status,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        self.context.setdefault("action_history", []).append(entry)
        return deepcopy(entry)

    def start_task(self, task):
        if not isinstance(task, str) or not task.strip():
            raise ValueError("A valid task is required.")

        self.context = {
            "task": task.strip(),
            "status": "active",
            "current_step": None,
            "completed_steps": [],
            "pending_steps": [],
            "blocked_steps": [],
            "last_action": None,
            "action_history": [],
            "state_transitions": [],
        }
        self._record_transition(task.strip(), "idle", "active")
        return deepcopy(self.context)

    def update_step(self, step):
        self.context["current_step"] = step

    def start_step(self, step):
        if step not in self.context["pending_steps"]:
            raise ValueError("Step must be pending before it can start.")

        self.context["pending_steps"].remove(step)

        if isinstance(step, dict):
            step["status"] = "in_progress"

        self._record_transition(step, "pending", "in_progress")
        self.context["current_step"] = step
        return deepcopy(self.context)

    def add_completed_step(self, step):
        if step not in self.context["completed_steps"]:
            self.context["completed_steps"].append(step)

    def complete_step(self, step):
        if step in self.context["pending_steps"]:
            self.context["pending_steps"].remove(step)

        old_status = "in_progress" if self.context.get("current_step") == step else "pending"

        if step not in self.context["completed_steps"]:
            self.context["completed_steps"].append(step)

        if isinstance(step, dict):
            step["status"] = "completed"
            step.pop("blocked_reason", None)

        self._record_transition(step, old_status, "completed")

        if self.context.get("current_step") == step:
            self.context["current_step"] = None

        return deepcopy(self.context)

    def block_step(self, step, reason):
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("A blocking reason is required.")

        old_status = "in_progress" if self.context.get("current_step") == step else "pending"

        if step in self.context["pending_steps"]:
            self.context["pending_steps"].remove(step)

        if step not in self.context["blocked_steps"]:
            self.context["blocked_steps"].append(step)

        if isinstance(step, dict):
            step["status"] = "blocked"
            step["blocked_reason"] = reason.strip()

        self._record_transition(step, old_status, "blocked")

        if self.context.get("current_step") == step:
            self.context["current_step"] = None

        return deepcopy(self.context)

    def add_pending_step(self, step):
        if step not in self.context["pending_steps"]:
            self.context["pending_steps"].append(step)

    def update_last_action(self, action):
        self.context["last_action"] = deepcopy(action)
        self.record_action(action, status=action.get("status", "recorded"))

    def get_schema_snapshot(self):
        """Return the current context as structured agent schemas."""
        context = self.context

        task = None
        if context.get("task"):
            all_steps = (
                deepcopy(context.get("pending_steps", []))
                + deepcopy(context.get("completed_steps", []))
                + deepcopy(context.get("blocked_steps", []))
            )
            task = TaskSchema(
                task_id="current",
                goal=context["task"],
                steps=all_steps,
            )

        state = AgentStateSchema(
            status=context.get("status", "idle"),
            current_step=deepcopy(context.get("current_step")),
            completed_steps=deepcopy(context.get("completed_steps", [])),
            pending_steps=deepcopy(context.get("pending_steps", [])),
            blocked_steps=deepcopy(context.get("blocked_steps", [])),
        )

        history = [
            ActionHistoryEntry(
                action=deepcopy(entry["action"]),
                status=entry["status"],
                timestamp=entry["timestamp"],
            )
            for entry in context.get("action_history", [])
        ]

        return ExecutionContextSchema(
            task=task,
            state=state,
            action_history=history,
            state_transitions=deepcopy(context.get("state_transitions", [])),
        )

    def get_context(self):
        return deepcopy(self.context)

    def clear_context(self):
        self.context = {}
