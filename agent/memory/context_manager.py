from copy import deepcopy


class ContextManager:
    def __init__(self):
        self.context = {}

    def start_task(self, task):
        if not isinstance(task, str) or not task.strip():
            raise ValueError("A valid task is required.")

        self.context = {
            "task": task.strip(),
            "current_step": None,
            "completed_steps": [],
            "pending_steps": [],
            "blocked_steps": [],
            "last_action": None,
        }

        return deepcopy(self.context)

    def update_step(self, step):
        self.context["current_step"] = step

    def start_step(self, step):
        if step not in self.context["pending_steps"]:
            raise ValueError("Step must be pending before it can start.")

        self.context["pending_steps"].remove(step)

        if isinstance(step, dict):
            step["status"] = "in_progress"

        self.context["current_step"] = step
        return deepcopy(self.context)

    def add_completed_step(self, step):
        if step not in self.context["completed_steps"]:
            self.context["completed_steps"].append(step)

    def complete_step(self, step):
        if step in self.context["pending_steps"]:
            self.context["pending_steps"].remove(step)

        if step not in self.context["completed_steps"]:
            self.context["completed_steps"].append(step)

        if isinstance(step, dict):
            step["status"] = "completed"
            step.pop("blocked_reason", None)

        if self.context.get("current_step") == step:
            self.context["current_step"] = None

        return deepcopy(self.context)

    def block_step(self, step, reason):
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("A blocking reason is required.")

        if step in self.context["pending_steps"]:
            self.context["pending_steps"].remove(step)

        if step not in self.context["blocked_steps"]:
            self.context["blocked_steps"].append(step)

        if isinstance(step, dict):
            step["status"] = "blocked"
            step["blocked_reason"] = reason.strip()

        if self.context.get("current_step") == step:
            self.context["current_step"] = None

        return deepcopy(self.context)

    def add_pending_step(self, step):
        if step not in self.context["pending_steps"]:
            self.context["pending_steps"].append(step)

    def update_last_action(self, action):
        self.context["last_action"] = action

    def get_context(self):
        return deepcopy(self.context)

    def clear_context(self):
        self.context = {}
