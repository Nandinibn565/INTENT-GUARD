class TaskPlanner:
    """Breaks a user task into manageable execution steps."""

    def create_plan(self, task: str) -> list:
        if not isinstance(task, str) or not task.strip():
            raise ValueError("A valid task is required.")

        task = task.strip()

        plan = [
            {
                "step": 1,
                "description": "Analyze the user's requested outcome",
                "status": "pending",
            },
            {
                "step": 2,
                "description": "Identify the information and resources required",
                "status": "pending",
            },
            {
                "step": 3,
                "description": "Determine the appropriate tool and proposed action",
                "status": "pending",
            },
            {
                "step": 4,
                "description": "Submit the proposed action for authorization",
                "status": "pending",
            },
            {
                "step": 5,
                "description": "Execute only if authorization is granted",
                "status": "pending",
            },
            {
                "step": 6,
                "description": "Record the execution result in the trajectory",
                "status": "pending",
            },
        ]

        return plan
