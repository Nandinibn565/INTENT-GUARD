class TaskPlanner:
    """Breaks a user task into manageable execution steps."""

    def create_plan(self, task: str) -> list:
        if not isinstance(task, str) or not task.strip():
            raise ValueError("A valid task is required.")

        plan = [
            {
                "step": 1,
                "description": "Analyze the user's requested outcome",
                "depends_on": [],
                "status": "pending",
            },
            {
                "step": 2,
                "description": "Identify the information and resources required",
                "depends_on": [1],
                "status": "pending",
            },
            {
                "step": 3,
                "description": "Determine the appropriate tool and proposed action",
                "depends_on": [2],
                "status": "pending",
            },
            {
                "step": 4,
                "description": "Submit the proposed action for authorization",
                "depends_on": [3],
                "status": "pending",
            },
            {
                "step": 5,
                "description": (
                    "Allow execution only after authorization and " "drift checks pass"
                ),
                "depends_on": [4],
                "requires_authorization": True,
                "requires_drift_check": True,
                "status": "pending",
            },
            {
                "step": 6,
                "description": "Record the execution result in the trajectory",
                "depends_on": [5],
                "status": "pending",
            },
        ]

        return plan
