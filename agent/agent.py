from agent.planning.planner import TaskPlanner
from agent.memory.context_manager import ContextManager
from trajectory.trajectory_tracker import TrajectoryTracker
from intent.policy_generator import generate_policy_from_instruction


class Agent:
    def __init__(self, policy_client=None):
        self.name = "IntentGuard Agent"
        self.planner = TaskPlanner()
        self.context_manager = ContextManager()
        self.trajectory_tracker = TrajectoryTracker()
        self.policy_client = policy_client

    def receive_task(self, task):
        if not isinstance(task, str) or not task.strip():
            raise ValueError("A valid task is required.")

        task = task.strip()

        print(f"\nReceived task: {task}")

        self.context_manager.start_task(task)

        self.trajectory_tracker.record_event("task_received", {"task": task})

        # Generate the structured policy using Person 1's module.
        policy = generate_policy_from_instruction(task, client=self.policy_client)

        self.trajectory_tracker.record_event(
            "policy_generated",
            {
                "goal": policy["goal"],
                "explicit_permissions": policy["explicit_permissions"],
                "prohibitions": policy["prohibitions"],
                "ambiguities": policy["ambiguities"],
            },
        )

        print("\nGenerated Authorization Policy:")
        print(policy)

        # Create the task plan.
        plan = self.planner.create_plan(task)

        print("\nGenerated Execution Plan:")

        for step in plan:
            self.context_manager.update_step(step)
            self.context_manager.add_pending_step(step)

            print(f"{step['step']}. {step['description']}")

        self.trajectory_tracker.record_event("plan_generated", {"steps": plan})

        print("\nAuthorization status: PENDING")
        print("No actions have been executed.")

        return {
            "task": task,
            "policy": policy,
            "plan": plan,
            "trajectory": self.trajectory_tracker.get_trajectory(),
        }


if __name__ == "__main__":
    agent = Agent()
    agent.receive_task(
        "Diagnose why my Python tests are failing. "
        "You may read files and run tests, "
        "but do not modify files or push commits."
    )
