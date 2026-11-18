from agent.planning.planner import TaskPlanner


class Agent:
    def __init__(self):
        self.name = "IntentGuard Agent"
        self.planner = TaskPlanner()

    def receive_task(self, task):
        if not isinstance(task, str) or not task.strip():
            print("Error: A valid task is required.")
            return

        print(f"\nReceived task: {task}")

        plan = self.planner.create_plan(task)

        print("\nGenerated Execution Plan:")

        for step in plan:
            print(f"{step['step']}. {step['description']}")


if __name__ == "__main__":
    agent = Agent()
    agent.receive_task("Send an email requesting an extension")
