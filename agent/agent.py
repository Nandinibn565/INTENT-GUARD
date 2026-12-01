from agent.execution_controller import ExecutionController
from authorization.integration import (
    IntegratedAuthorizationEngine,
    to_authorized_action_payload,
    to_execution_controller_decision,
)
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
        self.execution_controller = ExecutionController()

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

    def authorize_and_execute(
        self,
        proposal,
        authorization_engine,
        tool_registry,
        agent_context=None,
        plan_step=None,
    ):
        """
        Authorize a proposal, check drift, and execute only
        an explicitly registered tool when all checks pass.
        """

        if plan_step is not None:
            self.context_manager.start_step(plan_step)

        self.trajectory_tracker.record_event(
            "action_proposed",
            {"tool_name": proposal.get("tool_name")},
        )

        # Step 1: Person 2 authorization â€” no execution here.
        decision = authorization_engine.authorize_proposal(
            proposal,
            agent_context=agent_context or self.context_manager.get_context(),
            trajectory=self.trajectory_tracker.get_trajectory(),
        )

        authorized_action = to_authorized_action_payload(decision)
        decision_string = to_execution_controller_decision(decision)

        # Step 2: Check authorization and drift.
        actual_action = {
            "tool_name": proposal.get("tool_name"),
            "action": proposal.get("action"),
            "parameters": proposal.get("parameters", {}),
        }

        controller_result = self.execution_controller.evaluate(
            authorized_action,
            actual_action,
            decision_string,
        )

        self.trajectory_tracker.record_event(
            "authorization_checked",
            {
                "decision": decision_string,
                "controller_status": controller_result["status"],
                "execute": controller_result["execute"],
            },
        )

        # Stop immediately if authorization or drift fails.
        if not controller_result["execute"]:
            if plan_step is not None:
                self.context_manager.block_step(
                    plan_step, controller_result["reason"]
                )
            self.context_manager.update_last_action(
                {
                    "proposal": proposal,
                    "status": controller_result["status"],
                }
            )
            return {
                "status": controller_result["status"],
                "executed": False,
                "reason": controller_result["reason"],
                "authorization": decision,
                "controller": controller_result,
            }

        # Step 3: Only retrieve tools from the explicit registry.
        tool_name = proposal.get("tool_name")

        try:
            tool = tool_registry.get(tool_name)
        except KeyError:
            self.trajectory_tracker.record_event(
                "tool_not_registered",
                {"tool_name": tool_name},
                status="blocked",
            )
            if plan_step is not None:
                self.context_manager.block_step(
                    plan_step, f"Tool '{tool_name}' is not registered."
                )
            return {
                "status": "BLOCK",
                "executed": False,
                "reason": f"Tool '{tool_name}' is not registered.",
                "authorization": decision,
                "controller": controller_result,
            }

        # Step 4: Execute only after authorization and drift checks.
        try:
            result = tool.function(**proposal.get("parameters", {}))
        except Exception as error:
            if plan_step is not None:
                self.context_manager.block_step(
                    plan_step, f"Tool execution failed: {type(error).__name__}"
                )
            self.trajectory_tracker.record_event(
                "tool_execution_failed",
                {
                    "tool_name": tool_name,
                    "error_type": type(error).__name__,
                },
                status="failed",
            )
            return {
                "status": "ERROR",
                "executed": True,
                "reason": "The registered tool raised an exception.",
                "authorization": decision,
                "controller": controller_result,
            }

        if plan_step is not None:
            self.context_manager.complete_step(plan_step)

        self.context_manager.update_last_action(
            {
                "tool_name": tool_name,
                "action": proposal.get("action"),
                "status": "executed",
            }
        )

        self.trajectory_tracker.record_event(
            "tool_executed",
            {"tool_name": tool_name},
            status="success",
        )

        return {
            "status": "EXECUTED",
            "executed": True,
            "result": result,
            "authorization": decision,
            "controller": controller_result,
        }

    def execute_task_proposal(
        self,
        task_result,
        proposal,
        tool_registry,
        agent_context=None,
        plan_step=None,
    ):
        """
        Build Person 2's authorization engine from the task policy,
        then authorize, check drift, and execute the explicit proposal.
        """
        if not isinstance(task_result, dict) or "policy" not in task_result:
            raise ValueError("A task result containing a policy is required.")

        authorization_engine = IntegratedAuthorizationEngine.from_agent_task_result(
            task_result
        )

        return self.authorize_and_execute(
            proposal,
            authorization_engine,
            tool_registry,
            agent_context=agent_context,
            plan_step=plan_step,
        )


if __name__ == "__main__":
    agent = Agent()
    agent.receive_task(
        "Diagnose why my Python tests are failing. "
        "You may read files and run tests, "
        "but do not modify files or push commits."
    )
