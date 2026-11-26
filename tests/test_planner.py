import unittest

from agent.planning.planner import TaskPlanner


class TestTaskPlanner(unittest.TestCase):

    def setUp(self):
        self.planner = TaskPlanner()

    def test_create_plan_returns_six_steps(self):
        plan = self.planner.create_plan("Debug my Python tests")

        self.assertEqual(len(plan), 6)

    def test_plan_steps_are_sequential(self):
        plan = self.planner.create_plan("Debug my Python tests")

        self.assertEqual(
            [step["step"] for step in plan],
            [1, 2, 3, 4, 5, 6],
        )

    def test_plan_steps_start_as_pending(self):
        plan = self.planner.create_plan("Debug my Python tests")

        for step in plan:
            self.assertEqual(step["status"], "pending")

    def test_empty_task_raises_error(self):
        with self.assertRaises(ValueError):
            self.planner.create_plan("")

    def test_whitespace_task_raises_error(self):
        with self.assertRaises(ValueError):
            self.planner.create_plan("   ")

    def test_plan_steps_have_sequential_dependencies(self):
        plan = self.planner.create_plan("Debug my Python tests")

        self.assertEqual(plan[0]["depends_on"], [])

        for index in range(1, len(plan)):
            self.assertEqual(
                plan[index]["depends_on"],
                [plan[index - 1]["step"]],
            )

    def test_execution_step_requires_authorization_and_drift_check(self):
        plan = self.planner.create_plan("Debug my Python tests")

        execution_step = plan[4]

        self.assertTrue(execution_step["requires_authorization"])
        self.assertTrue(execution_step["requires_drift_check"])

    def test_trajectory_step_depends_on_execution_step(self):
        plan = self.planner.create_plan("Debug my Python tests")

        trajectory_step = plan[5]

        self.assertEqual(trajectory_step["depends_on"], [5])


if __name__ == "__main__":
    unittest.main()
