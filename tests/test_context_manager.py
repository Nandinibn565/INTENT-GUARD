import unittest


from agent.memory.context_manager import ContextManager


class TestContextManager(unittest.TestCase):

    def setUp(self):
        self.manager = ContextManager()

    def test_start_task(self):
        context = self.manager.start_task("Send an email requesting an extension")

        self.assertEqual(context["task"], "Send an email requesting an extension")
        self.assertEqual(context["completed_steps"], [])
        self.assertEqual(context["pending_steps"], [])
        self.assertIsNone(context["current_step"])
        self.assertIsNone(context["last_action"])

    def test_update_step(self):
        self.manager.start_task("Test task")
        self.manager.update_step("Draft email")

        self.assertEqual(self.manager.get_context()["current_step"], "Draft email")

    def test_add_completed_and_pending_steps(self):
        self.manager.start_task("Test task")
        self.manager.add_completed_step("Analyze request")
        self.manager.add_pending_step("Submit for authorization")

        context = self.manager.get_context()

        self.assertIn("Analyze request", context["completed_steps"])
        self.assertIn("Submit for authorization", context["pending_steps"])

    def test_complete_step_moves_pending_to_completed(self):
        self.manager.start_task("Test task")
        step = "Read files"

        self.manager.add_pending_step(step)
        context = self.manager.complete_step(step)

        self.assertNotIn(step, context["pending_steps"])
        self.assertIn(step, context["completed_steps"])

    def test_complete_step_does_not_duplicate_completed_step(self):
        self.manager.start_task("Test task")
        step = "Read files"

        self.manager.add_pending_step(step)
        self.manager.complete_step(step)
        self.manager.complete_step(step)

        context = self.manager.get_context()

        self.assertEqual(context["completed_steps"].count(step), 1)

    def test_update_last_action(self):
        self.manager.start_task("Test task")
        action = {"tool_name": "email", "action": "send_email"}

        self.manager.update_last_action(action)

        self.assertEqual(self.manager.get_context()["last_action"], action)

    def test_clear_context(self):
        self.manager.start_task("Test task")
        self.manager.clear_context()

        self.assertEqual(self.manager.get_context(), {})

    def test_empty_task_raises_error(self):
        with self.assertRaises(ValueError):
            self.manager.start_task("   ")


if __name__ == "__main__":
    unittest.main()

def test_start_step_marks_step_in_progress():
    manager = ContextManager()
    manager.start_task("Test task")
    step = {"step": 1, "description": "Analyze task", "status": "pending"}
    manager.add_pending_step(step)

    context = manager.start_step(step)

    assert step["status"] == "in_progress"
    assert context["current_step"] == step
    assert step not in context["pending_steps"]


def test_complete_step_marks_status_and_clears_current_step():
    manager = ContextManager()
    manager.start_task("Test task")
    step = {"step": 1, "description": "Analyze task", "status": "pending"}
    manager.add_pending_step(step)
    manager.start_step(step)

    context = manager.complete_step(step)

    assert step["status"] == "completed"
    assert step in context["completed_steps"]
    assert context["current_step"] is None


def test_block_step_records_reason_and_clears_current_step():
    manager = ContextManager()
    manager.start_task("Test task")
    step = {"step": 1, "description": "Run action", "status": "pending"}
    manager.add_pending_step(step)
    manager.start_step(step)

    context = manager.block_step(step, "Authorization denied")

    assert step["status"] == "blocked"
    assert step["blocked_reason"] == "Authorization denied"
    assert step not in context["pending_steps"]
    assert step in context["blocked_steps"]
    assert context["current_step"] is None
