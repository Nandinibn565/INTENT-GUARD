import unittest
from datetime import datetime

from trajectory.trajectory_tracker import TrajectoryTracker


class TestTrajectoryTracker(unittest.TestCase):

    def setUp(self):
        self.tracker = TrajectoryTracker()

    def test_record_event(self):
        event = self.tracker.record_event(
            "task_received", "User requested an email extension"
        )

        self.assertEqual(event["event_id"], 1)
        self.assertEqual(event["event_type"], "task_received")
        self.assertEqual(event["status"], "recorded")

    def test_event_has_valid_timestamp(self):
        event = self.tracker.record_event("task_received", "Task received")

        timestamp = datetime.fromisoformat(event["timestamp"])
        self.assertIsNotNone(timestamp.tzinfo)

    def test_event_ids_increment(self):
        first = self.tracker.record_event("task_received", "Task received")
        second = self.tracker.record_event("plan_created", "Plan created")

        self.assertEqual(first["event_id"], 1)
        self.assertEqual(second["event_id"], 2)

    def test_custom_status(self):
        event = self.tracker.record_event(
            "action_proposed",
            "Proposed sending an email",
            status="awaiting_authorization",
        )

        self.assertEqual(event["status"], "awaiting_authorization")

    def test_get_trajectory(self):
        self.tracker.record_event("task_received", "Task received")
        self.tracker.record_event("plan_created", "Plan created")

        trajectory = self.tracker.get_trajectory()

        self.assertEqual(len(trajectory), 2)
        self.assertEqual(trajectory[0]["event_type"], "task_received")

    def test_clear_trajectory(self):
        self.tracker.record_event("task_received", "Task received")

        self.tracker.clear_trajectory()

        self.assertEqual(self.tracker.get_trajectory(), [])

    def test_empty_event_type_raises_error(self):
        with self.assertRaises(ValueError):
            self.tracker.record_event("", "Some details")

    def test_empty_details_raises_error(self):
        with self.assertRaises(ValueError):
            self.tracker.record_event("task_received", "")


if __name__ == "__main__":
    unittest.main()
