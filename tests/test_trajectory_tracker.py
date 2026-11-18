from trajectory.trajectory_tracker import TrajectoryTracker

tracker = TrajectoryTracker()

tracker.record_event("task_received", "User requested an email extension")
tracker.record_event("plan_created", "Generated a six-step execution plan")
tracker.record_event(
    "action_proposed", "Proposed sending an email", status="awaiting_authorization"
)

print("Agent Trajectory:")
for event in tracker.get_trajectory():
    print(event)
