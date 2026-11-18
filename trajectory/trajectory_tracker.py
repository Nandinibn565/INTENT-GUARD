from datetime import datetime, timezone


class TrajectoryTracker:
    def __init__(self):
        self.events = []

    def record_event(self, event_type, details, status="recorded"):
        if not event_type or not details:
            raise ValueError("Event type and details are required.")

        event = {
            "event_id": len(self.events) + 1,
            "event_type": event_type,
            "details": details,
            "status": status,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        self.events.append(event)
        return event

    def get_trajectory(self):
        return self.events.copy()

    def clear_trajectory(self):
        self.events.clear()
