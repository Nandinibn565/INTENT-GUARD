from copy import deepcopy
from datetime import datetime, timezone


class TrajectoryTracker:
    """Records an auditable sequence of agent events."""

    def __init__(self):
        self.events = []
        self._next_event_id = 1

    def record_event(self, event_type, details, status="recorded"):
        if not isinstance(event_type, str) or not event_type.strip():
            raise ValueError("A valid event type is required.")

        if details is None or details == "" or details == {} or details == []:
            raise ValueError("Event details are required.")

        event = {
            "event_id": self._next_event_id,
            "event_type": event_type.strip(),
            "details": deepcopy(details),
            "status": status,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        self._next_event_id += 1
        self.events.append(event)

        return deepcopy(event)

    def get_trajectory(self):
        """Return a copy so external code cannot mutate stored history."""
        return deepcopy(self.events)

    def clear_trajectory(self):
        """Clear recorded events without reusing previous event IDs."""
        self.events.clear()
