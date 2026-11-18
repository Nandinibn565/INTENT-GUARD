class DriftDetector:

    def detect_drift(self, authorized_action, actual_action):
        if not isinstance(authorized_action, dict) or not isinstance(
            actual_action, dict
        ):
            raise ValueError("Both actions must be dictionaries.")

        fields_to_check = ["tool_name", "action", "parameters"]

        differences = {}

        for field in fields_to_check:
            authorized_value = authorized_action.get(field)
            actual_value = actual_action.get(field)

            if authorized_value != actual_value:
                differences[field] = {
                    "authorized": authorized_value,
                    "actual": actual_value,
                }

        return {
            "drift_detected": bool(differences),
            "differences": differences,
            "status": "BLOCK" if differences else "MATCH",
        }
