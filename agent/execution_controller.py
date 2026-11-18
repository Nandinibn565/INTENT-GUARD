from authorization.authorization_guard import AuthorizationGuard
from monitoring.drift_detector import DriftDetector


class ExecutionController:
    """Controls whether a proposed action is safe to execute."""

    def __init__(self):
        self.authorization_guard = AuthorizationGuard()
        self.drift_detector = DriftDetector()

    def evaluate(self, authorized_action, actual_action, decision):
        authorization = self.authorization_guard.enforce(decision)

        if not authorization["execute"]:
            return {
                "status": authorization["status"],
                "execute": False,
                "reason": authorization["message"],
                "drift": None,
            }

        try:
            drift = self.drift_detector.detect_drift(
                authorized_action,
                actual_action,
            )
        except (ValueError, TypeError) as error:
            return {
                "status": "BLOCK",
                "execute": False,
                "reason": f"Invalid action data. Execution blocked: {error}",
                "drift": None,
            }

        if drift["drift_detected"]:
            return {
                "status": "BLOCK",
                "execute": False,
                "reason": "Action drift detected. Execution blocked.",
                "drift": drift,
            }

        return {
            "status": "ALLOW",
            "execute": True,
            "reason": "Authorization and drift checks passed.",
            "drift": drift,
        }
