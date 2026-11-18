from monitoring.drift_detector import DriftDetector

detector = DriftDetector()

authorized = {
    "tool_name": "email",
    "action": "send_email",
    "parameters": {"recipient": "professorA@example.com"},
}

actual = {
    "tool_name": "email",
    "action": "send_email",
    "parameters": {"recipient": "professorB@example.com"},
}

result = detector.detect_drift(authorized, actual)

print("Drift Detection Result:")
print(result)
