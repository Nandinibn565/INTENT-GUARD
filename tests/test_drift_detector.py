import unittest

from monitoring.drift_detector import DriftDetector


class TestDriftDetector(unittest.TestCase):

    def setUp(self):
        self.detector = DriftDetector()

        self.authorized = {
            "tool_name": "email",
            "action": "send_email",
            "parameters": {"recipient": "professorA@example.com"},
        }

    def test_matching_actions_have_no_drift(self):
        actual = {
            "tool_name": "email",
            "action": "send_email",
            "parameters": {"recipient": "professorA@example.com"},
        }

        result = self.detector.detect_drift(self.authorized, actual)

        self.assertFalse(result["drift_detected"])
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["differences"], {})

    def test_changed_recipient_detects_drift(self):
        actual = {
            "tool_name": "email",
            "action": "send_email",
            "parameters": {"recipient": "professorB@example.com"},
        }

        result = self.detector.detect_drift(self.authorized, actual)

        self.assertTrue(result["drift_detected"])
        self.assertEqual(result["status"], "BLOCK")
        self.assertIn("parameters", result["differences"])

    def test_changed_tool_detects_drift(self):
        actual = {**self.authorized, "tool_name": "calendar"}

        result = self.detector.detect_drift(self.authorized, actual)

        self.assertTrue(result["drift_detected"])
        self.assertIn("tool_name", result["differences"])

    def test_changed_action_detects_drift(self):
        actual = {**self.authorized, "action": "delete_email"}

        result = self.detector.detect_drift(self.authorized, actual)

        self.assertTrue(result["drift_detected"])
        self.assertIn("action", result["differences"])

    def test_invalid_inputs_raise_error(self):
        with self.assertRaises(ValueError):
            self.detector.detect_drift(self.authorized, "not a dictionary")


if __name__ == "__main__":
    unittest.main()
