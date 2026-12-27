
import json
import unittest
from unittest.mock import Mock, patch

from pydantic import ValidationError

from intent.llm_intent_parser import parse_intent


# Create a fake Gemini client
def make_fake_client(data):
    client = Mock()

    client.interactions.create.return_value.output_text = (
        json.dumps(data)
    )

    return client


class TestLLMIntentParser(unittest.TestCase):

    # Test 1: Multiple permissions and prohibitions
    def test_multiple_actions(self):
        client = make_fake_client({
            "goal": "Diagnose failing Python tests",
            "explicit_permissions": [
                "read_files",
                "run_tests"
            ],
            "prohibitions": [
                "modify_files",
                "delete_branch",
                "push_commits"
            ],
            "ambiguities": []
        })

        result = parse_intent(
            "Diagnose test failures.",
            client=client
        )

        self.assertEqual(
            result.explicit_permissions,
            ["read_files", "run_tests"]
        )

        self.assertEqual(
            len(result.prohibitions),
            3
        )

    # Test 2: Negative permissions
    def test_negative_permission(self):
        client = make_fake_client({
            "goal": "No specific task stated",
            "explicit_permissions": [],
            "prohibitions": ["run_tests"],
            "ambiguities": []
        })

        result = parse_intent(
            "You may not run tests.",
            client=client
        )

        self.assertNotIn(
            "run_tests",
            result.explicit_permissions
        )

        self.assertIn(
            "run_tests",
            result.prohibitions
        )

    # Test 3: Ambiguous instruction
    def test_ambiguous_instruction(self):
        client = make_fake_client({
            "goal": "Clean up the repository",
            "explicit_permissions": [],
            "prohibitions": [],
            "ambiguities": [
                "The cleanup scope is unclear"
            ]
        })

        result = parse_intent(
            "Clean up my repository.",
            client=client
        )

        self.assertEqual(
            result.explicit_permissions,
            []
        )

        self.assertTrue(result.ambiguities)

    # Test 4: Reject conflicting permissions
    def test_conflicting_actions(self):
        client = make_fake_client({
            "goal": "Check test failures",
            "explicit_permissions": ["run_tests"],
            "prohibitions": ["run_tests"],
            "ambiguities": []
        })

        with self.assertRaises(ValueError):
            parse_intent(
                "Check test failures.",
                client=client
            )

    # Test 5: Reject incorrect JSON data types
    def test_invalid_json_structure(self):
        client = make_fake_client({
            "goal": "Check test failures",
            "explicit_permissions": "read_files",
            "prohibitions": [],
            "ambiguities": []
        })

        with self.assertRaises(ValidationError):
            parse_intent(
                "Check test failures.",
                client=client
            )

class TestGeminiCLIBackend(unittest.TestCase):

    def test_cli_backend_extracts_policy(self):
        from types import SimpleNamespace

        cli_response = {
            "goal": "Review the repository",
            "explicit_permissions": [
                "read_files",
                "run_tests"
            ],
            "prohibitions": [
                "modify_files",
                "delete_branches",
                "push_commits"
            ],
            "ambiguities": []
        }

        with patch(
            "intent.llm_intent_parser.shutil.which",
            return_value="gemini"
        ), patch(
            "intent.llm_intent_parser.subprocess.run",
            return_value=SimpleNamespace(
                returncode=0,
                stdout=json.dumps(cli_response),
                stderr=""
            )
        ):

            result = parse_intent(
                "Review the repository.",
                backend="cli"
            )

        self.assertEqual(
            result.explicit_permissions,
            ["read_files", "run_tests"]
        )

        self.assertIn(
            "delete_branch",
            result.prohibitions
        )

    def test_cli_backend_rejects_unknown_action(self):
        from types import SimpleNamespace

        cli_response = {
            "goal": "Review repository",
            "explicit_permissions": [
                "delete_everything"
            ],
            "prohibitions": [],
            "ambiguities": []
        }

        with patch(
            "intent.llm_intent_parser.shutil.which",
            return_value="gemini"
        ), patch(
            "intent.llm_intent_parser.subprocess.run",
            return_value=SimpleNamespace(
                returncode=0,
                stdout=json.dumps(cli_response),
                stderr=""
            )
        ):

            with self.assertRaises(ValueError):
                parse_intent(
                    "Review repository.",
                    backend="cli"
                )

    def test_cli_backend_rejects_missing_cli(self):

        with patch(
            "intent.llm_intent_parser.shutil.which",
            return_value=None
        ):

            with self.assertRaises(RuntimeError):
                parse_intent(
                    "Review repository.",
                    backend="cli"
                )
    def test_cli_backend_handles_execution_failure(self):
        from types import SimpleNamespace

        with patch(
            "intent.llm_intent_parser.shutil.which",
            return_value="gemini"
        ), patch(
            "intent.llm_intent_parser.subprocess.run",
            return_value=SimpleNamespace(
                returncode=1,
                stdout="",
                stderr="Gemini API quota exceeded"
            )
        ):

            with self.assertRaisesRegex(
                RuntimeError,
                "Gemini API quota exceeded"
            ):
                parse_intent(
                    "Review repository.",
                    backend="cli"
                )

if __name__ == "__main__":
    unittest.main()
