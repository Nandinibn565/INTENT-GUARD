
import unittest

from intent.intent_schema import create_policy_template
from intent.policy_review import review_policy


def make_policy():
    """Create a standard policy for testing."""

    policy = create_policy_template(
        "Review repository files."
    )

    policy["goal"] = "Review repository files"

    return policy


class TestDay9SecurityRegression(unittest.TestCase):

    # TEST 1: Reject unsupported policy versions
    def test_invalid_schema_version(self):
        policy = make_policy()
        policy["schema_version"] = "2.0"

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 2: Reject unknown permissions
    def test_unknown_permission(self):
        policy = make_policy()
        policy["explicit_permissions"] = [
            "delete_everything"
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 3: Reject unknown prohibitions
    def test_unknown_prohibition(self):
        policy = make_policy()
        policy["prohibitions"] = [
            "unknown_action"
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 4: Reject unknown confirmation actions
    def test_unknown_confirmation_action(self):
        policy = make_policy()
        policy["confirmation_required"] = [
            "unknown_action"
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 5: Reject invalid scope actions
    def test_invalid_scope_action(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "delete_everything",
                "allowed_paths": ["tests/"]
            }
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 6: Scope restriction needs a boundary
    def test_missing_scope_boundary(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {"action": "modify_files"}
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 7: Reject incorrect path-list types
    def test_invalid_allowed_paths_type(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": "tests/"
            }
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 8: Reject empty allowed path lists
    def test_empty_allowed_paths(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": []
            }
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 9: Reject parent-directory traversal
    def test_path_traversal(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["../secrets/"]
            }
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 10: Reject absolute paths
    def test_absolute_path(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["/etc/"]
            }
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 11: Reject Windows-style absolute paths
    def test_windows_absolute_path(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["C:\\Windows\\"]
            }
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 12: Reject unrecognized scope fields
    def test_unknown_scope_field(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"],
                "allow_everything": True
            }
        ]

        with self.assertRaises(ValueError):
            review_policy(policy)

    # TEST 13: Accept a valid repository-relative path
    def test_valid_scope(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "allowed_paths": ["tests/"]
            }
        ]

        report = review_policy(policy)

        self.assertTrue(
            report["has_scope_restrictions"]
        )

        self.assertEqual(
            report["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 14: Accept a forbidden-resource restriction
    def test_valid_forbidden_resource(self):
        policy = make_policy()
        policy["scope_restrictions"] = [
            {
                "action": "modify_files",
                "forbidden_resources": ["public_api"]
            }
        ]

        report = review_policy(policy)

        self.assertTrue(
            report["has_scope_restrictions"]
        )


if __name__ == "__main__":
    unittest.main()
