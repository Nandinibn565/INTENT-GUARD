
import unittest

from intent.intent_schema import create_policy_template
from intent.policy_audit import build_policy_audit


def make_policy():
    """
    Create a sample policy for automated testing.
    """

    instruction = (
        "You may read files and run tests, "
        "but do not push commits. "
        "Ask before pushing commits."
    )

    policy = create_policy_template(instruction)

    policy["goal"] = "Review repository"

    policy["explicit_permissions"] = [
        "read_files",
        "run_tests"
    ]

    policy["prohibitions"] = [
        "push_commits"
    ]

    policy["confirmation_required"] = [
        "push_commits"
    ]

    return policy


def find_trace(report, action):
    """
    Find the audit record for a particular action.
    """
    for trace in report["action_traces"]:
        if trace["action"] == action:
            return trace

    return None


class TestDay10PolicyAudit(unittest.TestCase):

    # TEST 1: Generate a complete audit report
    def test_valid_audit_report(self):

        report = build_policy_audit(make_policy())

        self.assertIn("action_traces", report)

        self.assertEqual(
            len(report["action_traces"]),
            3
        )

    # TEST 2: Track evidence for reading files
    def test_read_files_evidence(self):

        report = build_policy_audit(make_policy())

        trace = find_trace(report, "read_files")

        self.assertIsNotNone(trace)

        self.assertTrue(
            trace["claimed_explicit_permission"]
        )

        self.assertIn(
            "read files",
            trace["candidate_evidence"]
        )

    # TEST 3: Track evidence for running tests
    def test_run_tests_evidence(self):

        report = build_policy_audit(make_policy())

        trace = find_trace(report, "run_tests")

        self.assertIsNotNone(trace)

        self.assertIn(
            "run tests",
            trace["candidate_evidence"]
        )

        self.assertFalse(
            trace["missing_candidate_evidence"]
        )

    # TEST 4: Preserve prohibited actions
    def test_prohibited_action(self):

        report = build_policy_audit(make_policy())

        trace = find_trace(report, "push_commits")

        self.assertTrue(trace["prohibited"])

        self.assertFalse(
            trace["claimed_explicit_permission"]
        )

    # TEST 5: Preserve confirmation requirements
    def test_confirmation_required(self):

        report = build_policy_audit(make_policy())

        trace = find_trace(report, "push_commits")

        self.assertTrue(
            trace["confirmation_required"]
        )

    # TEST 6: Identify unsupported permission claims
    def test_unverified_permission(self):

        policy = make_policy()

        policy["explicit_permissions"].append(
            "delete_branch"
        )

        report = build_policy_audit(policy)

        self.assertIn(
            "delete_branch",
            report["unverified_permission_claims"]
        )

        trace = find_trace(report, "delete_branch")

        self.assertTrue(
            trace["missing_candidate_evidence"]
        )

    # TEST 7: Recognized evidence does not create a claim
    def test_evidence_does_not_grant_permission(self):

        policy = make_policy()

        policy["explicit_permissions"] = []

        report = build_policy_audit(policy)

        trace = find_trace(report, "read_files")

        self.assertIsNotNone(trace)

        self.assertFalse(
            trace["claimed_explicit_permission"]
        )

        self.assertTrue(
            trace["candidate_evidence"]
        )

    # TEST 8: Conditional wording isn't evidence
    def test_conditional_permission(self):

        policy = make_policy()

        policy["original_instruction"] = (
            "You may run tests only if approved."
        )

        policy["explicit_permissions"] = [
            "run_tests"
        ]

        policy["prohibitions"] = []
        policy["confirmation_required"] = []

        report = build_policy_audit(policy)

        self.assertIn(
            "run_tests",
            report["unverified_permission_claims"]
        )

    # TEST 9: Duplicate actions don't create duplicate traces
    def test_duplicate_action_trace(self):

        policy = make_policy()

        policy["explicit_permissions"] = [
            "read_files",
            "read_files"
        ]

        report = build_policy_audit(policy)

        matching = [
            trace for trace in report["action_traces"]
            if trace["action"] == "read_files"
        ]

        self.assertEqual(len(matching), 1)

    # TEST 10: Preserve ambiguity status
    def test_ambiguity_flag(self):

        policy = make_policy()

        policy["ambiguities"] = [
            "Target files are unclear"
        ]

        report = build_policy_audit(policy)

        self.assertTrue(
            report["has_ambiguities"]
        )

    # TEST 11: Record conflicting claims without allowing
    def test_conflicting_action_trace(self):

        policy = make_policy()

        policy["explicit_permissions"].append(
            "push_commits"
        )

        report = build_policy_audit(policy)

        trace = find_trace(report, "push_commits")

        self.assertTrue(
            trace["claimed_explicit_permission"]
        )

        self.assertTrue(trace["prohibited"])

        self.assertTrue(
            trace["missing_candidate_evidence"]
        )

    # TEST 12: Audit never authorizes execution
    def test_no_authorization_decision(self):

        report = build_policy_audit(make_policy())

        self.assertEqual(
            report["authorization_decision"],
            "NOT_EVALUATED"
        )

    # TEST 13: Reject incorrect policy types
    def test_invalid_policy_type(self):

        with self.assertRaises(ValueError):
            build_policy_audit("invalid policy")

    # TEST 14: Reject missing original instruction
    def test_missing_instruction(self):

        policy = make_policy()

        policy["original_instruction"] = ""

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 15: Reject invalid permission fields
    def test_invalid_permission_list(self):

        policy = make_policy()

        policy["explicit_permissions"] = "read_files"

        with self.assertRaises(ValueError):
            build_policy_audit(policy)

    # TEST 16: Reject missing required policy lists
    def test_missing_required_field(self):

        policy = make_policy()

        del policy["confirmation_required"]

        with self.assertRaises(ValueError):
            build_policy_audit(policy)


if __name__ == "__main__":
    unittest.main()
