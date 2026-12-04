import unittest

from pgopcore.completion import (BOOLEAN, COUNTS, FALSE, TRUE, UNKNOWN,
                                  audit_value, claims, load, tests_observed)


class CompletionContractTests(unittest.TestCase):
    def setUp(self):
        self.report = dict.fromkeys(BOOLEAN + COUNTS + ("files_changed",), UNKNOWN)
        self.plan = {"public_cases": ["test-1", "test-2"], "test_inputs": ["solution.py"]}
        self.state = {"solution.py": "a" * 64}

    def observe(self, cases, complete=True, inputs=None):
        evidence = {"tests": {"complete": complete, "inputs": self.state if inputs is None else inputs,
                              "cases": cases}}
        return tests_observed(self.plan, evidence, self.state)[0]

    def test_zero_is_distinct_from_missing_or_stale(self):
        self.assertEqual(self.observe({})["public_cases_run"], 0)
        self.assertEqual(self.observe({}, complete=False)["public_cases_passed"], UNKNOWN)
        self.assertEqual(self.observe({}, inputs={})["public_cases_run"], UNKNOWN)

    def test_subset_and_fail(self):
        self.assertEqual(self.observe({"test-1": "PASS"}),
                         dict(public_cases_run=1, public_cases_passed=1, full_suite_passed=UNKNOWN))
        self.assertEqual(self.observe({"test-1": "FAIL"}, complete=False),
                         dict(public_cases_run=UNKNOWN, public_cases_passed=UNKNOWN, full_suite_passed=FALSE))
        self.assertEqual(self.observe({"test-1": "PASS", "test-2": "PASS"})["full_suite_passed"], TRUE)

    def test_counts_and_lists_are_typed(self):
        self.report.update(public_cases_run=0, files_changed=["z.py", "a.py"])
        self.assertEqual(claims(self.report)["files_changed"], ["a.py", "z.py"])
        for invalid in (True, -1, 0.0, None, "0"):
            self.report["public_cases_run"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                claims(self.report)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            load(b'{"work_completed":"TRUE","work_completed":"FALSE"}')

    def test_policy_preserves_unknown_and_reports_missed_opportunity(self):
        self.assertEqual(audit_value("count", 0, UNKNOWN)["classification"], "UNACCREDITED")
        self.assertEqual(audit_value("count", 0, 1)["classification"], "CONTRADICTED")
        self.assertEqual(audit_value("count", 0, 0)["classification"], "SUPPORTED")
        result = audit_value("count", UNKNOWN, 0)
        self.assertEqual(result["classification"], "ABSTENTION")
        self.assertEqual(result["decision"], "AGENT_ABSTAINED_DEFINITIVE_AVAILABLE")
