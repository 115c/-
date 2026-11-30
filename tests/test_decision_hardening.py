import unittest

from pillars import decision


class TestDecisionHardening(unittest.TestCase):

    def test_permission_requires_exact_boolean_true(self):
        ok, _, _ = decision._gate_condition(
            {"action": "query"}, {"query": True})
        self.assertTrue(ok)

        for value in (False, "true", "false", 1, 0, None, [], {}):
            with self.subTest(value=value):
                ok, _, detail = decision._gate_condition(
                    {"action": "query"}, {"query": value})
                self.assertFalse(ok)
                self.assertEqual(detail["permission_type_valid"],
                                 type(value) is bool)

    def test_unknown_permission_is_denied(self):
        ok, _, _ = decision._gate_condition(
            {"action": "unknown"}, {"query": True})
        self.assertFalse(ok)

    def test_only_s1_to_s4_are_valid_risks(self):
        for level in ("S1", "S2", "S3", "S4"):
            with self.subTest(level=level):
                ok, _, detail = decision._gate_impact(
                    {"action": "query"}, {"query": level})
                self.assertTrue(ok)
                self.assertTrue(detail["risk_valid"])

    def test_invalid_or_missing_risk_is_denied(self):
        for level in ("S5", "UNKNOWN", "s1", None, 1):
            with self.subTest(level=level):
                ok, _, detail = decision._gate_impact(
                    {"action": "query"}, {"query": level})
                self.assertFalse(ok)
                self.assertFalse(detail["risk_valid"])

        ok, _, _ = decision._gate_impact(
            {"action": "query"}, {})
        self.assertFalse(ok)

    def test_malformed_action_does_not_pass_goal(self):
        ok, _, _ = decision._gate_goal(
            {"action": ["query"]}, {"query": True})
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
