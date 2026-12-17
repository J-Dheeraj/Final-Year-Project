import unittest
from types import SimpleNamespace

from study_reporting import assemble_report


class StudyReportingTests(unittest.TestCase):
    def setUp(self):
        self.deps = SimpleNamespace(cve_id="CVE-2026-12345", pipeline_id="example",
                                    completed=[], failed=[], errors=[], elapsed=lambda: 0)

    def test_bad_inputs_are_visible_without_echoing_content(self):
        result = assemble_report(self.deps, "private content", "[]", None)
        self.assertEqual(len(result["errors"]), 2)
        self.assertNotIn("private content", str(result))
        self.assertEqual(result["overall_risk"], "UNKNOWN")

    def test_optional_probe(self):
        for probe in (None, "null", "{}"):
            self.assertEqual(assemble_report(self.deps, "{}", "{}", probe)["errors"], [])

    def test_invalid_scores(self):
        for score in (True, "high", -1, 11, float("nan")):
            result = assemble_report(self.deps, {"cvss_score": score}, {}, None)
            self.assertEqual(result["overall_risk"], "UNKNOWN")
            self.assertEqual(result["errors"], ["advisory: invalid CVSS score"])

    def test_bad_versions_do_not_erase_valid_fields(self):
        advisory = {"cvss_score": 8.0, "patched_versions": "2.1"}
        result = assemble_report(self.deps, advisory, {"vulnerability_class": None}, None)
        self.assertEqual(result["overall_risk"], "HIGH")
        self.assertEqual(len(result["errors"]), 2)
        self.assertEqual(advisory["patched_versions"], "2.1")

    def test_preserve_prior_errors(self):
        self.deps.errors.append("previous")
        result = assemble_report(self.deps, '{"a":1,"a":2}', {}, None)
        self.assertEqual(result["errors"][0], "previous")
        self.assertEqual(len(result["errors"]), 2)
        self.assertEqual(self.deps.errors, ["previous"])
