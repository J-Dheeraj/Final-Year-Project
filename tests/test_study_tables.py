import unittest
from study_tables import render, summarize
from pathlib import Path
from types import SimpleNamespace
from study_reporting import assemble_report


class TableTests(unittest.TestCase):
    def test_sensitivity(self):
        rows = [dict(confirmed=v, attempted=False, verdict="unreported", review_required=False)
                for v in [True, False, None]]
        self.assertEqual(summarize(rows, 3)[4], "33.3% to 66.7%")

    def test_publication_matches_archive(self):
        root = Path(__file__).resolve().parents[1]
        for name, text in render(root / "reports").items():
            self.assertEqual((root / "docs/evidence" / name).read_text(encoding="utf-8"), text)

    def test_severity_disagreement(self):
        deps = SimpleNamespace(cve_id="case", pipeline_id="example", completed=[], failed=[],
                               errors=[], elapsed=lambda: 0)
        result = assemble_report(deps, {"severity": "LOW", "cvss_score": 9.8}, {}, None)
        self.assertEqual(result["overall_risk"], "CRITICAL")
        self.assertIn("CRITICAL", result["summary"])
        self.assertEqual(result["advisory"]["severity"], "LOW")
        self.assertTrue(result["errors"])
