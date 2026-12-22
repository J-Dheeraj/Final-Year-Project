"""Offline checks against archived fields. No experiment execution."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from src import metrics
from study_reporting import assemble_report


class EvidenceIntegrity(unittest.TestCase):
    def setUp(self):
        self.deps = SimpleNamespace(cve_id="case", pipeline_id="id", completed=[], failed=[],
                                    errors=[], elapsed=lambda: 0)

    def test_zero_is_not_missing(self):
        for score, level, label in ((0.0, "NONE", "0.0"), (None, "UNKNOWN", "N/A")):
            result = assemble_report(self.deps, {"cvss_score": score}, {}, None)
            self.assertEqual(result["overall_risk"], level)
            self.assertIn("CVSS " + label, result["summary"])

    def test_wrong_case(self):
        result = assemble_report(self.deps, {"cve_id": "other", "cvss_score": 8}, {}, None)
        self.assertIsNone(result["advisory"])
        self.assertEqual(result["overall_risk"], "UNKNOWN")
        self.assertEqual(result["errors"], ["advisory: conflicting CVE ID"])

    def test_missing_patch_fields(self):
        with TemporaryDirectory() as folder, patch.object(metrics, "REPORTS_DIR", Path(folder)):
            path = Path(folder) / "CVE-2026-0001" / "report.json"
            path.parent.mkdir()
            for art in ({}, {"patch_attempted": True}):
                path.write_text(json.dumps({"exploit_artifacts": art}))
                result = metrics.compute_metrics()
                self.assertIsNone(result["patch_validation_rate"])
                self.assertEqual(result["n_validation_flags"], 0)
            for data in ({"cve_id": "other"}, {"exploit_artifacts": {"patch_validated": True}}):
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    metrics.compute_metrics()

    def test_repeated_job(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "jobs.json"
            path.write_text(json.dumps([{"model": "m", "cve": "c", "status": "ok"}] * 2))
            with self.assertRaisesRegex(ValueError, "duplicate"):
                metrics.job_coverage(path)

    def test_catalogue_publication(self):
        directory = metrics.REPORTS_DIR
        result = metrics.compute_metrics()
        self.assertEqual((result["n_cves"], result["n_confirmed"], result["n_attempt_flags"]), (6, 6, 0))
        jobs = metrics.job_coverage(directory / "delta_harness2_2026-12-14_summary.json")
        self.assertIn("36 distinct pairs. 36 jobs marked OK.", jobs)
        expected = metrics.render_markdown(result) + "\n" + jobs
        self.assertEqual((directory / "METRICS.md").read_text(encoding="utf-8"), expected)
