import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src import metrics


class CatalogueReporting(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.path = root / "CVE-2026-0001" / "report.json"
        self.path.parent.mkdir()
        redirect = patch.object(metrics, "REPORTS_DIR", root)
        redirect.start()
        self.addCleanup(redirect.stop)

    def test_string_false(self):
        for key in ("dynamically_confirmed", "patch_validated", "executed", "patch_attempted"):
            self.path.write_text(json.dumps({"exploit_artifacts": {key: "false"}}))
            with self.assertRaisesRegex(ValueError, key):
                metrics.compute_metrics()

    def test_corrupt_or_duplicate(self):
        for raw in ("{", '{"a":0,"a":1}'):
            self.path.write_text(raw)
            with self.assertRaises(ValueError):
                metrics.compute_metrics()

    def test_partial_metadata(self):
        self.path.write_text('{"total_llm_cost_usd":0.75,"elapsed_s":0}')
        m = metrics.compute_metrics()
        self.assertEqual(m["n_observed"], 0)
        self.assertEqual(m["elapsed_s_mean"], 0)
        report = metrics.render_markdown(m)
        self.assertIn("0.75 (1/1 records)", report)
        self.assertIn("Indeterminate: 1", report)
        self.assertNotIn("None", report)
