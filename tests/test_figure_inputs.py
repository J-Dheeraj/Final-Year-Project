"""Ensure the two figures actually included in the report match the data."""
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "free5gc_full_deployment"


class FigureInputs(unittest.TestCase):
    def test_plot_data(self):
        subprocess.run([sys.executable, str(ROOT / "figures/generate_result_plots.py"), "--check"], check=True)
        report = (ROOT / "FYP_Report_main_upgraded.tex").read_text(encoding="utf-8")
        for stem in ("rounds", "hosted_cost"):
            self.assertEqual(report.count(r"\input{figures/" + stem + ".tex}"), 1)
        source = (ROOT / "figures/hosted_cost.tex").read_text(encoding="utf-8")
        self.assertIn("Estimated cost for six cases (USD)", source)
        self.assertEqual(source.count("circle (3pt)"), 6)
