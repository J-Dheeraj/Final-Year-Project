"""Offline demonstration and report regression tests, with no live model calls."""
import subprocess
import sys
import unittest
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory

from december_tables import display_summary, render
from verify_report import check_text

ROOT = Path(__file__).resolve().parents[1]


class DemoEvidence(unittest.TestCase):
    def test_cli_and_no_writes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            copytree(ROOT / "real_upstream_case", root / "real_upstream_case",
                     ignore=lambda p, names: [n for n in names if not n.endswith("_harness_results.json")])
            out = root / "docs/evidence"
            out.mkdir(parents=True)
            for name, text in render(root).items():
                (out / name).write_text(text, encoding="utf-8")
            before = {p.name: p.read_bytes() for p in out.iterdir()}
            command = [sys.executable, str(ROOT / "december_tables.py"), "--format", "text",
                       "--root", str(root)]
            result = subprocess.run(command, cwd=root, capture_output=True, text=True, check=True)
            self.assertIn("Positive among binary labels: 32/46.", result.stdout)
            self.assertIn("Binary labels: 46/222 pairs.", result.stdout)
            self.assertIn("Nested results available: 43 of 46", result.stdout)
            self.assertIn("Pairs without a binary label: 176.", result.stdout)
            self.assertEqual(before, {p.name: p.read_bytes() for p in out.iterdir()})
            (out / "december.csv").write_text("stale")
            failed = subprocess.run(command, cwd=root, capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("stale or missing", failed.stderr)
            self.assertEqual(failed.stdout, "")
            self.assertEqual((out / "december.csv").read_text(), "stale")

    def test_zero_coverage(self):
        result = display_summary("provider,status,has_run_result\nClaude,INCOMPATIBLE,False\n")
        self.assertIn("No binary outcomes.", result)
        self.assertNotIn("0/0", result)

    def test_conflicting_pdf_row(self):
        text = """Claude 12 1 19 4 36
Ollama 4 2 24 6 36
Ollama 3 3 24 6 36
GPT 17 10 92 31 150
Total 32 14 135 41 222
Total (36 runs) 36/36 27 8 1 $33.18*
Estimated cost for six cases (USD)
Positive cases out of six"""
        with self.assertRaisesRegex(ValueError, "Ollama"):
            check_text(text)
