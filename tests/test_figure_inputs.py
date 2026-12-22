"""Compare figure source arrays with the report without importing matplotlib."""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "free5gc_full_deployment"


class FigureInputs(unittest.TestCase):
    def test_plot_data(self):
        tree = ast.parse((ROOT / "figures/generate_result_plots.py").read_text(encoding="utf-8"))
        data = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                key = node.targets[0].id
                if key in {"confirmed", "total", "models", "cost", "fix_count"}:
                    data[key] = ast.literal_eval(node.value)
        report = (ROOT / "FYP_Report_main_upgraded.tex").read_text(encoding="utf-8")
        rounds = re.findall(r"^Round (\d+) & (\d+)/(\d+)", report, re.M)
        expected = [(str(i), str(v), str(data["total"])) for i, v in enumerate(data["confirmed"], 1)]
        self.assertEqual(rounds, expected)
        for model, cost, passed in zip(data["models"], data["cost"], data["fix_count"], strict=True):
            row = next(line for line in report.splitlines() if line.startswith(model + " & 6/6 & "))
            cells = row.split(" & ")
            self.assertEqual(int(cells[2]), passed)
            self.assertEqual(float(cells[-1].strip(" \\$")), cost)
