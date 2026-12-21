"""Offline regression checks for the thesis tables and source archives."""
import csv
import json
import unittest
from collections import Counter
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from december_tables import count_statuses, load_provider, render

ROOT = Path(__file__).resolve().parents[1]
TEX = ROOT / "free5gc_full_deployment/FYP_Report_main_upgraded.tex"


class EvidenceTables(unittest.TestCase):
    def test_bad_status(self):
        for status in ("TOTAL", "", None, "OTHER"):
            with self.subTest(status=status), self.assertRaises(ValueError):
                count_statuses({"m": {"case": {"status": status}}})

    def test_inconsistent_result(self):
        with self.assertRaises(ValueError):
            count_statuses({"m": {"c": {"status": "EXPLOITED", "run_result": {"exploited": False}}}})

    def test_roster_and_duplicates(self):
        data = dict(models=["m"], cves=["c"], results={"m": {"c": {"status": "NOT_EXPLOITED"}}})
        with TemporaryDirectory() as directory:
            path = Path(directory) / "test.json"
            for change in (dict(models=["a"]), dict(models=["m", "m"]),
                           dict(cves=["c", "d"]), dict(total_exploited=1)):
                path.write_text(json.dumps(data | change))
                with self.assertRaises(ValueError):
                    load_provider(path)
            path.write_text('{"models":["m"],' + json.dumps(data)[1:])
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_provider(path)

    def test_december_claims(self):
        thesis = TEX.read_text(encoding="utf-8").split("December package evaluation by archived status.")[1]
        table = thesis.split("\\end{tabular}")[0]
        readme = (ROOT / "README.md").read_text(encoding="utf-8").split("| Archive | Positive |")[1]
        rows = list(csv.DictReader(StringIO(render(ROOT)["december.csv"])))
        self.assertEqual(len(rows), 222)
        self.assertEqual(len({(r["provider"], r["model"], r["cve"]) for r in rows}), 222)
        supported = Counter(r["status"] for r in rows if r["has_run_result"] == "True")
        self.assertEqual(supported, {"EXPLOITED": 32, "NOT_EXPLOITED": 11})
        for label in ("Claude", "Ollama", "GPT", "Total"):
            selected = [r for r in rows if label == "Total" or r["provider"] == label]
            counts = Counter(r["status"] for r in selected)
            values = [counts[k] for k in ("EXPLOITED", "NOT_EXPLOITED", "INCOMPATIBLE", "NO_TARGET_APP")]
            cells = [label, *map(str, values), str(len(selected))]
            self.assertIn(" & ".join(cells) + r" \\", table.splitlines())
            matches = [line for line in readme.splitlines() if line.startswith("| [" + label + "]")
                       or line.startswith("| **" + label + "**")]
            self.assertEqual(len(matches), 1)
            self.assertEqual([c.strip(" *") for c in matches[0].split("|")[2:-1]], cells[1:])

    def test_local_denominators(self):
        table = TEX.read_text(encoding="utf-8").split(r"\label{tab:multi-model}")[1].split(r"\end{tabular}")[0]
        with (ROOT / "docs/evidence/september.csv").open(encoding="utf-8") as stream:
            local = [r for r in csv.DictReader(stream) if r["cohort"] == "Local"]
        self.assertEqual(len(local), 48)
        for model in {r["model"] for r in local}:
            group = [r for r in local if r["model"] == model]
            observed = sum(r["confirmed"] in ("True", "False") for r in group)
            yes, attempted, passed = (sum(r[k] == "True" for r in group)
                                      for k in ("confirmed", "attempted", "validated"))
            cells = [model.replace("_", ":"), f"{observed}/6",
                     f"{yes}/{observed}" if observed else "--",
                     f"{passed}/{attempted}" if attempted else "--"]
            self.assertIn(" & ".join(cells) + " & ", table.replace(r"\textsuperscript{*}", ""))
