"""Offline cross-checks for the September cohort and thesis appendix."""
import csv
import json
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class SeptemberEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tex = (ROOT / "free5gc_full_deployment/FYP_Report_main_upgraded.tex").read_text(encoding="utf-8")
        with (ROOT / "docs/evidence/september.csv").open(encoding="utf-8") as stream:
            cls.rows = [(r, json.loads((ROOT / r["path"]).read_bytes())) for r in csv.DictReader(stream)]

    def test_generation_attribution(self):
        self.assertEqual(len(self.rows), 84)
        positives = Counter()
        failed = Counter()
        for row, data in self.rows:
            art = data["exploit_artifacts"]
            if art["dynamically_confirmed"] is True:
                positives[row["cohort"]] += 1
                if art["generation_outcome"] != "llm_live_success":
                    self.assertEqual(art["generation_outcome"], "llm_live_failed")
                    failed[row["model"]] += 1
        self.assertEqual(positives, {"Local": 17, "Hosted": 36})
        self.assertEqual(failed, {"qwen2.5-coder_1.5b": 3, "codellama_13b": 1, "claude-sonnet-5": 1})
        self.assertIn("Four local positives and one hosted positive", self.tex)

    def test_hosted_appendix(self):
        table = self.tex.split(r"\label{tab:claude-per-cve}")[1].split(r"\end{longtable}")[0]
        indexed = {}
        for line in table.splitlines():
            if line.startswith(("Haiku ", "Opus ", "Sonnet ")):
                model, case, verdict, cost, time = line.rstrip(" \\").split(" & ")
                self.assertNotIn((model, case), indexed)
                indexed[model, case] = (verdict.replace(r"\_", "_"), float(cost), float(time))
        total = revisions = recorded = 0
        for row, data in self.rows:
            if row["cohort"] != "Hosted":
                continue
            model = row["model"].removeprefix("claude-").replace("-", " ", 1).replace("-", ".").capitalize()
            verdict, cost, time = indexed.pop((model, row["case"].split("-")[-1]))
            art = data["exploit_artifacts"]
            extra = sum(h.get("revision_cost_usd") or 0 for h in art["refinement_history"])
            amount = art["generation_cost_usd"] + art["patch_gen_cost_usd"] + extra
            self.assertEqual(verdict, art["patch_verdict"])
            self.assertAlmostEqual(cost, amount, delta=0.005001)
            self.assertAlmostEqual(time, data["elapsed_s"], delta=0.050001)
            total += amount
            revisions += extra
            recorded += data["total_llm_cost_usd"]
        self.assertFalse(indexed)
        for value, places in ((total, 7), (revisions, 7), (recorded, 4)):
            self.assertIn(f"{value:.{places}f}", self.tex)
        self.assertIn(f"Total (36 runs)}} & 36/36 & 27 & 8 & 1 & \\textbf{{\\${total:.2f}}}", self.tex)

    def test_typesetting(self):
        self.assertNotIn("\texttt{", self.tex)
        self.assertNotIn("\noindent ", self.tex)
        self.assertIn(r"\texttt{pipeline\_models.py}", self.tex)
