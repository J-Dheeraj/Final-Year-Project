import json
import unittest
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from unittest.mock import patch

from src import metrics
from src.metrics import job_coverage
from study_rosters import CASES, PROVIDER_MODELS, require_pairs
from verify_report import check_text


class PublicationTests(unittest.TestCase):
    def test_invalid_measurements(self):
        with TemporaryDirectory() as folder, patch.object(metrics, "REPORTS_DIR", Path(folder)):
            path = Path(folder) / "CVE-2026-0001" / "report.json"
            path.parent.mkdir()
            for raw in ('{"elapsed_s": -1}', '{"total_llm_duration_s": 1e400}',
                        '{"total_llm_input_tokens": true}', '{"total_llm_output_tokens": 2.5}',
                        '{"total_llm_cost_usd": -0.01}',
                        '{"exploit_artifacts": {"executed": false, "dynamically_confirmed": true}}'):
                with self.subTest(raw=raw), self.assertRaises(ValueError):
                    path.write_text(raw)
                    metrics.compute_metrics()

    def test_case_substitution_preserves_count(self):
        for provider, models in PROVIDER_MODELS.items():
            pairs = set(product(models, CASES))
            model, _ = pairs.pop()
            pairs.add((model, "UNLISTED"))
            with self.assertRaisesRegex(ValueError, "roster mismatch"):
                require_pairs(provider, pairs)

    def test_model_substitution_preserves_count(self):
        models = set(PROVIDER_MODELS["Claude"])
        models.pop()
        models.add("different-model")
        rows = [{"model": m, "cve": c, "status": "ok"} for m, c in product(models, CASES)]
        self.assertEqual(len(rows), 36)
        with TemporaryDirectory() as folder:
            path = Path(folder) / "jobs.json"
            path.write_text(json.dumps(rows))
            with self.assertRaisesRegex(ValueError, "roster mismatch"):
                job_coverage(path)

    def test_stale_pdf_row_despite_correct_total(self):
        text = """Claude 12 1 19 4 36
Ollama 4 2 24 6 36
GPT 17 10 92 31 150
Total 32 14 135 41 222
Total (36 runs) 36/36 27 8 1 $33.18*
Estimated cost for six cases (USD)
Positive cases out of six"""
        with self.assertRaisesRegex(ValueError, "Ollama"):
            check_text(text)
        check_text(text.replace("Ollama 4 2", "Ollama 3 3"))
