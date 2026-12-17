import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scan_results import audit, main


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / "model"
        self.folder.mkdir()
        self.file = self.folder / "CVE-2026-23949.json"
        self.file.write_text('{"dynamically_confirmed":true,"patch_verdict":"confirmed_fix"}')

    def test_denominators_and_verdicts(self):
        (self.folder / "CVE-2026-27602.json").write_text(json.dumps({
            "exploit_artifacts": {"dynamically_confirmed": False,
                                  "patch_verdict": "heuristic_fix_screened"}}))
        row = audit(self.root)["models"]["model"]
        self.assertEqual((row["confirmed"], row["observed"], row["planned"]), (1, 2, 6))
        self.assertEqual(len(row["missing"]), 4)
        self.assertEqual(row["verdicts"], {"confirmed_fix": 1, "heuristic_fix_screened": 1})

    def test_distinct_experiments(self):
        other = self.root / "other"
        (other / "model").mkdir(parents=True)
        (other / "model" / self.file.name).write_text('{"dynamically_confirmed":false}')
        self.assertEqual(audit(other)["models"]["model"]["confirmed"], 0)
        self.assertEqual(audit(self.root)["models"]["model"]["confirmed"], 1)

    def test_invalid_records(self):
        for raw in ["{", "null", "{}", '{"dynamically_confirmed":"false"}',
                    '{"cve_id":"wrong","dynamically_confirmed":true}']:
            self.file.write_text(raw)
            with self.assertRaises(ValueError):
                audit(self.root)

    def test_duplicate(self):
        with patch.object(Path, "glob", return_value=[self.file, self.file]):
            with self.assertRaisesRegex(ValueError, "duplicate"):
                audit(self.root)

    def test_empty_directory(self):
        self.file.unlink()
        with self.assertRaisesRegex(ValueError, "no matching"):
            audit(self.root)

    def test_changed_bytes_fail_verification(self):
        inventory = self.root / "inventory.json"
        inventory.write_text(json.dumps([audit(self.root)]))
        self.file.write_text(self.file.read_text() + " ")
        with patch("sys.argv", ["scan_results.py", "--experiment", str(self.root),
                                "--verify", str(inventory)]):
            with self.assertRaises(SystemExit) as result:
                main()
        self.assertEqual(result.exception.code, 2)
