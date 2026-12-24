import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scan_results import audit, main, save_inventory, wilson


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / "model"
        self.folder.mkdir()
        self.file = self.folder / "CVE-2026-23949.json"
        self.file.write_text('{"dynamically_confirmed":true,"patch_attempted":true,"patch_validated":true,"patch_verdict":"confirmed_fix"}')

    def test_denominators_and_verdicts(self):
        (self.folder / "CVE-2026-27602.json").write_text(json.dumps({
            "exploit_artifacts": {"dynamically_confirmed": False,
                                  "patch_attempted": True, "patch_verdict": "heuristic_fix_screened"}}))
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

    def test_duplicate_fields(self):
        self.file.write_text('{"dynamically_confirmed":false,"dynamically_confirmed":true}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            audit(self.root)

    def test_nested_identity(self):
        self.file.write_text(json.dumps({"exploit_artifacts": {
            "cve_id": "wrong", "dynamically_confirmed": True}}))
        with self.assertRaisesRegex(ValueError, "nested CVE ID"):
            audit(self.root)

    def test_report_errors(self):
        self.file.write_text('{"dynamically_confirmed":true,"errors":["timeout"]}')
        with self.assertRaisesRegex(ValueError, "unresolved"):
            audit(self.root)

    def test_expected_roster(self):
        with self.assertRaisesRegex(ValueError, "missing models"):
            audit(self.root, ["model", "absent"])
        with self.assertRaisesRegex(ValueError, "unexpected models"):
            audit(self.root, ["other"])

    def test_incomplete_cohort_cannot_publish_strict_inventory(self):
        dest = self.root / "new.json"
        with patch("sys.argv", ["scan_results.py", "--experiment", str(self.root),
                                "--expect-model", "model", "--require-complete", "--save", str(dest)]):
            with self.assertRaises(SystemExit) as result:
                main()
        self.assertEqual(result.exception.code, 2)
        self.assertFalse(dest.exists())

    def test_preserve_inventory(self):
        dest = self.root / "baseline.json"
        original = [audit(self.root)]
        save_inventory(dest, original)
        with self.assertRaises(FileExistsError):
            save_inventory(dest, [])
        self.assertEqual(json.loads(dest.read_bytes()), original)
        self.assertEqual(set(self.root.iterdir()), {self.folder, dest})

    def test_wilson_bounds(self):
        self.assertAlmostEqual(wilson(6, 6)[0], 0.6097, places=4)
        self.assertAlmostEqual(wilson(0, 6)[1], 0.3903, places=4)
        self.assertAlmostEqual(wilson(4, 6)[0], 0.30, places=2)

    def test_legacy_null_is_neither_false_nor_missing(self):
        from scan_results import table
        self.file.write_text('{"exploit_artifacts":{"dynamically_confirmed":null}}')
        report = audit(self.root)
        row = report["models"]["model"]
        self.assertEqual(row["indeterminate"], [self.file.stem])
        self.assertEqual(row["observed"], 0)
        self.assertEqual(len(row["missing"]), 5)
        with patch("builtins.print") as output:
            table(report)
        self.assertIn("N/A", output.call_args.args[0])

    def test_strict_mode_rejects_nulls(self):
        from scan_results import CVE_IDS
        for case in CVE_IDS:
            (self.folder / (case + ".json")).write_text('{"dynamically_confirmed":null}')
        with patch("sys.argv", ["scan_results.py", "--experiment", str(self.root),
                                "--expect-model", "model", "--require-complete"]):
            with self.assertRaises(SystemExit) as result:
                main()
        self.assertEqual(result.exception.code, 2)

    def test_invalid_recorded_advisory(self):
        self.file.write_text(json.dumps({"advisory": {"cvss_score": 14},
                                         "dynamically_confirmed": False}))
        with self.assertRaisesRegex(ValueError, "invalid CVSS"):
            audit(self.root)

    def test_contradictory_inputs(self):
        for fields in [{"advisory": {"cve_id": "other"}}, {"generation_model": "other"},
                       {"stages_failed": ["analysis"]}, {"patch_verdict": "confirmed_fix"},
                       {"patch_validated": True, "patch_attempted": False},
                       {"patch_attempted": True, "patch_validated": False, "patch_verdict": "confirmed_fix"}]:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.file.write_text(json.dumps(dict(dynamically_confirmed=True, **fields)))
                audit(self.root)

    def test_historical_conflict_is_preserved(self):
        self.file.write_text(json.dumps(dict(dynamically_confirmed=True, patch_attempted=True,
                                             patch_validated=True, patch_verdict="inconclusive_crash")))
        entry = audit(self.root)["models"]["model"]["cases"][self.file.stem]
        self.assertTrue(entry["review_required"])
        self.assertEqual(entry["verdict"], "inconclusive_crash")
