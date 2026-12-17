import hashlib
import tempfile
import unittest
from pathlib import Path

from audit_archive import inventory, verify


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text('{"run_id":"study1","cve_id":"CVE-2026-12345"}')

    def test_binary_and_nested_files(self):
        sub = self.root / "logs"
        sub.mkdir()
        (sub / "raw").write_bytes(b"\xff")
        saved = inventory(self.root)
        self.assertEqual(saved["sha256"]["logs/raw"], hashlib.sha256(b"\xff").hexdigest())
        verify(inventory(self.root), saved)

    def test_all_drift_categories(self):
        old = self.root / "old"
        old.touch()
        saved = inventory(self.root)
        old.unlink()
        (self.root / "new").touch()
        self.manifest.write_text(self.manifest.read_text() + " ")
        with self.assertRaisesRegex(ValueError, "added=.*new.*removed=.*old.*changed=.*manifest"):
            verify(inventory(self.root), saved)

    def test_missing_id_and_bad_json(self):
        for raw in ["{}", "{", "null", '{"run_id":NaN}', '{"a":1,"a":2}']:
            self.manifest.write_text(raw)
            with self.assertRaises(ValueError):
                inventory(self.root)

    def test_duplicate_run_case(self):
        sub = self.root / "copy"
        sub.mkdir()
        (sub / "manifest.json").write_bytes(self.manifest.read_bytes())
        with self.assertRaisesRegex(ValueError, "duplicate run"):
            inventory(self.root)

    def test_no_manifest(self):
        self.manifest.unlink()
        with self.assertRaisesRegex(ValueError, "no manifest"):
            inventory(self.root)

    def test_reject_links(self):
        try:
            (self.root / "link").symlink_to(self.manifest)
        except OSError:
            self.skipTest("symlinks unavailable")
        with self.assertRaisesRegex(ValueError, "linked"):
            inventory(self.root)

    def test_references(self):
        import json
        for name in ["missing", "../escape", "/outside", "C:/file"]:
            self.manifest.write_text(json.dumps(dict(run_id="r", cve_id="CVE-2026-12345",
                                                     artifacts={"log": name})))
            with self.assertRaises(ValueError):
                inventory(self.root)
        self.manifest.write_text('{"run_id":"r","cve_id":"CVE-2026-12345","artifacts":{"log":"log"}}')
        (self.root / "log").touch()
        self.assertIn("log", inventory(self.root)["sha256"])
