"""Negative tests for the read-only migration evidence verifier."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from verify_evidence import EvidenceError, verify


class EvidenceVerifierTests(unittest.TestCase):
    def create_fixture(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        body = b"status=success\n"
        target = folder / "artifacts" / "temporary" / "sample.txt"
        target.parent.mkdir(parents=True)
        target.write_bytes(body)
        manifest = {
            "schema": 1,
            "record_count": 1,
            "archived_bytes": len(body),
            "original_repository_revision": "example-commit",
            "artifacts": [{
                "path": "artifacts/temporary/sample.txt",
                "archived_size_bytes": len(body),
                "archived_sha256": hashlib.sha256(body).hexdigest(),
            }],
        }
        (folder / "manifest.json").write_text(json.dumps(manifest))
        return target

    def test_correct_archive_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.create_fixture(folder)
            result = verify(folder)
            self.assertEqual(result["artifacts_verified"], 1)

    def test_tampered_content_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            target = self.create_fixture(folder)
            target.write_bytes(b"status=FAILED\n")
            with self.assertRaises(EvidenceError):
                verify(folder)

    def test_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.create_fixture(folder)
            mf = folder / "manifest.json"
            data = json.loads(mf.read_text())
            data["artifacts"][0]["path"] = "artifacts/../../outside.txt"
            mf.write_text(json.dumps(data))
            with self.assertRaises(EvidenceError):
                verify(folder)

    def test_missing_and_extra_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            target = self.create_fixture(folder)
            target.unlink()
            with self.assertRaises(EvidenceError):
                verify(folder)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            self.create_fixture(folder)
            (folder / "artifacts" / "unexpected.txt").write_text("oops")
            with self.assertRaises(EvidenceError):
                verify(folder)


if __name__ == "__main__":
    unittest.main()
