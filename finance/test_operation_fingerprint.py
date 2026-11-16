"""Independent Python regression of the Go v1 operation fingerprint vectors.

This is a reference conformance check, not an authorization implementation.
"""
import hashlib
import json
from pathlib import Path
import struct
import unittest

VECTORS = Path(__file__).resolve().parents[1] / "internal" / "opcontract" / "testdata" / "fingerprint-v1.json"


def reference_fingerprint(request):
    approval_hash = hashlib.sha256(request["Approval"].encode("utf-8")).hexdigest()
    fields = (
        "devicebridge:operation-fingerprint:v1",
        request["Tenant"],
        request["Owner"],
        request["Device"],
        request["Workspace"],
        request["Operation"],
        request["Path"],
        approval_hash,
    )
    digest = hashlib.sha256()
    for field in fields:
        encoded = field.encode("utf-8")
        digest.update(struct.pack(">I", len(encoded)))
        digest.update(encoded)
    return digest.hexdigest()


class FingerprintContractTests(unittest.TestCase):
    def test_reference_language_matches_all_approved_vectors(self):
        cases = json.loads(VECTORS.read_text(encoding="utf-8"))
        allowed = [case for case in cases if not case["denied"]]
        self.assertGreaterEqual(len(allowed), 8)
        for case in allowed:
            with self.subTest(case=case["name"]):
                digest = reference_fingerprint(case["request"])
                self.assertEqual(digest, case["fingerprint"])
                self.assertEqual(len(digest), 64)
                self.assertNotIn(case["request"]["Approval"], digest)

    def test_vectors_are_unambiguous_and_do_not_publish_approvals(self):
        cases = json.loads(VECTORS.read_text(encoding="utf-8"))
        valid = [case for case in cases if not case["denied"]]
        fingerprints = [case["fingerprint"] for case in valid]
        self.assertEqual(len(fingerprints), len(set(fingerprints)))
        for case in cases:
            if case["denied"]:
                self.assertEqual(case["fingerprint"], "")


if __name__ == "__main__":
    unittest.main()
