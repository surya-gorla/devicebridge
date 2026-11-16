"""Disposable, no-disk Windows current-user DPAPI security preflight tests."""
import os
import secrets
import unittest

from dpapi_reference import (
    KeyProtectionDenied,
    _context_entropy,
    protect_test_seed,
    unprotect_test_seed,
)

TENANT = "synthetic-tenant"
OWNER = "synthetic-owner"
DEVICE = "dev_0123456789abcdef0123456789abcdef"


class PureInputTests(unittest.TestCase):
    def test_identity_entropy_is_context_bound(self):
        base = _context_entropy(TENANT, OWNER, DEVICE)
        self.assertEqual(len(base), 32)
        self.assertEqual(base, _context_entropy(TENANT, OWNER, DEVICE))
        for parts in (
            ("other-tenant", OWNER, DEVICE),
            (TENANT, "other-owner", DEVICE),
            (TENANT, OWNER, "dev_fedcba9876543210fedcba9876543210"),
        ):
            with self.subTest(parts=parts):
                self.assertNotEqual(_context_entropy(*parts), base)

    def test_malformed_identity_denied(self):
        invalid = (
            (None, OWNER, DEVICE),
            ("", OWNER, DEVICE),
            ("tenant\nfake", OWNER, DEVICE),
            (TENANT, [], DEVICE),
            (TENANT, OWNER, "not-a-device"),
            (TENANT, OWNER, "dev_" + "f" * 33),
            (TENANT.upper(), OWNER, DEVICE),
        )
        for identity in invalid:
            with self.subTest(identity=identity):
                with self.assertRaises(KeyProtectionDenied):
                    _context_entropy(*identity)


@unittest.skipUnless(os.name == "nt", "Windows DPAPI native tests only")
class WindowsDPAPITests(unittest.TestCase):
    def test_roundtrip_current_user_for_disposable_seed(self):
        fake_seed = secrets.token_bytes(32)
        blob = protect_test_seed(fake_seed, TENANT, OWNER, DEVICE)
        self.assertNotEqual(fake_seed, blob)
        self.assertGreaterEqual(len(blob), 64)
        self.assertLessEqual(len(blob), 4096)
        self.assertNotIn(fake_seed, blob)
        self.assertEqual(
            unprotect_test_seed(blob, TENANT, OWNER, DEVICE), fake_seed
        )

    def test_wrong_tenant_owner_or_device_denied(self):
        blob = protect_test_seed(secrets.token_bytes(32), TENANT, OWNER, DEVICE)
        for parts in (
            ("wrong-tenant", OWNER, DEVICE),
            (TENANT, "wrong-owner", DEVICE),
            (TENANT, OWNER, "dev_fedcba9876543210fedcba9876543210"),
        ):
            with self.subTest(parts=parts):
                with self.assertRaises(KeyProtectionDenied):
                    unprotect_test_seed(blob, *parts)

    def test_corrupt_blob_denied(self):
        blob = bytearray(protect_test_seed(secrets.token_bytes(32), TENANT, OWNER, DEVICE))
        # Tamper with the first byte of the current-user protection header.
        blob[0] ^= 0x80
        with self.assertRaises(KeyProtectionDenied):
            unprotect_test_seed(bytes(blob), TENANT, OWNER, DEVICE)

    def test_malformed_seed_blob_and_context_denied(self):
        for invalid in (None, [], True, b"", b"x" * 31, b"x" * 33):
            with self.subTest(seed=type(invalid).__name__):
                with self.assertRaises(KeyProtectionDenied):
                    protect_test_seed(invalid, TENANT, OWNER, DEVICE)
        for invalid in (None, "", b"", b"x" * 63, b"x" * 4097):
            with self.subTest(blob=type(invalid).__name__):
                with self.assertRaises(KeyProtectionDenied):
                    unprotect_test_seed(invalid, TENANT, OWNER, DEVICE)
        with self.assertRaises(KeyProtectionDenied):
            protect_test_seed(secrets.token_bytes(32), "evil\nname", OWNER, DEVICE)


if __name__ == "__main__":
    unittest.main()
