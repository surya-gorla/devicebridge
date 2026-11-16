import hashlib
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from credit_ledger import (CreditLedger, LedgerConflict, LedgerDenied,
                           LedgerUnavailable, InsufficientCredits)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Clock:
    value = datetime(2026,11,16,12,0,tzinfo=timezone.utc)
    def __call__(self):
        return self.value


class CreditLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"credit.db"
        self.clock=Clock()
        CreditLedger.initialize(self.path,free_allowance=2)
        self.ledger=CreditLedger(self.path,clock=self.clock)

    def reserve(self,id):
        return self.ledger.reserve("tenant1","owner1",id,"read_text_file",digest(id))

    def test_free_reserve_complete_and_exactly_once(self):
        id="operation-0001"
        self.assertEqual(self.reserve(id),("reserved",True))
        self.assertEqual(self.reserve(id),("reserved",False))
        self.assertEqual(self.ledger.balance("tenant1","owner1")["free_held"],1)
        self.assertTrue(self.ledger.dispatch_once("tenant1","owner1",id))
        self.assertFalse(self.ledger.dispatch_once("tenant1","owner1",id))
        self.assertEqual(self.ledger.settle("tenant1","owner1",id,success=True),"completed")
        self.assertEqual(self.ledger.settle("tenant1","owner1",id,success=True),"completed")
        self.assertEqual(self.ledger.balance("tenant1","owner1")["free_spent"],1)
        with self.assertRaises(LedgerConflict):
            self.ledger.settle("tenant1","owner1",id,success=False)

    def test_failed_reservation_is_returned_and_reused(self):
        id="operation-0001"
        self.reserve(id)
        self.assertEqual(self.ledger.settle("tenant1","owner1",id,success=False),"failed")
        self.assertEqual(self.ledger.settle("tenant1","owner1",id,success=False),"failed")
        self.assertEqual(self.ledger.balance("tenant1","owner1")["free_available"],2)
        self.assertFalse(self.ledger.dispatch_once("tenant1","owner1",id))
        self.assertEqual(self.reserve(id),("failed",False))

    def test_paid_topup_and_refund_without_money_flow(self):
        self.reserve("operation-0001")
        self.reserve("operation-0002")
        with self.assertRaises(InsufficientCredits):
            self.reserve("operation-0003")
        self.assertTrue(self.ledger.apply_verified_topup("tenant1","owner1","payment-event-0001",3))
        self.assertFalse(self.ledger.apply_verified_topup("tenant1","owner1","payment-event-0001",3))
        with self.assertRaises(LedgerConflict):
            self.ledger.apply_verified_topup("tenant1","other","payment-event-0001",3)
        self.reserve("operation-0003")
        self.assertEqual(self.ledger.balance("tenant1","owner1")["paid_held"],1)
        self.assertEqual(self.ledger.settle("tenant1","owner1","operation-0003",success=False),"failed")
        self.assertEqual(self.ledger.balance("tenant1","owner1")["paid_available"],3)
        self.reserve("operation-0004")
        self.ledger.dispatch_once("tenant1","owner1","operation-0004")
        self.ledger.settle("tenant1","owner1","operation-0004",success=True)
        self.assertEqual(self.ledger.balance("tenant1","owner1")["paid_spent"],1)

    def test_unknown_is_held_until_explicit_reconciliation(self):
        id="operation-0001"
        self.reserve(id)
        self.ledger.dispatch_once("tenant1","owner1",id)
        self.ledger.mark_unknown("tenant1","owner1",id)
        self.ledger.mark_unknown("tenant1","owner1",id)
        self.assertFalse(self.ledger.dispatch_once("tenant1","owner1",id))
        reopened=CreditLedger(self.path,clock=self.clock)
        self.assertEqual(reopened.reserve("tenant1","owner1",id,"read_text_file",digest(id)),("unknown",False))
        self.assertEqual(reopened.balance("tenant1","owner1")["free_held"],1)
        reopened.settle("tenant1","owner1",id,success=True)
        self.assertEqual(reopened.balance("tenant1","owner1")["free_spent"],1)
        with self.assertRaises(LedgerConflict):
            reopened.mark_unknown("tenant1","owner1",id)

    def test_conflicting_identity_and_fingerprint_denied(self):
        id="operation-0001"
        self.reserve(id)
        with self.assertRaises(LedgerConflict):
            self.ledger.reserve("tenant2","owner1",id,"read_text_file",digest(id))
        with self.assertRaises(LedgerConflict):
            self.ledger.reserve("tenant1","owner1",id,"list_directory",digest(id))
        with self.assertRaises(LedgerConflict):
            self.ledger.reserve("tenant1","owner1",id,"read_text_file",digest("different"))
        with self.assertRaises(LedgerDenied):
            self.ledger.dispatch_once("tenant1","other","operation-0001")
        with self.assertRaises(LedgerDenied):
            self.ledger.reserve("tenant1","owner1","operation-0002","shell_run",digest(id))

    def test_month_boundary_does_not_duplicate_or_erase_old_reservation(self):
        self.reserve("operation-0001")
        self.ledger.dispatch_once("tenant1","owner1","operation-0001")
        self.ledger.mark_unknown("tenant1","owner1","operation-0001")
        self.clock.value=datetime(2026,12,1,tzinfo=timezone.utc)
        self.assertEqual(self.ledger.balance("tenant1","owner1")["free_available"],2)
        self.assertEqual(self.reserve("operation-0001"),("unknown",False))
        self.ledger.settle("tenant1","owner1","operation-0001",success=True)
        self.assertEqual(self.ledger.balance("tenant1","owner1")["free_spent"],0)
        self.assertEqual(self.ledger.balance("tenant1","owner1")["free_held"],0)

    def test_parallel_reservation_cannot_overdraw_free_allowance(self):
        ids=[f"operation-{i:04d}" for i in range(120)]
        def task(id):
            try:
                self.reserve(id)
                return True
            except InsufficientCredits:
                return False
        with ThreadPoolExecutor(max_workers=18) as pool:
            successes=list(pool.map(task,ids))
        self.assertEqual(sum(successes),2)
        b=self.ledger.balance("tenant1","owner1")
        self.assertEqual(b["free_held"],2)
        self.assertEqual(b["free_available"],0)

    def test_parallel_dispatched_only_once(self):
        id="operation-0001"
        self.reserve(id)
        with ThreadPoolExecutor(max_workers=32) as pool:
            send=list(pool.map(lambda _:self.ledger.dispatch_once("tenant1","owner1",id),range(64)))
        self.assertEqual(sum(send),1)

    def test_paid_credits_never_overdraw_under_concurrency(self):
        CreditLedger.initialize(Path(self.temp.name)/"paid.db",free_allowance=0)
        ledger=CreditLedger(Path(self.temp.name)/"paid.db",clock=self.clock)
        ledger.apply_verified_topup("tenant1","owner1","payment-event-0001",7)
        def task(i):
            try:
                ledger.reserve("tenant1","owner1",f"operation-{i:04d}","read_text_file",digest(str(i)))
                return True
            except InsufficientCredits:
                return False
        with ThreadPoolExecutor(max_workers=18) as pool:
            successes=list(pool.map(task,range(90)))
        self.assertEqual(sum(successes),7)
        self.assertEqual(ledger.balance("tenant1","owner1")["paid_held"],7)
        self.assertEqual(ledger.balance("tenant1","owner1")["paid_available"],0)

    def test_parallel_settlement_and_payment_event_replay(self):
        id="operation-0001"
        self.reserve(id)
        self.ledger.dispatch_once("tenant1","owner1",id)
        with ThreadPoolExecutor(max_workers=24) as pool:
            finished=list(pool.map(lambda _:self.ledger.settle("tenant1","owner1",id,success=True),range(64)))
        self.assertTrue(all(state=="completed" for state in finished))
        self.assertEqual(self.ledger.balance("tenant1","owner1")["free_spent"],1)
        with ThreadPoolExecutor(max_workers=24) as pool:
            accepted=list(pool.map(lambda _:self.ledger.apply_verified_topup("tenant1","owner1","payment-event-0001",10),range(64)))
        self.assertEqual(sum(accepted),1)
        self.assertEqual(self.ledger.balance("tenant1","owner1")["paid_available"],10)

    def test_deleted_schema_denies_subsequent_transactions(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("DELETE FROM meta WHERE name='schema'")
            db.commit()
        with self.assertRaises(LedgerUnavailable):
            self.reserve("operation-0001")

    def test_deleted_or_modified_credit_policy_fails_closed(self):
        for query in (
            "DELETE FROM meta WHERE name='free_allowance'",
            "UPDATE meta SET value='99999' WHERE name='free_allowance'",
            "UPDATE meta SET value='1' WHERE name='free_allowance'",
            "UPDATE meta SET value='not-an-integer' WHERE name='free_allowance'",
        ):
            with self.subTest(query=query):
                with closing(sqlite3.connect(self.path)) as db:
                    db.execute("INSERT OR REPLACE INTO meta VALUES('free_allowance','2')")
                    db.execute(query)
                    db.commit()
                with self.assertRaises(LedgerUnavailable):
                    self.reserve("operation-0001")
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT OR REPLACE INTO meta VALUES('free_allowance','2')")
            db.commit()
        self.assertEqual(self.reserve("operation-0001"), ("reserved", True))

    def test_malformed_untrusted_inputs_are_denied_not_crashed(self):
        for tenant, owner in ((None, "owner1"), ([], "owner1"), ("tenant1", 42)):
            with self.subTest(tenant=tenant, owner=owner):
                with self.assertRaises(LedgerDenied):
                    self.ledger.balance(tenant, owner)
        for op_id, tool, fingerprint in (
            (None, "read_text_file", digest("x")),
            ([], "read_text_file", digest("x")),
            ("operation-0001", [], digest("x")),
            ("operation-0001", "read_text_file", None),
        ):
            with self.subTest(op_id=op_id, tool=tool):
                with self.assertRaises(LedgerDenied):
                    self.ledger.reserve("tenant1", "owner1", op_id, tool, fingerprint)
        with self.assertRaises(LedgerDenied):
            self.ledger.apply_verified_topup("tenant1", "owner1", [], 1)
        with self.assertRaises(LedgerDenied):
            self.ledger.dispatch_once("tenant1", "owner1", [])
        with self.assertRaises(LedgerDenied):
            self.ledger.mark_unknown("tenant1", "owner1", None)
        self.clock.value = "not-a-date"
        with self.assertRaises(LedgerDenied):
            self.reserve("operation-0001")

    def test_production_free_allowance_is_bounded(self):
        path=Path(self.temp.name)/"default.db"
        CreditLedger.initialize(path)
        instance=CreditLedger(path,clock=self.clock)
        self.assertEqual(instance.balance("tenant1","owner1")["free_available"],4000)
        with self.assertRaises(ValueError):
            CreditLedger.initialize(Path(self.temp.name)/"invalid.db",free_allowance=4001)

    def test_file_removed_or_corrupted_fails_closed(self):
        self.path.unlink()
        with self.assertRaises(LedgerUnavailable):
            self.ledger.reserve("tenant1","owner1","operation-0001","read_text_file",digest("id"))
        with self.assertRaises(LedgerUnavailable):
            CreditLedger(self.path)
        self.path.write_bytes(b"not-sqlite")
        with self.assertRaises(LedgerUnavailable):
            CreditLedger(self.path)

    def test_invalid_inputs_and_double_init_rejected(self):
        with self.assertRaises(FileExistsError):
            CreditLedger.initialize(self.path)
        with self.assertRaises(LedgerDenied):
            self.ledger.apply_verified_topup("tenant1","owner1","payment-event-0001",True)
        with self.assertRaises(LedgerDenied):
            self.ledger.reserve("tenant1","owner1","bad","read_text_file",digest("id"))
        with self.assertRaises(LedgerDenied):
            self.ledger.reserve("tenant1","owner1","operation-0001","read_text_file","not-a-digest")
        with self.assertRaises(LedgerDenied):
            self.ledger.settle("tenant1","owner1","operation-0001",success=True)
        with self.assertRaises(LedgerDenied):
            self.ledger.settle("tenant1","owner1","operation-0001",success="yes")
        self.clock.value=datetime(2026,11,16,12,0)
        with self.assertRaises(LedgerDenied):
            self.reserve("operation-0001")

if __name__=="__main__":unittest.main()
