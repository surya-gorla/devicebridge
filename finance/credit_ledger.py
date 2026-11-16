"""Reference-only durable credit reservations. Not connected to payments or MCP.

Uses SQLite transactions to prove exactly-once credit settlement under retries,
crashes, month boundaries and concurrency. Production callers must authenticate
owner/tenant, canonicalize tool requests, and verify external payment events.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3

FREE_ALLOWANCE = 4_000
TOOLS = frozenset({"list_directory", "read_text_file"})
_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_OP = re.compile(r"^[A-Za-z0-9_-]{12,128}$")
_HASH = re.compile(r"^[a-f0-9]{64}$")


class LedgerError(Exception):
    """Base class of errors that must not authorize an operation."""


class LedgerDenied(LedgerError):
    pass


class InsufficientCredits(LedgerDenied):
    pass


class LedgerConflict(LedgerDenied):
    pass


class LedgerUnavailable(LedgerError):
    pass


class CreditLedger:
    """Small audited accounting reference, not a public billing API."""

    def __init__(self, path: str | Path, *, clock=None):
        self._uri = Path(path).resolve().as_uri() + "?mode=rw"
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        with self._transaction(write=False) as db:
            self._limit = int(self._get_meta(db, "free_allowance"))
            if not 0 <= self._limit <= FREE_ALLOWANCE:
                raise LedgerUnavailable("invalid credit allowance")

    @staticmethod
    def initialize(path: str | Path, *, free_allowance: int = FREE_ALLOWANCE) -> None:
        """Explicit one-time initialization. Never restore a missing DB silently."""
        if type(free_allowance) is not int or not 0 <= free_allowance <= FREE_ALLOWANCE:
            raise ValueError("invalid allowance")
        import os
        p = Path(path).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        try:
            db = sqlite3.connect(str(p))
            try:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA foreign_keys=ON")
                db.executescript("""
                    CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                    CREATE TABLE accounts (
                      tenant TEXT NOT NULL, owner TEXT NOT NULL,
                      paid_available INTEGER NOT NULL DEFAULT 0 CHECK(paid_available>=0),
                      paid_held INTEGER NOT NULL DEFAULT 0 CHECK(paid_held>=0),
                      paid_spent INTEGER NOT NULL DEFAULT 0 CHECK(paid_spent>=0),
                      PRIMARY KEY(tenant,owner));
                    CREATE TABLE periods (
                      tenant TEXT NOT NULL, owner TEXT NOT NULL, month TEXT NOT NULL,
                      free_held INTEGER NOT NULL DEFAULT 0 CHECK(free_held>=0),
                      free_spent INTEGER NOT NULL DEFAULT 0 CHECK(free_spent>=0),
                      PRIMARY KEY(tenant,owner,month),
                      FOREIGN KEY(tenant,owner) REFERENCES accounts(tenant,owner));
                    CREATE TABLE operations (
                      id TEXT PRIMARY KEY, tenant TEXT NOT NULL, owner TEXT NOT NULL,
                      tool TEXT NOT NULL, fingerprint TEXT NOT NULL, month TEXT NOT NULL,
                      source TEXT NOT NULL CHECK(source IN ('free','paid')),
                      state TEXT NOT NULL CHECK(state IN
                        ('reserved','dispatched','unknown','completed','failed')),
                      FOREIGN KEY(tenant,owner) REFERENCES accounts(tenant,owner));
                    CREATE TABLE topups (
                      event_id TEXT PRIMARY KEY, tenant TEXT NOT NULL,
                      owner TEXT NOT NULL, credits INTEGER NOT NULL CHECK(credits>0),
                      FOREIGN KEY(tenant,owner) REFERENCES accounts(tenant,owner));
                """)
                db.execute("INSERT INTO meta(name,value) VALUES('schema','1')")
                db.execute("INSERT INTO meta(name,value) VALUES('free_allowance',?)",
                           (str(free_allowance),))
                db.commit()
            finally:
                db.close()
        except Exception:
            # Fresh initialization is all-or-nothing; never reinitialize in open().
            p.unlink(missing_ok=True)
            raise

    def _get_meta(self, db, name: str) -> str:
        row = db.execute("SELECT value FROM meta WHERE name=?", (name,)).fetchone()
        if not row:
            raise LedgerUnavailable("credit state schema is missing")
        if name == "free_allowance":
            if self._get_meta(db, "schema") != "1":
                raise LedgerUnavailable("credit state schema mismatch")
        return row[0]

    @contextmanager
    def _transaction(self, *, write: bool = True):
        db = None
        try:
            db = sqlite3.connect(self._uri, uri=True, timeout=10, isolation_level=None)
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                # Never act on partially missing metadata after a valid open.
                if self._get_meta(db, "schema") != "1":
                    raise LedgerUnavailable("credit schema changed")
                allowance_row = db.execute(
                    "SELECT value FROM meta WHERE name='free_allowance'"
                ).fetchone()
                if allowance_row is None:
                    raise LedgerUnavailable("credit allowance metadata missing")
                try:
                    allowance = int(allowance_row[0])
                except (TypeError, ValueError) as exc:
                    raise LedgerUnavailable("invalid credit allowance metadata") from exc
                if not 0 <= allowance <= FREE_ALLOWANCE or (
                    hasattr(self, "_limit") and allowance != self._limit
                ):
                    raise LedgerUnavailable("credit allowance changed")
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise
        except sqlite3.DatabaseError as exc:
            raise LedgerUnavailable("credit database is unavailable") from exc
        finally:
            if db is not None:
                db.close()

    def _month(self) -> str:
        now = self._clock()
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise LedgerDenied("trusted UTC clock required")
        return now.astimezone(timezone.utc).strftime("%Y-%m")

    @staticmethod
    def _identities(tenant: str, owner: str) -> None:
        if not isinstance(tenant, str) or not isinstance(owner, str) or (
            not _ID.fullmatch(tenant) or not _ID.fullmatch(owner)
        ):
            raise LedgerDenied("invalid tenant or owner")

    @staticmethod
    def _operation(op_id: str, tool: str, fingerprint: str) -> None:
        if not isinstance(op_id, str) or not isinstance(tool, str) or (
            not isinstance(fingerprint, str) or not _OP.fullmatch(op_id)
            or tool not in TOOLS or not _HASH.fullmatch(fingerprint)
        ):
            raise LedgerDenied("invalid bounded operation identity")

    @staticmethod
    def _account(db, tenant: str, owner: str) -> None:
        db.execute("INSERT OR IGNORE INTO accounts(tenant,owner) VALUES(?,?)", (tenant,owner))

    def apply_verified_topup(self, tenant: str, owner: str, event_id: str, credits: int) -> bool:
        """Only a trusted, signature-verified payment adapter may call this.

        A repeated, unchanged external event is idempotent; a mismatched event
        is rejected. There is intentionally no public HTTP/payment adapter.
        """
        self._identities(tenant, owner)
        if not isinstance(event_id, str) or not _OP.fullmatch(event_id) or (
            type(credits) is not int or not 1 <= credits <= 1_000_000
        ):
            raise LedgerDenied("invalid verified payment event")
        with self._transaction() as db:
            row = db.execute("SELECT tenant,owner,credits FROM topups WHERE event_id=?",
                             (event_id,)).fetchone()
            if row:
                if row != (tenant,owner,credits):
                    raise LedgerConflict("payment event cannot be reused")
                return False
            self._account(db,tenant,owner)
            db.execute("INSERT INTO topups VALUES(?,?,?,?)",(event_id,tenant,owner,credits))
            db.execute("UPDATE accounts SET paid_available=paid_available+? WHERE tenant=? AND owner=?",
                       (credits,tenant,owner))
            return True

    def reserve(self, tenant: str, owner: str, op_id: str,
                tool: str, fingerprint: str) -> tuple[str,bool]:
        """Reserve one credit before dispatch; replay returns unchanged state.

        fingerprint must hash the authenticated canonical operation envelope,
        including device, workspace, relative path and user-signed permission.
        """
        self._identities(tenant,owner)
        self._operation(op_id,tool,fingerprint)
        period=self._month()
        with self._transaction() as db:
            row=db.execute("SELECT tenant,owner,tool,fingerprint,state FROM operations WHERE id=?",
                           (op_id,)).fetchone()
            if row:
                if row[:4] != (tenant,owner,tool,fingerprint):
                    raise LedgerConflict("operation ID reused for a different request")
                return row[4], False
            self._account(db,tenant,owner)
            db.execute("INSERT OR IGNORE INTO periods(tenant,owner,month) VALUES(?,?,?)",
                       (tenant,owner,period))
            free=db.execute("SELECT free_held,free_spent FROM periods WHERE tenant=? AND owner=? AND month=?",
                            (tenant,owner,period)).fetchone()
            if free[0]+free[1]<self._limit:
                source="free"
                db.execute("UPDATE periods SET free_held=free_held+1 WHERE tenant=? AND owner=? AND month=?",
                           (tenant,owner,period))
            else:
                available=db.execute("SELECT paid_available FROM accounts WHERE tenant=? AND owner=?",
                                     (tenant,owner)).fetchone()[0]
                if available==0:
                    raise InsufficientCredits("no available free or purchased credits")
                source="paid"
                db.execute("UPDATE accounts SET paid_available=paid_available-1,paid_held=paid_held+1 WHERE tenant=? AND owner=?",
                           (tenant,owner))
            db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?)",
                       (op_id,tenant,owner,tool,fingerprint,period,source,"reserved"))
            return "reserved", True

    def _locked_operation(self, db, tenant: str, owner: str, op_id: str):
        self._identities(tenant,owner)
        if not isinstance(op_id, str) or not _OP.fullmatch(op_id):
            raise LedgerDenied("invalid operation ID")
        row=db.execute("SELECT source,state,month FROM operations WHERE id=? AND tenant=? AND owner=?",
                       (op_id,tenant,owner)).fetchone()
        if not row:
            raise LedgerDenied("unknown owner operation")
        return row

    def dispatch_once(self, tenant: str, owner: str, op_id: str) -> bool:
        """Exactly one caller may receive permission to transmit this request.
        Marking dispatched precedes network send; a crash after commit needs
        explicit reconciliation, NEVER an automatic blind retry.
        """
        with self._transaction() as db:
            source,state,month=self._locked_operation(db,tenant,owner,op_id)
            if state!="reserved":
                return False
            db.execute("UPDATE operations SET state='dispatched' WHERE id=?",(op_id,))
            return True

    def mark_unknown(self, tenant: str, owner: str, op_id: str) -> str:
        with self._transaction() as db:
            source,state,month=self._locked_operation(db,tenant,owner,op_id)
            if state=="unknown":
                return "unknown"
            if state!="dispatched":
                raise LedgerConflict("cannot mark an undispatched or terminal request unknown")
            db.execute("UPDATE operations SET state='unknown' WHERE id=?",(op_id,))
            return "unknown"

    def settle(self, tenant: str, owner: str, op_id: str, *, success: bool) -> str:
        """Requires authenticated completion evidence from another layer.
        No untrusted caller can invoke this as an anonymous remote endpoint.
        Failed or pre-dispatch denied requests release their reservations.
        """
        if type(success) is not bool:
            raise LedgerDenied("completion outcome must be boolean")
        with self._transaction() as db:
            source,state,period=self._locked_operation(db,tenant,owner,op_id)
            target="completed" if success else "failed"
            if state==target:
                return target
            if state in ("completed","failed") or (success and state=="reserved"):
                raise LedgerConflict("cannot alter terminal or unexecuted result")
            if source=="free":
                db.execute("UPDATE periods SET free_held=free_held-1,free_spent=free_spent+? WHERE tenant=? AND owner=? AND month=?",
                           (int(success),tenant,owner,period))
            else:
                db.execute("UPDATE accounts SET paid_held=paid_held-1,paid_spent=paid_spent+?,paid_available=paid_available+? WHERE tenant=? AND owner=?",
                           (int(success),int(not success),tenant,owner))
            db.execute("UPDATE operations SET state=? WHERE id=?",(target,op_id))
            return target

    def balance(self,tenant: str,owner: str) -> dict:
        self._identities(tenant,owner)
        period=self._month()
        with self._transaction(write=False) as db:
            row=db.execute("SELECT paid_available,paid_held,paid_spent FROM accounts WHERE tenant=? AND owner=?",
                           (tenant,owner)).fetchone() or (0,0,0)
            free=db.execute("SELECT free_held,free_spent FROM periods WHERE tenant=? AND owner=? AND month=?",
                            (tenant,owner,period)).fetchone() or (0,0)
            return {"month":period,"free_available":self._limit-free[0]-free[1],
                    "free_held":free[0],"free_spent":free[1],
                    "paid_available":row[0],"paid_held":row[1],"paid_spent":row[2]}
