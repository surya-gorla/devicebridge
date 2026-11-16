# ADR-0011 — Transactional credits and an explicit unknown-outcome state

**Date:** 2026-11-16  
**Status:** Reference implementation tested in Python/SQLite; **not integrated with the Go/Rust gateway, MCP, payments, or any real account.**  
**Related:** issue #5, ADR-0003, ADR-0005, ADR-0009, and `finance/model.py`.

## Decision and reuse check

Reuse the operating system's SQLite transactional engine through Python 3's standard `sqlite3` module rather than writing a new debit journal or using a paid cloud database. Keep this as an independently executable **reference contract** for future Go/Rust gateway/production ledger implementation; it is NOT a production billing service. No dependency, public listener, payment connector, cloud instance or secret is introduced.

The unit of billing is **one successfully completed, separately authorized customer-requested operation** (`read_text_file` or `list_directory` in the current synthetic read-only scope), not each gateway attempt, reconnect, or internal retry. The customer should not pay for an action the system could prove did not execute. Unknown execution outcome is not equivalent to failure or success.

Free allocation: maximum **4,000 credits per owner per UTC month**, resetting at the UTC month boundary. Tests may initialize a smaller explicit fixture allowance but cannot exceed 4,000. During the month, credits are reserved and then committed or released. Purchased credits carry forward in this **provisional** policy, with no automatic expiry; customer-facing legal terms, accounting, refund treatment, taxation, currency, and provider rules remain to be decided before launch. The illustrative `$2 / 10,000` pack is NOT offered or charged by this code.

## Operation state machine

```
                  reserve exactly 1 available credit
                           |
                           v
                       RESERVED  ----- verified no-execution/failure ---> FAILED (release)
                           |
                  dispatch_once (one winner)
                           |
                           v
                       DISPATCHED ---- authenticated completion ------> COMPLETED (spend)
                           |   \
                           |    +---- proven failure ---------------> FAILED (release)
                      lost ACK
                           |
                           v
                        UNKNOWN ------ authenticated reconciliation --> COMPLETED / FAILED
```

Once an operation is dispatched or unknown, a duplicate `dispatch_once` must **never send it again**. If dispatch was marked durable just before a process crash but the operation was not actually transmitted, this design can leave a credit held; it cannot infer success. An independent authenticated device-result reconciliation workflow is required before automatic cleanup or any charge is permitted.

State transitions and credit counters run in **one `BEGIN IMMEDIATE` transaction** with nonnegative SQL constraints, guaranteeing serialized SQLite writers. Reservations are distinct from settled credits. A completion settles at most once; identical repeated completion notifications are idempotent, contradictory outcomes are denied.

An operation ID is globally unique, and a duplicate must match the exact tenant, owner, tool and canonical request SHA-256 fingerprint or it is denied as a conflict. The fingerprint must be constructed by a **trusted** layer from the authenticated device, workspace, operation type, relative path and owner-signed permission, not from an arbitrary JSON field provided by an MCP client.

Top-ups are represented only as **preverified credit grants** keyed by a unique payment event ID. Replays of identical events are no-ops; the same event with different owner or credit count is a hard conflict. This interface must not be exposed until a real payment adapter verifies signatures, checkout identity, settlement state, refunds and amounts independently.

## Durable safety rules

- One-time database initialization uses exclusive creation; normal `CreditLedger(path)` opens **existing-only** using `mode=rw`. A missing or unreadable database fails closed instead of silently creating 4,000 new free credits.
- Metadata/schema and the unmodified free-credit allowance are revalidated on every transaction. Missing, corrupted, or altered allowance metadata fails closed. SQL constraints protect nonnegative balances and operation state values. No raw file contents, user tokens or payment data is stored.
- A free reservation is attached to its original UTC month. Later settlement of an old reservation does not consume the new month's free credits.
- The only currently recognized tools are `list_directory` and `read_text_file`; arbitrary shell, mutation and unknown tools are denied.
- Account identities and operation IDs are bounded; SQL always uses parameters, not dynamic user-provided SQL.
- A verified outcome is an **external** trust requirement. This reference does not validate the identity or signature of a remote result. Never expose its `settle(success=True)` directly to an AI client.

## Tested scenarios (not a production proof)

Run `python -m unittest discover -s finance -p "test_*.py" -q` and inspect `finance/test_credit_ledger.py`.

The tests cover: repeated reservation and completion; exactly-once dispatch under 64 concurrent calls; 120 simultaneous free-credit contenders with a 2-credit test allowance; 90 paid-credit contenders with only 7 credits; 64 concurrent completion attempts; 64 repeated top-up event deliveries; cross-tenant/account conflicts; mismatched operation content; double spends; retry/unknown state across restart; month boundaries; database deletion/corruption/schema loss; denied shell requests; invalid fingerprints, malformed untrusted argument types, clocks, payment event types, deleted/altered policy metadata and unauthorized settlement states.

## Explicit limitations before beta

1. This is a **Python reference implementation**, not wired into the Go/Rust service. The production ledger must implement the same invariants and pass the same adversarial contract tests. SQLite on one local filesystem is not evidence for a horizontally scaled multi-instance broker.
2. The code does **not** verify a payment signature or process/refund real money. Do not attach HTTP handlers, real customer accounts or customer credit balances without billing and security review.
3. A privileged attacker restoring an older valid SQLite backup can roll back accounting. Production needs a trusted recovery/monotonic reconciliation strategy, protected persistent storage, migrations, backups, audit and anti-fraud defenses.
4. This design does **not** prove physical power-loss guarantees, distributed transaction behavior, real provider fees, business profitability or compliance with consumer financial rules.
5. Reserved/unknown operations can remain held indefinitely without a trusted completion-reconciliation process. Before public beta: define signed completion evidence, operator recovery, time-bound investigation, dispute handling and customer-visible billing status.
6. Any load, concurrency or latency numbers from synthetic local tests are **not** Agent37 capacity benchmarks or SLOs.

**No public deployment, paid infrastructure, Mac access or customer file/credit processing was performed to create this reference.**
