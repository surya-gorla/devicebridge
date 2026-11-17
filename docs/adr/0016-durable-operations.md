# ADR-0016 — Bounded operation outcomes and conservative recovery

**Date:** 2026-11-18  
**Status:** implemented for the Go enrolled-device relay; synthetic Linux tests only. Public deployment, billing, native Windows recovery and arbitrary effects remain outside this evidence.  
**Related:** [ADR-0011](0011-durable-credit-reservations.md), [ADR-0012](0012-canonical-operation-fingerprint.md), [competitor decision review](../competitive/DECISION_REVIEW_2026-11-18.md).

## Decision and reuse

Keep the existing `pairedlink` relay, account/enrollment checks, independent
on-device signed one-use permissions, `opcontract` fingerprint and already pinned
`go.etcd.io/bbolt v1.5.0`. Build a small metadata journal around those boundaries.
No new broker, queue, JWT verifier, signing authority or dependency is introduced.

The existing Python credit reference supplies the dispatch-before-effect and
unknown-outcome invariants. This journal does not reserve, settle or charge
credits. Future ledger integration needs one reviewed transactional design;
adding an independently updated balance here would create a second accounting
authority.

The source review pinned Desktop Commander at
`bce370e9395f5bc74eda34913e5ae1dee48df8f8` and WinReach at
`304a8adca23d32f2878f796def9996eb7cb55ac4`; the linked decision review contains
the source boundaries, license findings and executed competitor evidence.
Adapt the uncertainty, reconnect and duplicate tests. Reject unchanged legacy
fail-open claims and process-local-only execution history for this boundary.
No third-party implementation source is copied into this change. bbolt's
existing MIT dependency remains unchanged; its local pinned `tx.go` commit path
was inspected for synchronous data/meta writes, and its default logger discards
messages. The journal deliberately uses that default and returns generic errors.

## API and trusted binding

Provision once with
`operationlog.Initialize(filename, namespace, maxRecords)`. Normal startup uses
`operationlog.OpenExisting` with the same namespace and limit. The absolute
filename must end in `operations.db` inside an existing private directory.
Initialization refuses an existing file; startup never creates a missing file.

`Server.DurableWorkspaceForAccount(verifiedOwner, deviceID, workspaceID, store)`
uses the existing verified principal and enrollment lookup. `workspaceID` comes
from trusted configuration. MCP arguments must not choose tenant, owner,
workspace or a replacement fingerprint.

`Execute(ctx, operationID, operation, path, approval)` accepts `read` and `list`
and a 32-character lowercase hexadecimal ID. The caller should generate an
unpredictable ID and preserve it with the original exact request. The
`opcontract` fingerprint binds tenant, owner, device, workspace, operation,
canonical path and the hash of the exact signed approval. Structural JWT checks
here are not signature verification: the enrolled device still validates its
own independent permission before file access.

`Status(ctx, operationID)` returns only ID, state, creation/update times, a fixed
reason category and optional outcome digest/size. It rechecks the original
principal's lifetime, files scope, account ownership and enrollment before and
after reading storage. It can return metadata while a device is offline. A
different owner/device/workspace cannot retrieve the record.

The initial successful execution can return its transient content or directory
entries. Every duplicate returns metadata only, including after completion.
There is no durable content cache or implicit right to replay a previously read
file after its on-device grant is consumed. `OutcomeSHA256` hashes a deterministic
JSON envelope containing the operation and its result. `OutcomeBytes` is that
encoded envelope's byte length, not the source file's byte length.

## State and failure semantics

| Current state | Event | Result |
| --- | --- | --- |
| Absent | Valid new ID and available capacity | `queued` |
| Any existing state | Same ID and canonical request | Return metadata; send nothing |
| Any existing state | Same ID with different binding/request | Conflict; send nothing |
| `queued` | Writer ready, current authorization valid | Commit `dispatching` before any request bytes |
| `queued` | Cancellation, deadline, denial or unavailable device before marker | `failed`, fixed predispatch reason |
| `dispatching` | Bounded successful response and current authorization | Commit `completed`, digest and size |
| `dispatching` | Bounded rejection from the authenticated device | `failed`, `device_rejected` |
| `dispatching` | Cancel, disconnect, malformed response or other uncertain outcome | `unknown` |
| `queued` at startup | Process interrupted before dispatch marker | `failed`, `interrupted_before_dispatch` |
| `dispatching` at startup | Process interrupted after dispatch marker | `unknown` |

The marker commits under the existing serialized device writer. Authorization,
revocation and cancellation are checked again after the commit because a disk
write may wait. A failure after the marker is conservative even if the broker
has not yet called the network writer. The broker cannot recover that distinction
after a crash.

Cancellation after dispatch does not prove that the device stopped. Late
responses are not an authenticated reconciliation protocol and do not change an
`unknown` record. Reconnects, process restarts and duplicate calls never replay
it. A new ID is an explicit new operation requiring the normal on-device grant;
the same consumed grant remains rejected on-device. If the result commit fails,
the caller receives no content, and surviving `dispatching` history recovers to
`unknown`.

## Storage and privacy bounds

The store has one serialized writer, an exclusive bbolt process lock and an
explicit maximum of 1–1,024 records. Records are at most 2,048 bytes; result
envelopes are at most 512 KiB before hashing. bbolt's `MaxSize` limits the database
to 16 MiB. A full journal denies new work. IDs are never evicted or silently
reinitialized: forgetting an ID could make it executable again. Archival,
tombstones, retention, quotas and safe migration need a separate design before
an unrestricted service can rely on this finite history.

Stored rows contain bounded account/device/workspace identifiers, canonical
request hashes, timestamps, outcome hashes and fixed state/reason values. They
contain no raw paths, approvals, bearer tokens, result content or private keys.
Returned status omits account/device/workspace identifiers as well. Hashes are
not encryption; protect this journal as service state.

Startup checks bbolt consistency, the schema, exact namespace/limit, counts,
record sizes, canonical JSON and all stored states. Each transaction checks
schema/counters and the file and directory identities, and validates accessed
records. Missing, replaced, locked, malformed or mismatched storage denies
access. A detected runtime identity/storage failure is sticky until the store is
closed and explicitly reopened; restoring a pathname does not resume that
handle. Native Windows ACLs need independent deployment validation; POSIX mode
checks in the Linux tests do not establish Windows access controls.

## Executed evidence

Executed on the isolated Linux amd64 workspace with Go **1.25.14**,
`GOTOOLCHAIN=local`, `GOMAXPROCS=2` and `GOMEMLIMIT=512MiB`:

```sh
go test ./internal/operationlog -count=1 -timeout=30s
go test ./internal/pairedlink -run '^TestDurable' -count=1 -timeout=30s
go test -race ./internal/operationlog ./internal/pairedlink -count=1 -timeout=90s
go vet ./internal/operationlog ./internal/pairedlink
```

All passed. The store tests include 48 concurrent duplicate/dispatch attempts,
seven fingerprint-field conflicts, cross-scope retrieval denial, bounded
capacity/results, raw-data absence, locked/missing/replaced/corrupt histories and
a child process that exits without closing the database. Its acknowledged
queued/dispatching/completed commits recover as failed/unknown/completed.

Relay tests use genuine synthetic owner-signed permissions and the existing
device runner for read/list, 24 racing duplicates, mismatched grants, cancelled
queued work and missing storage. At most one winning call returns content;
device replay state records only the winning original grants. Controlled
enrolled WebSocket peers test marker-before-request ordering, cancellation,
disconnect/reconnect, late responses and a failed completion commit. Those peers
simulate responses; they do not prove real filesystem execution. Existing relay
and authorization regressions also pass under the race detector.

## Remaining limits

This is single-process local storage, with optional durable APIs. Existing
untracked `ReadFile`/`ListDir` calls retain their existing semantics. There is no
distributed transaction, financial settlement, automatic reconciliation or
exactly-once guarantee for arbitrary effects. The abrupt-exit test establishes
process-crash behavior, not physical power-loss safety. An administrator can
restore an older valid database; no trusted monotonic anti-rollback service is
implemented. Native Windows storage/ACL/crash behavior, real authenticated MCP
client interoperability, signed release/update/rollback and an authorized pilot
remain independent release gates.
