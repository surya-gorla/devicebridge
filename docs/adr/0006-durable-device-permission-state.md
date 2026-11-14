# ADR-0006 — Reuse bbolt for restart-safe device permissions

**Date:** 2026-11-14
**Status:** Implemented for local disposable synthetic devices, verified by
repeatable Mac tests. Not yet cleared for customer computers.

## Problem

The first synthetic device stored used signed-permission IDs and revocations
in RAM. Restarting the device erased both, potentially permitting reuse
of an earlier signed request if it had not yet expired.

The device must commit a one-use permission **before reading any file**, and
the result must survive an ordinary process crash or restart. If state cannot
be verified or written, no operation may execute.

## Existing solution versus a new implementation

| Option | Benefits | Risk | Decision |
|---|---|---|---|
| bbolt v1.5.0 | Maintained, embedded pure-Go, MIT, single-writer atomic transactions, synchronous commits, file lock and Go 1.25 support | Single-device database, mmap/resource considerations and known Linux ext4 durability caveats | **Use for this local prototype** |
| SQLite pure-Go | Mature SQL semantics and WAL options | Larger dependency and schema surface than a few bounded keys | Not necessary now; revisit if workload changes |
| Homegrown JSON/journal | No dependency, easy first draft | Partial writes, fsync ordering, crash recovery and concurrency are security-critical | Reject |
| Cloud-only database | Central operations and revocation | Device must remain safe offline and authorization state must not depend solely on a compromised broker | Not suitable alone |

Upstream: https://github.com/etcd-io/bbolt
Module: https://pkg.go.dev/go.etcd.io/bbolt
Pinned release: https://github.com/etcd-io/bbolt/releases/tag/v1.5.0

Licensing: bbolt is MIT; preserve notices in any redistributed products.
Version v1.5.0 declares Go 1.25.0 as minimum. Existing SDK minimum remains
Go 1.25+, so no Windows toolchain upgrade is required by this dependency.

## Chosen state model

A private OS-temp state directory is explicitly created once. The owner
public key and the exact synthetic tenant, owner, device and workspace are
bound to that database on initialization. A separate signed operation can be
used only if its random ID is not already committed.

One bbolt transaction checks revocation and used IDs, writes the ID and expiry,
and saves a high-water clock value. **Transaction commit occurs before file
access.** The database uses normal synchronization; no performance shortcuts
such as bbolt NoSync are enabled.

Ordinary device startup uses an **open-existing-only** code path and refuses:
missing DB, malformed DB, missing metadata, mismatched owner/tenant/device/
workspace/key, broad file permissions or a locked DB. It never initializes a
blank replacement. The owner must explicitly initialize a new state after
separate trusted enrollment.

Revocation is sticky and committed to the same database. In the demo an
authorized operator stops the device before marking it revoked; the next
startup refuses to connect.

The in-memory grant verifier remains available for isolated unit tests,
but the connected synthetic device now refuses a memory-only verifier.

The bounded replay table has up to 4,096 active used IDs. When full, only
expired records can be removed. Storage errors, a full live table and clock
rollback **fail closed**.

## Verified behavior

- Signed grant denied after a **device-process restart** when already consumed
- New grant accepted after restart against the same correctly bound DB
- Revoked device refuses to reconnect, even after restart
- No re-creation of a deleted permission DB
- Corrupt, missing or mismatched DB refused
- Forgery, cross-tenant/device/workspace/key, incorrect file path rejected
- 64 simultaneous uses of one signed grant accept exactly one
- Abrupt subprocess exit after commit still leaves the grant consumed
- Explicit exclusive-lock timeout for a second opener
- Clock rollback and exhausted replay storage fail closed
- Distinct owner signing keys remain outside the broker and test workspace

Reproduce using `sh scripts/demo/approval-smoke.sh` and
`go test -race ./internal/opauth ./internal/demorpc ./internal/demodevice`.

## What this does NOT prove

1. Restoring an older **valid** database snapshot remains a rollback attack
   for someone who controls the device filesystem. Anti-rollback requires an
   independently trusted monotonic counter, remote authority or equivalent.
2. Real hardware power-loss behavior and underlying filesystem guarantees
   were **not** tested. Database transactions are not a guarantee against
   physical media failure or unsupported filesystem configurations.
3. The test owner CLI is not authenticated human consent, nor are its keys
   stored in an OS keychain/TPM.
4. Live remote revocation, verified account pairing, installer, device
   cryptographic enrollment, key rotation, account recovery and OAuth remain
   incomplete.
5. Windows binary compilation is not equivalent to Windows filesystem
   or app runtime verification. Linux shared-host durability is untested.
6. No shell access, writes, personal files, shared tenants or paid hosting
   were tested or enabled.

Next engineering gate: actual owner-controlled device identity and pairing,
with audited revocation and permission state that remains valid across
device installation, credential rotation and recovery.
