# DeviceBridge — restart-safe authorization qualification

**Date:** 2026-11-14
**Scope:** authorized Mac, Go local synthetic files and localhost only.
**Production status:** NOT approved. No customer devices or paid cloud tests.

## Reproducible smoke — 10/10 PASS

The actual separate-process shell test ran with two random development
credentials, a separate temporary owner keypair, a marked synthetic file
workspace, and a private bbolt database:

```text
1/10 DEVICE_CONNECT_PASS
2/10 OWNER_APPROVED_READ_PASS
3/10 REPLAY_DENIED_PASS
4/10 WRONG_PATH_DENIED_PASS
5/10 OWNER_APPROVED_LIST_PASS
6/10 RECONNECT_AND_READ_PASS
7/10 DEVICE_RESTART_REPLAY_DENIED_AND_NEW_APPROVAL_PASS
8/10 REVOCATION_PERSISTS_ACROSS_DEVICE_STARTUP
9/10 MISSING_STATE_FAILS_CLOSED
10/10 CORRUPT_STATE_FAILS_CLOSED
DEVICEBRIDGE_DURABLE_PERMISSION_SMOKE_PASS
```

Reproduce: `sh scripts/demo/approval-smoke.sh`.

## On-disk implementation verified

- bbolt **v1.5.0** (MIT), pinned in go.mod and go.sum; Go 1.25 minimum
  unchanged; no hand-rolled journal, signatures or database transactions
- A single synchronous bbolt transaction checks revocation and replay ID,
  commits a consumed grant ID and clock high-water mark, then permits file
  access. NoSync remains false.
- Separate explicit initialization; routine startup **cannot create** a
  missing database and refuses missing, mismatched, locked, damaged or
  over-permissive state.
- Database bound to an exact owner signing public key and synthetic
  tenant/owner/device/workspace. Disk revocation is sticky on restart.
- Test agent now refuses a memory-only verifier even if the calling broker
  has an otherwise valid development credential.
- Bounded active replay records; reject full cache, invalid persisted
  expiry values and backwards device clock.
- The store tests simulate abrupt process exit immediately after commit;
  reopening the database still rejects the used grant. Tests also cover
  concurrent 64-call replay (one accepted), second file lock, missing
  metadata, deleted file and corruption.

## Known findings resolved before this PR

1. A temporary test-directory permission assumption failed on macOS:
   the testing framework produced a directory with 0755 permissions.
   Tests were changed to explicitly create private 0700 test state
   directories instead of relaxing the permission check.
2. The first replay-table expiration cleanup used a transaction-local
   bucket count that did not update as expected until commit. A directly
   tracked removed-count fixed the false full-table rejection.
3. Invalid out-of-range expiry values in a corrupted replay table could
   be converted into negative signed timestamps; now rejected rather
   than treated as normal expiries.
4. An implicit fresh database on ordinary startup could resurrect a
   still-valid old grant. Production-style demo startup uses an
   open-existing-only path; only explicit owner initialization creates
   state.

## Still blocked

- A user or OS administrator who restores an older **valid** database
  snapshot can defeat local anti-replay; bbolt transactions are not
  tamper-proof or a trusted monotonic counter.
- Test owner consent is a CLI simulation. No real account authorization,
  secure pairing, hardware/OS keychain, key rotation or live revocation.
- Hardware power-loss behavior has not been established; an abrupt process
  exit test is not equivalent to physical disk failure.
- Mac host verified. Windows amd64 is cross-compiled only, not actually
  run. No Agent37 shared-node deployment or network cost measurements.
- Docker Engine was unavailable during this checkpoint, so a new 256-MiB
  cgroup runtime test was **not performed**.
- No paid infrastructure, unrestricted computer access, customer
  documents, writes or arbitrary shell tools.

## Commands to verify

```sh
go mod verify
go test -race ./...
go vet ./...
go test -race -count=10 ./internal/opauth ./internal/demorpc ./internal/demodevice
sh scripts/demo/approval-smoke.sh
cargo test --manifest-path rust/Cargo.toml --workspace --locked
python3 -m unittest discover -s finance -p 'test_*.py'
```

**Report limitations:** run dates and counts describe this local synthetic
checkpoint, not customer throughput or guaranteed availability.
