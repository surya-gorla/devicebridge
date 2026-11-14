# DeviceBridge synthetic enrollment - Mac verification evidence

**Date:** 2026-11-14
**Machine:** authorized Apple Silicon Mac, Go 1.27.4
**Environment:** temporary local bbolt DB, generated Ed25519 keys, no internet
**Claim boundary:** synthetic enrollment state machine; NOT real customer OAuth.

## Seven-step local program outcome

```text
1/7 DEVICE_PAIRING_REQUEST_CREATED
2/7 VERIFIED_ACCOUNT_SEES_DEVICE_NAME_AND_FINGERPRINT
3/7 VERIFIED_OWNER_APPROVAL_RECORDED
4/7 DEVICE_PRIVATE_KEY_PROOF_ENROLLED
5/7 DEVICE_AUTHENTICATED_AND_REPLAY_DENIED
6/7 OWNER_REVOKED_INDIVIDUAL_DEVICE
7/7 RESTART_PRESERVED_DEVICE_REVOCATION
DEVICEBRIDGE_SYNTHETIC_PAIRING_LAB_PASS
```

Run: `go run ./cmd/pairing-lab`. This command uses a FAKE
authenticated account adapter and temporary keys. It opens no network
listeners and cannot access actual personal documents.

## Security regression results

- **20** dedicated Go test functions in internal/pairing, including subtests
- **1,000** wrong tenant/user combinations: no cross-account device lookup or
  revocation accepted (membership test, not file access)
- **64** racing finish attempts for one pending enrollment: exactly 1 succeeds
- Rate limit: 10 code guesses in five minutes per verified owner; 11th blocked
- At most 128 pending registrations, 32 active devices per owner
- Bad fingerprint, wrong private key, expired/fabricated code, reused
  enrollment and connection proofs denied
- Wrong issuer, audience, expired/not-yet-valid bearer claim, absent
  scopes, rejected IdP lookup and missing owner rejected
- Raw 256-bit device secrets and user-code strings are not stored as such:
  the DB holds hashes, the public key and metadata
- Durable individual revocation survives bbolt close/open and abrupt
  subprocess exit after commit
- Missing/corrupt pairing database is not silently recreated
- Symlink and broad file permission checks reject unsafe database paths
- One connection challenge is one-use; revoked devices fail authentication
- Go race tests, go vet and full-repository Go regression checks passed

## Bounded local memory check

An independently built non-race Go test binary ran all pairing tests three
times with the Go runtime soft heap limit set to 64 MiB:

- Command: /usr/bin/time -l env GOMEMLIMIT=64MiB <test-binary> -test.count=3
- Exit: PASS
- Wall clock: 10.44 seconds for 3 full runs (including filesystem sync)
- Maximum resident set size: 16,547,840 bytes (about 15.8 MiB)
- Reported swaps: 0
- Windows AMD64 and Linux AMD64 pairing-lab binaries cross-compiled: PASS

This is a macOS resident-memory observation with a Go *soft heap*
constraint, NOT a 64-MiB cgroup hard cap. A constrained Linux Docker/Agent37
benchmark remains required before making capacity or cost claims.

## Remaining high-risk gaps

The test's authentication adapter is fake and is not an implementation of
a real OAuth authorization server. This milestone does NOT support
ChatGPT account linking, a browser approval screen, native OS key storage,
actual WebSocket session identity, secure multi-device tenant brokering or
customer file access.

An approved device's connection proof is not yet bound to the broker's
actual WebSocket session; that is the next local integration gate.
Brute-force controls are per verified owner inside one DB; public API
edge/IP abuse protection and consent-phishing mitigations remain undone.
