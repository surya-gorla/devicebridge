# DeviceBridge - enrolled-device proof bound to a live WebSocket

**Date:** 2026-11-14
**Host:** authorized Apple Silicon Mac, Go 1.27.4
**Scope:** synthetic loopback WebSocket and bbolt owner enrollment.
**Production:** NOT enabled, NO file operations exposed.

## Confirmed behavior

The connection proves its *actual enrolled Ed25519 private key* against a
fresh server nonce on the same WebSocket before being admitted. The broker
records exact tenant/owner/device identity retrieved from the durable
coordinator, not from the X-Device-ID header alone. The new handler does not
support shared device token fallback.

15 dedicated paired-WebSocket test functions, in addition to enrollment
state-machine tests, cover:

- Correct signed handshake, then ping/pong, then clean disconnect
- Different private key cannot impersonate enrolled device
- Older valid proof cannot authenticate a NEW WebSocket nonce
- Bearer token header without device proof is refused
- Duplicate active device socket rejected; genuine socket still functions
- Repeated reconnects each receive fresh proof challenges
- Wrong Origin or Host, unknown device ID and off-loopback endpoint refused
- Unrecognized file/shell command frames fail closed
- Cross-tenant account cannot revoke or alter the enrolled session
- Owner revocation closes an otherwise idle connected socket
- Underlying pairing DB becoming unavailable closes active socket
- Enrollment survives coordinator restart and can reauthenticate

## Actual bug discovered and fixed

Initial revocation tests failed: the authorization watcher noticed the
revoked state, but waited for the orderly WebSocket close handshake before
fully dropping the session. Cancelling the active reader and closing the
transport immediately resolved the delay. Go race tests repeated ten times
after the correction and passed.

## Verification commands

```sh
go test -race -count=10 ./internal/pairedlink
go test -race ./...
go vet ./...
```

## Limited-memory Mac observation

Compiled non-race test binary ran all 15 paired-link tests three times
under GOMEMLIMIT=64MiB (Go *soft heap* limit, not cgroup):

- Result: PASS
- Elapsed: 7.18 seconds for three runs
- Maximum Mac resident set size: 21,315,584 bytes (about 20.3 MiB)
- Reported swaps: 0
- Windows amd64 and Linux amd64 test binaries cross-compiled: PASS

These memory results are only local synthetic measurements. No Windows
runtime validation, real cloud networking, Agent37 instance, Docker hard
memory restriction or provider bill was involved.

## Important product limits

There is still no real customer OAuth login/consent, secure OS device
credential storage, actual file operation dispatch, public WSS, remote
browser client or multi-instance authenticated broker. Host headers alone
are not sufficient protection for an internet-exposed listener. All
network testing used OS loopback and the only permitted post-auth action
was a synthetic ping. The approved device cannot read or control a real
computer through this module.

The next real-product gate is to combine identity-bound transport with the
existing independently authorized, rooted synthetic file-read operation,
while verifying both owner/device scopes on EVERY request.
