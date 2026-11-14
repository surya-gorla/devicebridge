# DeviceBridge - enrolled-key MCP file workflow verification

**Date:** 2026-11-14
**Host:** authorized Apple Silicon Mac, Go 1.27.4
**Scope:** localhost Go test servers, fake account verifier and disposable
marked OS-temp files. No real customer files, public OAuth or paid hosting.

## End-to-end result

Official MCP SDK client successfully negotiates protocol 2026-07-28 and
uses read_text_file, with an explicit one-use owner-signed permission, through
an enrolled device's authenticated WebSocket. The device checks the
permission against its own durable bbolt replay state and reads exactly
46 bytes from the approved synthetic hello.txt fixture.

```text
MCP client (dev bearer; NOT OAuth)
   |
   v
mcplocal Go SDK handler
   |
   v
AuthorizedWorkspace: verified test principal, tenant/owner/device scope
   |
   v
pairedlink: Ed25519 identity-bound live WebSocket
   |
   v
demodevice.Execute: durable owner signed one-use JWT
   |
   v
agent.Files / os.Root: 64-KiB read or 100-entry listing
   |
   v
correlated, bounded MCP structured reply
```

## Security tests

21 pairedlink Go tests, including newly integrated full-chain tests, cover:

- Successful 46-byte approved read and separate signed directory listing
- Missing, repeated or changed file/action grant rejected
- Other tenant, owner, device, workspace or signer rejected
- Unapproved absolute/traversal path, outside symlink, missing file denied
- Shell/write/delete tools not available
- 24 concurrent independent approved reads correlated correctly
- Revocation closes active session; next MCP file request denied
- Memory-only verifier, unrelated temporary folder rejected
- Wrong enrolled Ed25519 private key and replays of connection proof denied
- Account token's original expiration rechecked on subsequent operations
- Device enrollment revocation/authorization-state failure disconnects

Repeatable test command (local only):

```sh
go test -race -count=5 ./internal/pairedlink ./internal/pairing ./internal/opauth
go test -race ./...
go vet ./...
sh scripts/demo/approval-smoke.sh
```

The older separate-process synthetic demonstration still passes all 10
restart, revoke and missing/corrupted permission DB checks. The NEW
enrolled-key workflow uses actual loopback HTTP and WebSocket sockets
within one Go test program; it has not been run on separate machines.

## Limited memory check - Mac only

An independently compiled non-race pairedlink test binary ran all 21 tests
three times under the Go runtime SOFT heap target GOMEMLIMIT=64MiB:

- Test result: PASS
- Wall-clock time: 10.10 seconds for three runs
- Peak observed macOS RSS: 29,573,120 bytes (about 28.2 MiB)
- Reported swaps: 0
- Windows AMD64 and Linux AMD64 test binaries CROSS-COMPILED: PASS

This is NOT a Linux cgroup hard memory test, Agent37 throughput result,
cross-OS runtime validation, or production uptime guarantee.

## Engineering findings

1. The owner principal was originally checked only when issued. The
   coordinator now rechecks its original access token expiry/not-before
   before each device management action; the relay rechecks access to
   the registered device on every file request. Expired credentials
   do not remain valid merely because a Go object exists.
2. A client connection that received invalid server data could leave
   the WebSocket unclosed on a code path where the last error was nil.
   It now closes unless the full enrolled-device handshake succeeds.
3. The new relay refuses more than 32 outstanding device requests and
   uses random correlated IDs; neither the signed grant nor file payload
   is logged in this checkpoint.
4. Reused existing device-side authorization/file execution rather
   than introducing a second, drifting permission implementation.

## Still not market-ready

No real identity provider, OAuth resource server, browser consent,
OS-protected device keypair, installer, public WSS, multi-instance broker,
instant distributed revocation, strong local administrator rollback
protection, commercial policy or Agent37 hard-memory test. The MCP
development token is NOT a customer account token. This path cannot
access any real user file or execute commands.

Connected device identity and per-operation approval are necessary
security boundaries, not sufficient proof of production safety.
