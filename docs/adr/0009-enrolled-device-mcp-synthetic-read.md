# ADR-0009 - Identity-bound MCP to signed synthetic device read

**Date:** 2026-11-14
**Status:** Implemented in Go as a local-only security integration test.
**Never deploy on public endpoints or real customer computers.**

## Reuse-first decision

No new MCP, WebSocket, file permission, signature or filesystem
implementation was created. This slice reuses five tested components:

1. Official Go MCP SDK v1.8.0 implementing 2026-07-28 protocol
2. Durable per-account Ed25519 device enrollment and key possession proof
3. The identity-bound outbound WebSocket from ADR-0008
4. The one-use owner Ed25519/JWT grant + bbolt replay database
5. The bounded read-only agent.Files / os.Root operations

Only a narrow account-checking, request-correlating relay and a synthetic
device runner were added.

## Local test flow

```text
OFFICIAL MCP SDK CLIENT
  |
  | read_text_file(path, signed owner approval)
  | plus local development bearer (NOT OAuth)
  v
LOCAL MCP SERVER (2026-07-28)
  |
  v
AuthorizedWorkspace: owner verified by synthetic TokenVerifier
  |
  | tenant+owner device lookup, verified original token lifetime,
  | explicit files:read scope (not device inventory), revocation, read/list only
  v
ENROLLED DEVICE BROKER
  |
  | device already signed random challenge on THIS WebSocket
  | request ID and bounded one-use owner permit
  v
SYNTHETIC DEVICE UNDER OS TEMP
  |
  | exact deviceID + signed grant matching tenant, owner,
  | device, workspace, path and operation
  | bbolt consumption of one-use permit BEFORE file read
  v
os.Root bounded 64 KiB UTF-8 read or 100-entry directory list
  |
  v
result returned to the originating MCP request ID
```

Owner and enrolled device signing private keys are DIFFERENT secrets held
outside the broker. The broker cannot issue an owner grant or forge a device
signature, and only routes approved, bounded requests.

## Fail-closed security policy

- The caller must have an externally verified owner with **files:read**
  on the original access token. A device inventory or management token
  alone is **not** a file permission, while a file-only token cannot
  list, approve or revoke devices. The resource server still checks
  exact tenant/owner-to-device enrollment membership. For now the
  verifier is fake and used only in local tests. Token lifetime, read
  scope and device ownership are checked at workspace construction,
  immediately before dispatch (including after queue wait), and before
  returning a successful result. A separate one-use on-device grant
  remains mandatory.
- The computer must prove its private key on its current WebSocket.
  No fallback to the old shared development device token.
- Every read/list requires a separately owner-signed one-use grant, max
  60-second signed validity, consumed on-device before file access.
- Shell/write/delete, oversized/binary files, link escapes, unsafe paths,
  other owner/device/workspace grants and replay are denied.
- Response IDs must correlate to active requests. Max 32 pending/device,
  request deadline, no automatic blind retries.
- Revocation is checked before dispatch, after reply, and by session
  watcher. This is NOT instantaneous distributed revocation proof.
- A malformed server response during a device connection now causes
  prompt client socket cleanup.

## Verified checks

- Official SDK negotiated 2026-07-28 and returned a 46-byte permitted
  synthetic file through enrolled device WebSocket
- Independent signed directory list
- 24 parallel read requests with distinct grants and accurate results
- Wrong owner, missing owner, expired owner, changed path,
  cross-tenant/device/workspace grants rejected
- Device-list-only, device-management-only or missing files:read
  principals denied before the broker can construct a file workspace
- Expired owner during queue wait or delayed device reply denied by
  executed Linux Go 1.25.14 race-enabled negative tests (2026-11-17)
- Missing or reused grant and unknown shell tool rejected
- External symlink, absolute paths, file escape and missing file denied
- Revocation disconnects and subsequent MCP operation fails
- Non-durable local verifier / non-synthetic fixture cannot connect
- Original 10-step legacy demo continues passing

This uses in-process Go integration tests with real independent localhost
HTTP/WebSocket connections and goroutines. It has NOT been demonstrated on
separate physical computers, or in production OAuth/Agent37.

## Remaining launch blockers

1. Real user login with OAuth 2.1 resource server, external IdP and
   browser consent is not configured. A local development token is NOT an
   account credential. No public deployment.
2. OS-protected device key storage, Windows/macOS installer, account
   recovery, key rotation and signed updates are missing.
3. Distributed WSS broker, TLS proxy behavior, revocation signaling and
   per-account/public rate limits require stress and security testing.
4. A privileged attacker restoring an older valid local database could
   roll back signed-grant replay status. Durable != tamper-proof.
5. No real user files, unrestricted commands, Agent37 quota benchmarks,
   payment integration or marketplace approval are authorized.
6. No durable operation queue, exactly-once billing or multi-device tests.

Production access to real computers remains blocked.


## Windows-hosted Linux regression verification — 2026-11-17

This branch's latest code, including gofmt-formatted negative tests, was
merged into a **throwaway local Git worktree** based on the current approved
`development` head (already containing the canonical fingerprint and
heartbeat improvements). Tested using the official Go **1.25.14 Linux/amd64**
Docker image with **no network**, CPU/memory/process limits, and a read-only
source mount on the owner's authorized Windows computer:

- `go test -race -count=10 ./internal/pairedlink ./internal/pairing`: **PASS**
- `go test -race -count=1 ./...`: **PASS**
- `go vet ./...`: **PASS**
- gofmt check on all changed Go implementation/test files: **clean**.

The tests exercise file-only versus device-list and manage scopes; exact
tenant/owner/device binding; identity-token expiry while queued for dispatch
and while awaiting a delayed reply; and independently signed, one-use
on-device approvals. The permission checks fail closed; no genuine customer
files or devices were accessed.

These results allow merging **this local-only synthetic security improvement**
but do not make it a production OAuth server, public relay, or safe external
computer connection. Real IdP credentials/rotation/revocation, client
interoperability, device onboarding, deployed WSS and operator consent remain
separate release-blocking work.
