# ADR-0008 - Bind device identity to the actual WebSocket

**Date:** 2026-11-14
**Status:** Implemented and tested on localhost, identity-only, NOT production.

## Why

Our original synthetic broker accepted a shared device development token and
a public device ID. That was useful for transport testing but cannot
authenticate individual physical computers. ADR-0007 adds durable
device enrollment with a pinned Ed25519 public key and owner binding.

A proof made on a different connection must NOT be transferable to an
unrelated active WebSocket. The enrolled device must answer a fresh
server-generated challenge on the SAME socket before becoming an active
session.

## Local protocol

```text
Device opens outbound ws://127.0.0.1/... with public device ID
                |
                v
Broker accepts bounded handshake, but NOT active session
                |
                v
Pairing coordinator issues one-time 256-bit challenge
                |
                v
Broker sends challenge JSON on that WebSocket
                |
                v
Device signs domain-separated device ID + challenge with Ed25519
                |
                v
Device sends proof JSON on that SAME WebSocket
                |
                v
Coordinator verifies owner's registered public key + one-use challenge
                |
                v
Broker attaches exact owner/tenant/device from durable registration
                |
                v
Active ping-only synthetic session, continuously checked for revocation
```

At no point is the raw Ed25519 private key sent to the broker.
No shared device token or bearer-only fallback is accepted on this new path.
Unrecognized JSON operation types (including shell/file commands) close the
connection without performing any computer operation.

## Protection and limits

- Strictly localhost WebSocket clients and Host/Origin checks, plus
  explicit documentation that a public listener cannot trust Host alone
- At most 16 pending/unauthenticated handshakes and 32 active sessions
- 5-second proof timeout; 4-KiB inbound message ceiling; compression off
- Reusing prior connection proof on a fresh challenge is denied
- One authenticated connection per device; duplicate attempt cannot steal it
- Owner identity comes from the durable coordinator, never HTTP headers
- Every ping checks revocation; a separate 200-ms watcher closes idle,
  revoked or store-unavailable sessions
- A failed authorization-state check causes fail-closed disconnection

## Verification and defect addressed

The first revocation tests found that waiting for a polite WebSocket close
handshake delayed active-session removal. Changed the revocation watcher
to cancel the live read and close transport immediately. Repeat Go
race-enabled tests now confirm revocation and DB failure remove the actual
session, not only its status flag.

Test cases cover signature forgery, copied prior proof, shared-token fallback
attempts, cross-tenant revocation, duplicate sessions, wrong Host/Origin,
unexpected operation frames, enrollment persistence across server restart
and sequential reconnects.

## Not production capable

1. No real user OAuth or consent UI: tests use a FAKE authenticated owner.
2. No native device keychain, Windows installer or signed binaries.
3. This protocol uses loopback ws:// and is **not** DPoP RFC 9449 or
   mTLS; external TLS/WSS, proxy behavior and server authentication
   require provider verification.
4. The session only exchanges ping/pong. NO file read, write, shell or
   personal-computer action is available on this new route.
5. The coordinator is a single local bbolt instance, not a production
   multi-region service. Real revocation notifications, audit events
   and distributed session invalidation are still needed.
6. Host/Origin headers are not sufficient to protect a publicly exposed
   listening socket; the port must actually be bound to loopback until
   hardened HTTPS configuration is independently reviewed.
7. Future file dispatch must separately check owner/device permissions
   and one-use on-device operation authorization on EVERY request.
8. No Agent37 networking, hard cgroup memory or customer integration
   validation was performed for this module.

Next stage: integrate the identity-bound transport with the existing
device-local read-only, signed-operation test harness, with no fallback
to the legacy shared-token demo, followed by real IdP and installer work.

## Local read-only MCP integration follow-up

ADR-0009 now reuses this authenticated device session for strictly
read-only synthetic file operations, each independently authorized by
an exact owner-signed permission verified on the device. The new
relay checks account ownership/expiry on every request and correlates
bounded responses. No customer-facing OAuth or public access was enabled.


## Synthetic idle-connection liveness follow-up (Linux Go race-tested; not production)

The enrolled synthetic broker currently starts a 60-second read deadline for
each received application-level frame. Without periodic traffic,
`RunSyntheticDevice` only waits for a request, so an otherwise healthy,
authorized connection is closed after one idle deadline. The runner then exits
instead of automatically reconnecting. That breaks prolonged coding-agent
workflows after a quiet period, even though enrollment and permissions are valid.

Draft remedy: the synthetic device sends an **application-level JSON ping** to
its already-authenticated broker every 20 seconds; the server responds with a
bounded pong. The device strictly checks the pong envelope. Heartbeat and
real tool-response writes are serialized, so their WebSocket frames cannot
interleave. The broker's 60-second reader deadline is retained, so a stalled or
partitioned device is still disconnected. A test-only timeout injection
allows a short deterministic liveness test across multiple synthetic idle
deadlines, with a later signed read to check that heartbeat traffic did not
consume operation grants or interfere with real requests.

This does **not** authenticate anything, authorize a device, consume a usage
credit, or permit file/shell access. Heartbeats must never be counted as
customer-requested operations. Before real deployment, measure heartbeat
frequency, transfer volume, power/battery impact, proxy idle timeouts, and
connection/reconnect costs; a future production agent needs bounded reconnect
with jitter, explicit offline states, and auth/revocation revalidation.

### Verified on approved Windows-hosted Linux — 2026-11-17

This exact candidate was merged with the current `development` head in a
disposable, non-pushed Git worktree and tested inside the official Go **1.25.14**
Linux Docker image. Docker networking was **disabled**; Go module files and
repository source were mounted read-only; CPU, memory and process counts were
bounded. `go test -race -count=5 ./internal/pairedlink ./internal/pairing`:
**PASS**. `go test -race -count=1 ./...`: **PASS**.
`go vet ./...`: **PASS**. The touched Go source also passed gofmt checks.

Negative regressions injected malformed heartbeat acknowledgments (wrong
device and unauthorized extra data). They must disconnect the synthetic
device without consuming one-use owner grants. Positive tests demonstrated
a healthy idle connection across multiple artificial broker idle deadlines,
and then completed eight separately owner-signed file reads while heartbeat
traffic continued, without an extra operation or credit.

This is not tested against real reverse proxies, battery-constrained devices,
production network partitions, external identity providers, or reconnect
policies. **Do not deploy the synthetic runner publicly.**
