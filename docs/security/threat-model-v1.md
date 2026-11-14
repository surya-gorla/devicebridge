# DeviceBridge threat model v1 — user computers, cloud relay, MCP clients

**Status:** initial design threat model for security engineering, not a passed audit.
**Date:** 2026-11-14.
**Scope:** proposed ChatGPT/Claude MCP gateway, identity provider, account dashboard, DeviceBridge network broker, local Mac/Windows/Linux agent, operation/job storage and usage ledger.

## Assets and boundaries

```text
AI client (untrusted prompt context)
    | OAuth resource-token, client identifier
    v
HTTPS MCP resource server [auth + per-tool scope + user/tenant]
    | authorized request + job/credit transaction
    v
Durable jobs/ledger/tenant policy [database]
    | authenticated device-session broker (outbound connections)
    v
Locally installed device agent [independently scoped + consent]
    | OS-controlled filesystem/process access
    v
Customer computer (high-value security boundary)
```

No private customer files should transit or persist through the gateway by default beyond the bounded content necessary to fulfill a consented tool request. Logs must prefer metadata and hashes, never raw file bytes or tokens.

## P0 risks (block any public beta until addressed)

| Threat | Mechanism | Required mitigation | Test / evidence |
|---|---|---|---|
| Cross-tenant computer access | Token/account maps to another tenant's device | Auth token audience+issuer+scope; tenant/device row-level authorization; device-side binding | 1000+ negative randomized owner/device combinations |
| Gateway compromise | One broker can command every connected machine | Local agent independently enforces scope, expiry, user approvals; broker is not sole authority | Inject unauthorized signed/unsigned operations; all denied |
| Stolen bearer / session replay | Device token copied from disk or logs | Per-device keys, short-lived scoped tokens, PoP-bound upgrade where supported, revocation | Replayed proof/token, revoked and rotated key tests |
| Device enrollment phishing | Attacker tricks user into approving their computer | Owner-visible device name/verification challenge, short expiry/rate limits, clear confirmation | Simulated RFC8628 impersonation and stale code flows |
| Arbitrary shell escape | A permitted command bypasses file sandbox | Shell off by default; isolate privileged actions; agent OS sandbox and local consent | Denied path read/write/process after executing allowed operations |
| Symlink/hardlink/mount traversal | File tools escape approved workspace | `os.Root` or OS sandbox, prohibit special files, account for bind mounts/hardlinks | Link/mount race and directory replacement tests on each OS |
| Lost ack duplicated action | Retry of write/delete/command runs twice | Durable operation IDs, idempotency, unknown-outcome reconciliation | Kill broker between execution/ack and retry; zero duplicates |
| Unsafe plugin submission | Platform review rejects computer access | Private tests and platform-specific policy approval prior to selling | Verified OpenAI/Claude integration review, not hypothetical |

## P1 risks (block paid launch; address during controlled beta)

| Threat | Mechanism | Required mitigation | Test / evidence |
|---|---|---|---|
| Prompt-injection via tool results | File contents request a dangerous next action | Treat data as data; tool permission and local consent independent of assistant prompt | Malicious fixture that asks to run hidden command; operation denied |
| Saturation and denial of service | 500k sockets or oversized payloads | Per-IP/account/device limits, bounded queues, backpressure, circuit breakers | Connection storms and payload fuzz, OOM/CPU throttling |
| Support/account takeover | Social engineering via ticket/chat | Account recovery policy, device change notifications and cooldown | Red-team support workflow; no manual bypass of device proof |
| Supply-chain compromise | Malicious installer, stale dependency or update | Signed installers, pinned checksums, verified update channel, SBOM | Verify signature before install/update; tampered update rejected |
| Credit abuse / billing races | Hundreds of concurrent top-ups/tool operations | Atomic ledger, idempotent payment webhooks, fraud checks, exactly-once settlement | Concurrent debit and replayed webhook tests |
| Information exposure in logs | Command results contain secrets | Scrub tokens, store minimum metadata, bounded retention and encrypted audit | Canary secret in tool output never appears in telemetry |
| Excess cloud spending | Connection loops, free credits, retries, large network | Hard quotas for ops+bytes+connections+jobs, alerts, paid budget cap | Chaos load with forced retries and transfer ceilings |
| Agent37 failure | Instance pauses or changes network behavior | Off-host durable storage, provider-independent agent reconnect, backup/restore | Hard kill, wallet exhausted simulation, rolling restart tests |

## Local environment and current mitigation state

Current Go/Rust MCP gateways: **loopback-only; do not expose real files**.
Current Go local file agent: requires an explicit workspace; read-only, bounded output; uses `os.OpenRoot`; **not connected to network broker**.
Current Go/Rust WebSocket brokers: **test-token and heartbeat-only**, synthetic computers; cannot run commands, no OAuth, no per-device identity.
Current finance model: refuses to claim estimated contributions without specified resource throughput and egress cost; all numbers are scenarios, not provider bills.

**Current status: NO production trust boundary is implemented.** No claim of audited or production-safe remote access can be made.

## Security acceptance requirements

- Zero unauthorized cross-tenant operations in negative and adversarial tests.
- Zero unexpected or duplicate machine actions during controlled disconnect/retry faults.
- 100% denial for expired, wrong-audience, wrong-scope, revoked and forged user/device credentials.
- Browser Origin/Host, MCP transport and framed WebSocket content validation tested across Go/Rust.
- Explicit local user approval for sensitive operations and persistent revocation when owner unpairs a device.
- Tight request and response limits; no unbounded streams or unrestricted remote shell in default scopes.
- Audit trails support incident investigation while never logging access tokens or sensitive file contents.
- Security review, documentation, data retention and recovery plan reviewed before storing live customer data.

## Relevant standards and provider research

- OpenAI published plugin OAuth requirements: https://developers.openai.com/plugins/build/auth
- MCP modern 2026-07-28 changes: https://blog.modelcontextprotocol.io/posts/2026-07-28/
- RFC 8628 Device Authorization Grant, sections 5.4–5.7: https://datatracker.ietf.org/doc/html/rfc8628
- JSON-RPC 2.0: https://www.jsonrpc.org/specification
- Go os.Root's limitations: https://pkg.go.dev/os#Root

## Next auditable implementation stages

1. Define the canonical versioned operation-envelope schema and generated Go/Rust types; do not expose it remotely yet.
2. Implement real resource-server OAuth with an external IdP and modern MCP SDK, using dev issuer and synthetic tenants.
3. Implement local device-pairing flow with short expiry, rate limits, unique device credentials and revocation.
4. Add a signed/scoped operation ticket and device-side permission decision with synthetic workspace only.
5. Add durable idempotent jobs and exactly-once **billing settlement**, replay tests and fault injection.
6. Test real ChatGPT/Claude clients privately; require platform and provider approval before release.

## Newly verified local-only pairing primitive (2026-11-14)

ADR-0007 defines and tests a durable synthetic Go enrollment coordinator.
It denies wrong tenant/account access, binds public device keys to owners,
limits code attempts and requires proof of private-key possession. It
does NOT implement real account OAuth or actual WebSocket proof of
possession; those security boundaries remain P0 launch blockers. The
local test verifier never authorizes production users.
