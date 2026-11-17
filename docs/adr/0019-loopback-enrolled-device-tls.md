# ADR-0019: verified TLS for the enrolled-device loopback fixture

Date: 18 November 2026 (Asia/Kolkata; 17 November UTC).
Status: component implementation with local verification; no public or customer
deployment authorization.

## Decision and reuse

Adapt the existing `pairedlink` connection and fixture runner to support an
explicit verified WSS configuration. Keep the same enrolled-key proof,
per-request account/device checks and independent one-use owner permission.
Keep the existing plaintext `ws` API an explicitly local test path. Add no new
broker, wire protocol, cryptography implementation or dependency.

Source and license inspected before implementation:

| Source | Observed implementation | Decision |
| --- | --- | --- |
| [`coder/websocket` v1.8.15](https://github.com/coder/websocket/tree/9c8faadccd1b679e811a79ce506f8a10237251ad), ISC, `dial.go`, `accept.go`, connection/read/close paths and tests | `DialOptions.HTTPClient` uses the standard Go TLS transport. Dial accepts multiple schemes and follows redirects unless the caller rejects them. A nonzero client timeout is converted into a dial-scoped context and the client copy has `Timeout=0`. Native clients may omit Origin; default origin matching alone does not enforce our required HTTPS scheme. | **KEEP** the existing maintained dependency. **ADAPT** explicit endpoint, transport, Origin and lifetime policy around it. No library source copied or patched. Preserve its `LICENSE.txt`, already collected by the candidate notice workflow. |
| [Desktop Commander MQTT transport](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/bce370e9395f5bc74eda34913e5ae1dee48df8f8/src/remote-device/mqtt/mqtt-transport.ts), MIT | Requires `mqtts`, enrolled certificate/key, normal certificate verification, bounded startup and a subscription acknowledgment before readiness. It is a different transport and vendor integration. | **ADAPT** secure-scheme, verified-server and readiness test ideas. **REJECT** replacing the existing enrolled relay with another MQTT/broker stack for this change. No source copied. |
| [WinReach MCP assembly](https://github.com/GhouI/winreach-mcp/blob/304a8adca23d32f2878f796def9996eb7cb55ac4/src/mcpServer.ts), MIT | Express host/origin/principal gates protect direct MCP operations; a shared PowerShell manager is a different execution and identity model. | **KEEP as comparison evidence; REJECT as a replacement** for DeviceBridge's per-device possession proof and separate owner approval. No source copied. |

The cached Go module metadata pins coder/websocket to commit
`9c8faadccd1b679e811a79ce506f8a10237251ad`; `go.sum` retains
`h1:6B2JPeOGlpff2Uz6vOEH1Vzpi0iUz20A+lPVhPHtNUA=`. An independent reviewer
inspected the same source and the final TLS deltas without finding a material
security or correctness objection. This is an automated engineering review,
not external security certification.

## Configuration and authority

```go
cfg := pairedlink.TLSClientConfig{
    Endpoint: "wss://127.0.0.1:44300/paired/connect",
    RootCAs: trustedOperatorRoots,
}
server, err := pairedlink.NewLocalTLSServer(coordinator, cfg.Endpoint)
// Serve server.Handler() on the configured loopback TLS listener using the
// operator certificate. The handler rejects requests without real TLS.
session, err := pairedlink.ConnectTLSWithKey(ctx, cfg, enrolledDeviceID, protectedDeviceKey)
```

The endpoint must be canonical `wss://<literal-loopback-IP>:<port>/paired/connect`.
Public/private network addresses, DNS names including `localhost`, userinfo,
queries, fragments, path aliases, scoped IPv6 addresses and alternate schemes
are rejected. Literal IPs remove a DNS-resolution/rebinding step. The root pool
must be explicitly supplied and is cloned. Normal certificate chain, IP SAN,
expiry and server-auth verification remain enabled; there is no hostname
override or insecure-verification option.

The implementation constructs a fresh standard `http.Transport`. It inherits
no process-global transport hooks or proxy settings, disables redirects and
compression, limits response headers to 16 KiB, and bounds dial, TLS and header
stages. The HTTP client's total timeout remains zero. A child context bounds
the upgrade and enrolled-device proof to the existing five-second handshake
budget; the runner and later operations use their own lifetime contexts. The
upstream library may additionally spend up to three seconds draining diagnostic
bytes after a rejected non-upgrade response. No response body is logged.

The TLS server constructor fixes its authority before any connection. Its
handler requires a completed TLS 1.2-or-later handshake, exact configured Host,
literal loopback peer and canonical route. Origin must be absent/empty or equal
the exact HTTPS authority; duplicate and insecure-scheme Origins are rejected.
Forwarded headers cannot stand in for TLS. Bearer and legacy device-token
headers are rejected on this path. A trusted certificate is never a substitute
for the existing fresh Ed25519 challenge/proof on that same WebSocket.

`RunSyntheticDeviceTLSWithKey` feeds the existing executor through the same
internal runner. It retains the marked temporary-workspace gate, matching
tenant/owner/device identity, durable permission-store requirement, one-use
signed operation grants and bounded read/list operations. It adds no shell,
implicit enrollment, reconnect, private-key export or broker-side owner key.

## Verification and evidence

The new portable TLS tests exercise:

- A verified connection that remains usable after its handshake context ends.
- Untrusted root, wrong IP SAN and expired certificate rejection before any
  device signing call.
- Rejection of public/ambiguous endpoints, redirect targets without contacting
  them, incorrect Host/Origin, forwarded-only TLS, bearer/legacy headers and
  noncanonical routes.
- Independent enrolled-key mismatch and proof replay across separate sockets.
- Correct read/list, absent/wrong/replayed owner permission, exact permission
  consumption, live device revocation and unavailable enrollment history.
- Unmarked or wrong-tenant workspaces and memory-only authorization state.
- A completed TLS/WebSocket upgrade whose challenge never arrives; cancellation
  bounds the wait and closes the partial connection.

The initial targeted run exposed two fixture setup mistakes: the existing
coordinator deliberately retains a failed proof's active challenge, so the
wrong-key and replay controls now use separate fixture enrollments; the
permission database requires an explicitly private directory. Neither was
treated as a TLS product vulnerability. After those corrections, the new TLS
race tests passed on Go 1.25.14 in 2.312s. That is historical component evidence;
the final supported-toolchain run uses Go 1.27.4.

The maintained-provider experiment now uses verified loopback HTTPS for identity
and MCP and verified WSS for the enrolled-device leg, with its temporary CA
supplied explicitly. The original plaintext-device/Go 1.25.14 result is retained
as [historical evidence](../../experiments/identity/oidc-provider/result-go1.25.14-ws.json).
The current [result](../../experiments/identity/oidc-provider/result.json) records
the actual Go runtime and device transport. Development login, in-memory IdP,
manual OAuth-token handoff to the official MCP client and disposable device
qualifications remain unchanged.

`TestWindowsProtectedHandlesEnrollAndAuthorizeTLSFixture` creates separate
temporary current-user device/owner vaults, enrolls through the device signing
handle, reopens against the public pin, proves that handle over WSS, signs an
independent one-use grant through the owner handle, checks read/replay behavior
and closes/revokes authority. It cross-compiles for Windows/amd64 using Go
1.27.4. It has **not executed natively**. The fixture account authentication in
that native test is a test seam; the maintained-provider experiment supplies
the separate actual protocol evidence.

Final verification used Go **1.27.4**, `GOTOOLCHAIN=local`, `GOMAXPROCS=2`,
`GOMEMLIMIT=512MiB` and the existing module/build caches:

```sh
go test -race -p=2 ./internal/pairedlink ./internal/devicemcp -count=1 -timeout=90s
go vet ./internal/pairedlink ./experiments/identity/oidc-provider/bridgeprobe
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -o <temporary-output> ./internal/pairedlink
python3 experiments/identity/oidc-provider/run.py
git diff --check
```

The affected package race run passed (**9.227s** pairedlink, **5.133s** devicemcp).
Vet and the whitespace check passed. Windows compilation passed; the resulting
binary was not run. The complete maintained-provider run passed **23 checks**
at **2026-11-17T21:48:22Z**, with normal zero exit of its race-enabled Go helper.
JSON parsing confirmed its recorded `go1.27.4` runtime, WSS device transport and
all passing outcomes.

## Final review: close the legacy plaintext redirect path

The final integrated review found that the older plaintext `ConnectWithKey`
validated only its initial `ws` URL and passed a nil HTTP client to the library.
The inspected coder/websocket implementation then inherited `http.DefaultClient`
and followed redirects. Its unconditional loopback-only comment was therefore
stronger than the complete client path. The newly added WSS path already had
its dedicated transport and redirect denial and was not affected.

Three final regressions were first run against the unchanged client at
`bc9b80a270e957c552d75cb377de4c4eb044532f` (the same client source integrated at
`f7824ba6bdb2ed3c42a0e3219f519b536aa129cf`). All three failed under Go 1.27.4
with the race detector, package result **0.051s**:

- A redirect between two local fixtures was followed, its target received one
  request, and the device key signed once on the redirected connection.
- An injected process-global HTTP client intercepted the connection once.
- `localhost` and noncanonical path/query/port/fragment aliases passed the old
  initial endpoint validator.

No public destination was contacted in the reproducer. It proves the redirect
and ambient-client boundary failure, not an externally executed attack or
unauthorized file read.

The correction gives the legacy API a fresh standard transport with no proxy
or global HTTP hooks, explicit redirect refusal, bounded dial/header stages,
16 KiB response headers and no total response-body timeout. The existing
bounded upgrade/proof context remains shared with the TLS client. Plaintext
endpoints now also require canonical literal loopback addresses: use
`127.0.0.1` or `[::1]` instead of `localhost`. There is no DNS resolution or
redirect-selected destination in either enrolled client path.

The unchanged three regressions and existing normal WS, protected-signer and
WSS lifetime controls passed after correction (**1.427s**):

```sh
go test -race -p=2 ./internal/pairedlink \
  -run 'TestLegacyLoopback|TestWebSocketDeviceKeyProofOnExactlySameConnection|TestConnectionUsesOpaqueDeviceKeyAndDeniesUnavailableSigning|TestTLSVerifiedConnectionOutlivesHandshakeContext' \
  -count=1 -timeout=30s
```

An independent source review of the small correction found no material
objection. The change does not add a remote runtime entrypoint or broaden the
fixture's account, device or one-use permission authority.

## Remaining boundaries

TLS has not made this a public service or a native Windows acceptance result.
Certificate issuance, renewal and operator trust distribution, Internet/proxy
behavior, process shutdown of hijacked WebSockets, reconnect/backoff and active
session recovery remain production lifecycle work. The TLS runner has the
existing explicit caller-owned connection lifetime and no automatic reconnect.

No public listener, personal device, external account, paid infrastructure,
signing certificate or security-policy change was used. Production acceptance
still requires the authorized native Windows/client workflow, protected custody
execution, signed distribution/update/rollback, support and cost evidence, and
an authorized pilot.
