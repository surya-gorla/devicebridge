# Private MCP resource compatibility contract

**Decision:** keep the current private runtime boundary unchanged. Investigate a
maintained tunnel for the intended ChatGPT private custom MCP integration before
introducing any remote runtime profile. This experiment does not authorize one.

**Source base:** `f7c9495230093cbb305abc5ad3917ff16331ccef`. The new regression is
[`internal/runtimehost/tunnel_contract_test.go`](../../../internal/runtimehost/tunnel_contract_test.go).
The integration commit and broader first-product decision belong in the canonical
queue, [issue #62](https://github.com/surya-gorla/devicebridge/issues/62).

## Why this check changes the delivery order

Current [OpenAI Secure MCP Tunnel documentation](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels)
describes private MCP access from supported OpenAI products through an outbound
client. Private custom integration and public plugin distribution have different
requirements. Platform tunnel permissions and ChatGPT workspace access remain
separate. No tunnel, runtime credential, workspace entitlement or real client
connection was created or verified in this experiment.

Source review pinned `openai/tunnel-client` at
`cdb97579b5515ef975b57e6811c4def71b1471df` (18 November 2026):

- [Actual LICENSE](https://github.com/openai/tunnel-client/blob/cdb97579b5515ef975b57e6811c4def71b1471df/LICENSE): Apache-2.0. No upstream code was copied or added as a dependency.
- [Configuration contract](https://github.com/openai/tunnel-client/blob/cdb97579b5515ef975b57e6811c4def71b1471df/docs/configuration.md): discovery `resource` and `WWW-Authenticate resource_metadata` values are rewritten to tunnel-service URLs; inbound authorization is forwarded; browser authorization remains upstream.
- [Header forwarding](https://github.com/openai/tunnel-client/blob/cdb97579b5515ef975b57e6811c4def71b1471df/pkg/mcpclient/internal/roundtripper.go) and [static headers](https://github.com/openai/tunnel-client/blob/cdb97579b5515ef975b57e6811c4def71b1471df/pkg/mcpclient/internal/static_headers.go): headers are scoped to the configured MCP origin.
- [Discovery origins](https://github.com/openai/tunnel-client/blob/cdb97579b5515ef975b57e6811c4def71b1471df/pkg/oauth/discovery_origin.go): metadata destinations require explicit trusted origins.

DeviceBridge derives its protected resource and expected token audience from the
exact numeric-loopback listener. Its outer runtime guard also checks exact Host,
local peer and TLS; the resource guard checks Origin. Therefore discovery
rewriting creates an unresolved audience-mapping question. **This is a reason to
test the actual integration, not evidence that the actual tunnel necessarily
fails.** Do not replace these checks with a permissive host or audience policy.

Reuse disposition: **KEEP** the existing runtime, verifier and official MCP Go SDK;
**INVESTIGATE** the maintained tunnel transport; **REJECT** building a new generic
tunnel without a demonstrated requirement.

## Executed local contract

The regression reuses the existing real loopback HTTPS service, fixture
introspection provider, enrolled-device proof, ready WSS executor and durable
grant/journal storage. On Linux, signing keys are ephemeral fixture keys.

Every request dials the loopback fixture. The reserved external hostname is only
a request-field/discovery value; there is no external DNS lookup or request.
The simulated rewrite changes a copy of discovery and the audience of a synthetic
token. It does not run tunnel-client, imitate a complete OAuth flow or alter
production configuration.

| Check | Required result |
| --- | --- |
| Local discovery with external forwarding headers | Original exact resource, issuer and minimal `devices:list` scope; no provider call |
| Missing token | HTTP 401 and original local metadata challenge |
| Synthetic token with rewritten external audience | HTTP 401 after one real fixture introspection; original local challenge |
| External Host on MCP or discovery | HTTP 403 before introspection |
| External Origin with otherwise valid local token | HTTP 403 before introspection |
| Denied responses | No grant, enrolled device ID or file contents |
| Fresh discovery after denied probes | Resource remains unchanged |
| Exact local identity through official MCP SDK | Initialize and tools/list succeed; read/list require separate approval and retained operation ID |
| Same approved read after denied probes | First execution succeeds, reports durable completion, consumes exactly one grant |

The initial test run expected HTTP 404 for a mismatched Host. It observed HTTP 403.
Source review confirmed `runtimehost/server.go` rejects that request in its outer
private-TLS guard, before inner routing. Only the test's two exact expected status
codes changed; no product code or acceptance requirement was weakened.

## Verification

Toolchain: official Go 1.27.4, Linux/amd64, `GOTOOLCHAIN=local`, `GOMAXPROCS=2`,
`GOMEMLIMIT=512MiB`. Executed from the repository root with the verified toolchain
binary at `/workspace/scratch/89f109d9b55d/work-v2/toolchain/go/bin/go`:

```sh
GOTOOLCHAIN=local GOMAXPROCS=2 GOMEMLIMIT=512MiB /workspace/scratch/89f109d9b55d/work-v2/toolchain/go/bin/go test ./internal/runtimehost -run '^TestPrivateRuntimeTunnelResourceContract$' -count=1 -timeout=45s -v
GOTOOLCHAIN=local GOMAXPROCS=2 GOMEMLIMIT=512MiB /workspace/scratch/89f109d9b55d/work-v2/toolchain/go/bin/go test -race -p=2 ./internal/runtimehost -run '^TestPrivateRuntimeTunnelResourceContract$' -count=1 -timeout=60s -v
```

The ordinary focused run passed all five named negative subtests and the positive
discovery/SDK/device lifecycle assertions in **0.065 seconds** package time.
The focused race run passed the same checks in **1.253 seconds** package time
(0.23 seconds reported for the test body). These are test durations, not product
latency or capacity measurements.

## Remaining acceptance gate

An authorized real-client check must establish the actual OAuth resource and
audience, selected issuer/account policy, client registration/linking, forwarded
authorization, custom CA handling, explicit one-use owner permission delivery,
revocation and interruption behavior. A reviewed remote profile would be a
separate scope/security decision; the existing local handler must not be exposed
through a proxy as an implicit workaround.

This result is **Linux integration/negative fixture verification**. It is not
native Windows custody, real-provider policy, human consent, an actual ChatGPT
tool call, signed distribution or commercial launch acceptance.
