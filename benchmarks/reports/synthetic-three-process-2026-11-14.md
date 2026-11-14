# DeviceBridge — synthetic MCP-to-device round-trip evidence

**Date:** 2026-11-14
**Scope:** local macOS processes and Go unit/integration tests; not Agent37 or production remote access.
**Branch:** feat/local-demo-device-roundtrip (before PR squash).

## Measured/verified behavior

| Scenario | Evidence | Result |
|---|---|---|
| Official MCP client connects | Negotiates protocol `2026-07-28` to Go SDK server | PASS |
| Separate device process | Broker on loopback 8092, device establishes outbound WebSocket | PASS |
| Read permitted file | Returned 46 bytes from synthetic `hello.txt` | PASS |
| List permitted directory | Returned synthetic marker and `hello.txt` | PASS |
| Relative path traversal | `../../outside.txt` rejected as tool error | PASS |
| Malicious root | Non-temp/unmarked paths rejected | PASS |
| Wrong credentials/device/origin | Handshake denied with expected HTTP errors | PASS |\n| Cross-role token reuse | MCP token refused at device handshake; device token refused at MCP; same-token broker startup rejected | PASS |
| Forbidden shell/write tools | Not exposed by MCP; unknown tool fails | PASS |
| Broker offline during tool call | Operation denied, not treated as success | PASS |
| Restart broker | Device reconnected and successfully read the file again | PASS |
| 24 concurrent file reads | Distinct responses, no reported failure under race detector | PASS |
| Windows cross-compilation | Four Go programs built for Windows amd64 on Mac | PASS (not runtime-tested) |

## A real failure discovered and resolved

The first separate-process smoke started the device and broker simultaneously.
The device attempted its WebSocket handshake before the broker's TCP listener
was ready and terminated with `connect: connection refused`. This was a real
startup-order defect hidden by the in-process tests.

`demodevice.RunWithReconnect` now retries the same loopback broker using
bounded backoff. The fixed test intentionally started the device **before**
the broker; the device connected, completed the 46-byte file read, and
reconnected after an intentional broker restart. No file operation is
automatically replayed across disconnect.

## Verification commands

```sh
go test -race ./internal/demorpc ./internal/demodevice -count=10
go vet ./internal/demorpc ./internal/demodevice
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/demo-bridge
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/demo-device
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/demo-client
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/mcp-local-go
```

The separate-process trial used built programs, temporary files and an
separate ephemeral random role tokens; neither contents of the token nor personal files
were written to the repository.

## Remaining critical work

**Not done:** production account OAuth, unique physical-device credentials,
permission grant/revocation, durable operation queue, state reconciliation,
billing ledger, real network latency/egress, Agent37 placement, or external
ChatGPT/Claude plugin account linking. The experiment is intentionally
single synthetic device and one test tenant on localhost.
