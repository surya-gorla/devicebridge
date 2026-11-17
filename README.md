# DeviceBridge

Security-first, experimental AI-to-computer access through MCP. A Go baseline
and parallel Rust implementation share conformance tests and benchmark
contracts in one monorepo.

## Current decision and handoff

See the [current handoff](docs/handoff/SESSION_STATE.md), [founder intent](docs/product/FOUNDER_INTENT.md), and [first-payment evidence and founder actions](docs/commercial/FIRST_PAYMENT.md). The initial sellable scope, price and permanent architecture remain open. Read-only work below is a milestone; graphical control belongs after the initial release. This review branch records proposals and evidence, not paid availability or permission expansion.

## First verified local MCP workflow

The new `cmd/mcp-local-go` uses the **official Go MCP SDK v1.8.0** to
support the current `2026-07-28` protocol. It can list/read files inside
one operator-approved local test workspace. It **does not connect to remote
computers**. All MCP requests require an ephemeral, 32+ byte developer token
and the listener refuses non-loopback addresses.

Requires Go **1.25+**. See
[the exact setup and tests](docs/mvp/first-local-sdk-workflow.md) and
[the reuse-vs-build decision](docs/adr/0004-official-go-mcp-sdk.md).

**This is not a production remote-computer service.** Public MCP OAuth,
real device identity/pairing, durable jobs, usage billing and safe remote
machine execution are not implemented yet.

## Development branch and Windows migration

The active branch is **`development`**. The `main` branch is reserved for
reviewed releases. When migrating from the Mac to Windows, clone directly
from GitHub with:

```powershell
git clone --branch development https://github.com/surya-gorla/devicebridge.git
cd devicebridge
py -3 scripts/handoff/verify_evidence.py
```

See **[Windows migration instructions](docs/handoff/WINDOWS_MIGRATION.md)**,
the [complete session handoff](docs/handoff/SESSION_STATE.md), and the
[Mac benchmark evidence archive](benchmarks/evidence/mac-2026-11-14/README.md).
The archive includes previously ignored raw run results and local test
configurations, with a per-file SHA-256 manifest.

## Synthetic three-process workflow (NOT customer access)

The independent-process demo connects an official MCP client to a local Go
broker and a separate outbound-connected synthetic device, restricted to a
marked temporary test folder. A **separate owner CLI** signs a one-use
permission lasting 30 seconds for a particular operation and file; the device
validates that permission itself before accessing the synthetic file. Replays,
wrong files, wrong owners/devices/workspaces and path escapes are denied.
Device restart now preserves consumed grants, and revoked, missing or corrupt
authorization state is refused. All checks remain local to the synthetic
fixture. **No real personal files or public computer access are enabled.**

See [demo walkthrough](docs/mvp/synthetic-three-process-demo.md) and
[restart-safe permissions decision](docs/adr/0006-durable-device-permission-state.md)
and [new 10-check evidence](benchmarks/reports/durable-permissions-2026-11-14.md).

## Local synthetic device enrollment (not account login)

The Go enrollment state machine verifies a unique device's Ed25519
private-key possession and separately verified owner approval, with
one-time short-lived codes, wrong-account rejection, durable individual
revocation and signed connection challenges. It does not add any real
computer access; its sample account verifier is deliberately fake.

Try `go run ./cmd/pairing-lab`; it uses disposable test records
and opens no network listener. See
[ADR-0007](docs/adr/0007-device-enrollment-boundary.md) and
[verification record](benchmarks/reports/pairing-local-2026-11-14.md).

## Identity-bound synthetic device connection

The new `internal/pairedlink` tests attach a device's registered
public-key identity to the **same** outbound WebSocket it opens. The test
broker requires a fresh device-signed server challenge, not a shared
development token or a bare device ID. A revoked device is disconnected
even when idle; closed/unavailable authorization storage also disconnects.

This is an identity-only, ping-only localhost demonstration. It performs
**no computer commands or file reads**. See
[ADR-0008](docs/adr/0008-identity-bound-websocket.md) and the
[WebSocket test report](benchmarks/reports/paired-websocket-2026-11-14.md).

## Official MCP to enrolled synthetic device: first full read

The newest local integration test combines the official MCP 2026-07-28
client, externally verified-account TEST seam, registered Ed25519 device
WebSocket and device-enforced durable one-use signed file permissions.
It can **only** list/read a marked disposable synthetic OS-temp folder.
The same file executor is reused across both test transports.

The broker rechecks tenant/owner membership, device revocation and
previous account-token expiry before every operation, correlates multiple
concurrent replies and never retries an action after lost acknowledgement.

Run the synthetic integration locally:

```sh
go test -race ./internal/pairedlink ./internal/pairing ./internal/opauth
```

See [ADR-0009](docs/adr/0009-enrolled-device-mcp-synthetic-read.md).
**This is NOT OAuth authentication, an installer, a real personal workspace,
a public remote-computer connection, or a sellable product.**

## Components

- `cmd/gateway-go/`: loopback-only Go MCP legacy-protocol test gateway.
- `rust/crates/gateway-rs/`: corresponding Rust MCP test gateway.
- `cmd/device-agent/`: explicitly scoped **local** read-only file experiment;
  not connected to the broker.
- `cmd/broker-go/` and `rust/crates/broker-rs/`: loopback-only synthetic
  WebSocket device brokers (heartbeat/ack only).
- `cmd/device-simulator/` and `cmd/broker-conformance/`: bounded synthetic
  device workloads and equivalent Go/Rust black-box tests.
- `benchmarks/`: local-only resource runners, tracked reports, and archived
  historical evidence from the Mac.
- `finance/`: unit-economics scenarios and tests, not validated profits.
- `docs/adr/`, `docs/security/`: architecture, threat boundaries and
  production authorization requirements.

## Tests (on an authorized development machine)

```sh
go test ./...
go vet ./...
cargo test --manifest-path rust/Cargo.toml --workspace --locked
python3 -m unittest discover -s finance -p 'test_*.py'
python3 scripts/handoff/verify_evidence.py
```

Linux Docker resource tests are run through
`benchmarks/resource/run.sh` using a Bash shell and must not target
external services. On Windows, use WSL2 with Docker Desktop integration.

See `AGENTS.md` for engineering safety rules and
`docs/architecture/README.md` for the broader design. All performance
claims remain limited to the exact measured synthetic workloads.
