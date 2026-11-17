# DeviceBridge

Security-first, experimental AI-to-computer access through MCP. A Go baseline
and parallel Rust implementation share conformance tests and benchmark
contracts in one monorepo.

## Current decision and handoff

See the [current handoff](docs/handoff/SESSION_STATE.md), [launch acceptance gates](docs/commercial/LAUNCH_ACCEPTANCE_2026-11-18.md), [founder intent](docs/product/FOUNDER_INTENT.md), and [first-payment evidence](docs/commercial/FIRST_PAYMENT.md). The initial sellable scope, price and permanent architecture remain open. Read/list is the implemented milestone; graphical control belongs after the initial release. The project has private engineering candidates and verified integration evidence. Customer release remains gated on actual client/Windows acceptance, signed delivery, production identity policy and an authorized worthwhile pilot.

## Authenticated integration and private Windows candidates

The shared access-token guard now connects the official MCP SDK to individually
enrolled device proofs, independently signed one-use operation permissions, and
bounded durable outcome records. The maintained-provider experiment performs
authorization code, S256 PKCE, explicit resource selection, consent and live
opaque-token introspection before an approved fixture read. It also verifies
that actual wrong-resource and revoked tokens are denied before consuming
another device permission. [Reproduce the provider experiment](experiments/identity/oidc-provider/README.md).

The provider uses disposable development login, and the device operations stay
inside a marked temporary fixture. This does not establish production human
identity, ChatGPT/Claude account linking or a supported remote installation.
[Authentication](docs/adr/0015-live-provider-verification.md),
[MCP integration](docs/adr/0017-authenticated-device-mcp.md) and
[operation recovery](docs/adr/0016-durable-operations.md) document the boundaries.

`cmd/devicectl` supplies explicit protected-key initialization, public identity,
local diagnostics and owner-confirmed fixture approvals using purpose-bound
Windows DPAPI handles. Normal opens never recreate missing custody. Native
Windows tests are prepared but have not passed: Application Control blocked
the installed compiler. [Operator commands](docs/mvp/windows-protected-owner-cli.md)
and [native observation](experiments/launch/2026-11-18/native-windows.json).

The [private candidate workflow](docs/release/PRIVATE_WINDOWS_CANDIDATES.md)
builds the local `device-agent` preview and `devicectl` with hashes and dependency
notices. It verifies integrity and provides a native Authenticode gate plus
temporary staging/rollback checks. It excludes the network broker and keeps
`customer_release_authorized: false`. The current build pin is **Go 1.27.4**.

## First verified local MCP workflow

The new `cmd/mcp-local-go` uses the **official Go MCP SDK v1.8.0** to
support the current `2026-07-28` protocol. It can list/read files inside
one operator-approved local test workspace. It **does not connect to remote
computers**. All MCP requests require an ephemeral, 32+ byte developer token
and the listener refuses non-loopback addresses.

The module language minimum is Go **1.25**; candidate builds use the supported,
exactly pinned **Go 1.27.4** toolchain. See
[the exact setup and tests](docs/mvp/first-local-sdk-workflow.md) and
[the reuse-vs-build decision](docs/adr/0004-official-go-mcp-sdk.md).

**Customer remote service is not released.** Public deployment, actual AI-client
account linking, signed Windows installation/lifecycle, billing and customer
acceptance remain separate from the implemented local identity and recovery
components.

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

The original milestone was an identity-only ping demonstration. The current
relay also supports the separately authorized fixture operations described
above. Its historical connection evidence is in
[ADR-0008](docs/adr/0008-identity-bound-websocket.md) and the
[WebSocket test report](benchmarks/reports/paired-websocket-2026-11-14.md).

## Official MCP to enrolled synthetic device: first full read

The earlier fixture integration combines the official MCP 2026-07-28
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
That earlier test's fake account seam is distinct from the maintained-provider
experiment above. Neither test establishes a customer installer, a personal
workspace or a public remote connection.

## Components

- `cmd/gateway-go/`: loopback-only Go MCP legacy-protocol test gateway.
- `rust/crates/gateway-rs/`: corresponding Rust MCP test gateway.
- `cmd/device-agent/`: explicitly scoped **local** read-only file experiment;
  not connected to the broker.
- `cmd/devicectl/`: protected-key operator CLI; exact, explicitly confirmed
  fixture permissions and local diagnostics.
- `internal/resourceauth/`, `internal/devicemcp/`, `internal/pairedlink/`:
  shared token verification, request-scoped MCP and the enrolled fixture relay.
- `internal/operationlog/`, `internal/keycustody/`: bounded durable outcomes
  and Windows protected signing handles, with separate native acceptance gates.
- `experiments/identity/oidc-provider/`, `scripts/release/`: reproducible
  provider integration and private artifact preparation.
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
go test -race -count=1 -timeout=120s ./...
go vet ./...
cargo test --manifest-path rust/Cargo.toml --workspace --locked
python3 -m unittest discover -s finance -p 'test_*.py'
python3 -m unittest discover -s scripts/release -p 'test_*.py'
python3 scripts/handoff/verify_evidence.py
```

Linux Docker resource tests are run through
`benchmarks/resource/run.sh` using a Bash shell and must not target
external services. On Windows, use WSL2 with Docker Desktop integration.

See `AGENTS.md` for engineering safety rules and
`docs/architecture/README.md` for the broader design. All performance
claims remain limited to the exact measured synthetic workloads.
