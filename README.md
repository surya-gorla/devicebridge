# DeviceBridge

Security-first, experimental AI-to-computer access through MCP. A Go baseline
and parallel Rust implementation share conformance tests and benchmark
contracts in one monorepo.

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
