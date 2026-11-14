# DeviceBridge

Security-first remote computer access through MCP. Go gateway/agent baseline, Rust gateway parity track, shared contracts, and Agent37 benchmarking in one monorepo.

## Local gateway

Run `go test ./...` and `go run ./cmd/gateway-go`; the server binds only to `127.0.0.1:8080` by default. POST JSON-RPC to `/mcp` and GET `/readyz`. Only a static status tool is exposed; no computer operations are implemented at this stage.

## Security and status

Experimental. Not production-ready. No public authentication, remote agent pairing, credit billing or shell execution yet. Never publish this gateway to the open internet until authorization is implemented.

Go and Rust are separate runnable targets; Rust currently has only a readiness endpoint. Benchmark claims require feature parity and measured real tests.

See `docs/architecture/README.md` and `AGENTS.md`.
