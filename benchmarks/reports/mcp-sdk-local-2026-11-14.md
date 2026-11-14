# First official-SDK MCP local workflow — verification record

**Date:** 2026-11-14
**Branch:** `feat/sdk-go-modern-mcp` (before squash merge)
**Machine:** authorized Apple Silicon Mac, Go 1.27.4, Rust 1.99.1
**SDK:** `github.com/modelcontextprotocol/go-sdk v1.8.0` pinned in `go.mod` / `go.sum`

## Actual checks

1. `go test -race ./internal/mcplocal ./cmd/mcp-local-go`: **PASS**.
2. The **official Go SDK client** negotiated MCP `2026-07-28` with the new Go SDK HTTP server, listed exactly 3 tools, listed a synthetic workspace and read `allowed.txt`: **PASS**.
3. Denied attempts to use absolute/traversal paths, external symlink, oversized file, invalid UTF-8 file and empty file path: **PASS**.
4. Denied missing/wrong 32+ byte development token, evil Host, evil/mismatched Origin, oversized HTTP body and malformed JSON: **PASS**.
5. Rejected unimplemented shell/write/delete/execute tools: **PASS**.
6. A compiled and independently started loopback binary returned `/readyz` readiness and rejected no-token MCP POST with **HTTP 401**.
7. A separate authenticated raw HTTP `server/discover` request, containing the required `Mcp-Protocol-Version`, `Mcp-Method` and modern `_meta`, returned a discovery result advertising `2026-07-28` and legacy versions. The **initial attempt without `Mcp-Method` failed**, as required by the modern protocol; the corrected request passed.
8. `go mod verify`, `go test -race ./...`, `go vet ./...`, `cargo test --workspace --locked`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` and financial unit tests: **PASS** in the final local full-suite run.

## No production claims

These tests exercise a **local HTTP → local scoped file** request, not cloud broker/remote computer transport. The developer token is not OAuth and is not a supported customer authentication mechanism. No Agent37 deployment, production user files, customer identities, external network load, or payment systems were used. Earlier RPS benchmarks of the handwritten status-only gateway cannot be applied to this newer SDK/file workload.

## Next gates

Use an isolated synthetic device first to validate separately authorized gateway-to-broker-to-agent dispatch; introduce real owner pairing, revocation and per-operation authorization before anything reaches a real user device. Keep Windows installation Go minimum aligned to **1.25+**.
