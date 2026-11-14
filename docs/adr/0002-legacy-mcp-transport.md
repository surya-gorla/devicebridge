# ADR-0002 — Explicit legacy MCP compatibility and safe local transport

**Status:** Accepted as a temporary **local-only** foundation; public plugin deployment is not authorized.

## Evidence

- JSON-RPC 2.0 permits request IDs of string, number or null, although null is discouraged: https://www.jsonrpc.org/specification
- MCP 2025-11-25 Streamable HTTP: https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
- MCP 2026-07-28 significantly revises HTTP metadata and the session model: https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http

## Decision

Both lightweight hand-written gateway prototypes support the **legacy initialization-based** revision family `2025-03-26`, `2025-06-18`, and `2025-11-25` for the limited operations actually implemented: `initialize`, `ping`, `tools/list`, `tools/call`, and acknowledgement of `notifications/*`. An unsupported initialize version negotiates back to `2025-11-25`; a request with an explicitly unsupported `MCP-Protocol-Version` header is rejected. They do **not** claim to implement the modern `2026-07-28` transport and do not expose sessions, SSE, tasks, resources or other unimplemented features.

Local test servers require an explicit JSON media type, an Accept header advertising JSON and event-stream, loopback Host, and reject a provided non-matching/non-loopback Origin. Malformed JSON returns a JSON-RPC parse error, whereas valid JSON of the wrong shape returns an invalid-request error. Null request IDs are recognized as present; absent IDs are notifications only for `notifications/*`. An empty Origin is permitted for non-browser clients.

The core test is a single expanded black-box conformance driver, `tests/conformance/run.py`, executed against independently built Go and Rust servers. It checks **39** targeted cases including malicious HTTP input and negative requests.

## Limits and next gates

These are prototypes, **not complete protocol implementations**. Go and Rust must use the official MCP SDKs, or demonstrate equivalent conformance to the modern protocol, before production directory submission. Runtime authentication (OAuth), per-device permissions, rate limiting, audit, tenant isolation, and durable credits are not implemented. Binding to loopback is not a substitute for them.

A remote gateway must never be exposed publicly using the current handler. Any future public endpoint requires a separate threat model and security review. Benchmarks must test production-equivalent behavior after these changes, and must not present the prototype's `tools/list` RPS as customer-operation throughput.

## Local verification

On 14 November 2026: `go test -race ./...`, `go vet ./...`, `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `python3 tests/conformance/run.py` passed on an authorized Mac.
