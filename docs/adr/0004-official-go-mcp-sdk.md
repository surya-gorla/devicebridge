# ADR-0004 — Adopt the official MCP Go SDK before custom transports

**Date:** 2026-11-14
**Decision:** Adopt `github.com/modelcontextprotocol/go-sdk` **v1.8.0** for the first modern MCP workflow.
**Status:** Implemented and tested locally; **not a production authorization review**.

## Requirement

DeviceBridge needs to accept current MCP clients, negotiate the actual protocol version, expose typed, bounded tools, and avoid hand-maintaining subtle protocol security rules. The previous Go and Rust HTTP prototypes passed 39 targeted legacy tests but did not implement modern `2026-07-28`.

## Reuse vs. greenfield decision

| Candidate | Evidence | Choice |
|---|---|---|
| Extend our handwritten Go transport | Lightweight and benchmarked, but modern `server/discover`, per-request metadata, validation and compatibility are missing | Do not extend for product use |
| Official Go MCP SDK v1.8.0 | Supports `2026-07-28` and earlier versions; its September release specifically hardened transport resource limits, teardown and session handling; same Go module supports client and server | **Adopt** |
| Official Rust SDK | New-protocol support is available but requires a separate compatibility/security review; building duplicate product logic now delays the first end-to-end proof | Keep Rust comparison independent |
| Custom workspace permission logic | Operating-system rooted file operations and DeviceBridge's explicit owner workspace are product-specific | Retain tested `os.Root` wrapper |

Source verification:
- https://github.com/modelcontextprotocol/go-sdk
- https://github.com/modelcontextprotocol/go-sdk/releases/tag/v1.8.0
- https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http

**Minimum Go version:** 1.25.0 (required by pinned upstream SDK). Windows migration documentation is updated accordingly.

**License note:** Upstream SDK licensing is transitioning from MIT to Apache-2.0. It contains contributions with the applicable original licenses. Retain upstream notices and review redistribution obligations when packaging a commercial installer. No source code from that SDK has been vendored.

## Narrow product slice implemented

`cmd/mcp-local-go` and `internal/mcplocal` expose only these three tools:
- `devicebridge_status`: local readiness.
- `list_directory`: at most 100 entries in an explicitly selected local workspace.
- `read_text_file`: only UTF-8 regular files up to 64 KiB in the same workspace.

The server binds **loopback only**, starts only when `-root` is provided, rejects invalid Host and Origin, and requires a **random local development token of at least 32 bytes** for every MCP request. This token is *not OAuth*, device identity or customer login. The official SDK controls request validation, JSON schema, structured responses, `server/discover` and protocol negotiation; the local agent controls path security.

The SDK handler enables stateless HTTP, bounded 1 MiB request bodies, JSON responses and request cancellation. The old `cmd/gateway-go` and Rust gateway remain intact as historical/benchmark references; their speeds cannot be compared directly to the new SDK-based file-workflow server.

## Verification

On an authorized Mac:
- Official Go SDK **client and server negotiated `2026-07-28`**, discovered three tools and performed real directory listing and a read of synthetic `allowed.txt`.
- Denied traversal, absolute path, external symlink, binary file, oversized file, empty path, wrong host/origin, missing/wrong development token and unsafe/unimplemented tool names.
- Rejected a request larger than 1 MiB and malformed JSON.
- A separately built server binary responded to authenticated `server/discover` with versions including `2026-07-28` and rejected unauthenticated requests with HTTP 401.
- Go race tests, go vet, module verification, Rust locked workspace tests + strict Clippy and finance tests passed.

## Explicit exclusions

**Not yet built:** public OAuth, registered device identities, pairing, revocation, remote dispatch, durable jobs, file uploads, write actions, shell execution or a hosted Agent37 deployment. **Never expose this local development server on the internet.**

## Next decision gate

Before moving to actual remote computer access, define independently enforced device permissions and per-operation authorization tickets, then test cross-account denial, replay and disconnects. The local read-only slice is not evidence of production remote-device security.
