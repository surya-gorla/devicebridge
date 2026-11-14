# DeviceBridge — first working user workflow

**Status:** a tested **local** development MVP slice, not the public remote-computer product.

## User outcome

A developer with an explicitly selected test workspace can connect an MCP client and:
1. Discover the local DeviceBridge tools.
2. List permitted files inside that folder.
3. Read a UTF-8 text file inside that folder.
4. Receive an understandable error when a path, file type or requested action is disallowed.

All execution happens on the same computer. The broker is **not connected** and no remote file is read. This is the narrow proof needed before secure remote dispatch.

## Actual tested flow

```text
Official MCP test client (protocol 2026-07-28)
       |
       | localhost HTTP + random developer token
       v
Go MCP SDK 1.8.0 (server/discover, tool schema, request validation)
       |
       | explicit approved workspace only
       v
DeviceBridge Go agent.Files (os.Root, read-only, 64 KiB limit)
       |
       v
Synthetic local file: allowed.txt
       |
       v
Structured MCP read result / denied tool result
```

## Running on the Mac or Windows (local development only)

Install Go **1.25+**. Use a disposable test folder, not personal documents or sensitive customer data.

On a POSIX shell:

```sh
mkdir -p /tmp/devicebridge-mcp-fixture
printf 'safe fixture\n' > /tmp/devicebridge-mcp-fixture/allowed.txt
export DEVICEBRIDGE_LOCAL_TOKEN="$(openssl rand -hex 32)"
go run ./cmd/mcp-local-go -root /tmp/devicebridge-mcp-fixture
```

The default listener is `127.0.0.1:8082`. Never use `0.0.0.0`.

In a separate shell, run the verified Go SDK client test:

```sh
go test -race ./internal/mcplocal ./cmd/mcp-local-go -v
```

For Windows PowerShell, create a disposable folder under `$env:TEMP`, set
a random 32+ byte token via a trusted local secret generator, and run
`go run ./cmd/mcp-local-go -root <your-synthetic-folder>`.
The automatic SDK client tests do not require launching a separate server.

The token is only for **temporary localhost development** and must not be committed or used as an account credential. These tests do not connect to ChatGPT, do not publish ports, do not route through Agent37, and do not control any other machine.

## Acceptance conditions

- Current SDK client negotiates `2026-07-28`, lists exactly three allowed tools and successfully reads the synthetic file.
- Path traversal, absolute paths, symlink escape, oversized/binary files and unknown shell/write/delete tools are denied.
- Missing/wrong token, non-local Host/Origin, malformed JSON and bodies exceeding 1 MiB do not succeed.
- `go test -race ./...`, `go vet ./...`, locked Rust tests/Clippy and finance tests remain green.

## Still not done

Production identity and OAuth; individually enrolled physical devices; consented remote operations; durable job persistence, replay safety, and real browser ChatGPT/Claude integration; Agent37 cost/performance qualification; payments and commercial validation. Those are separate milestones and must never be inferred from these local tests.
