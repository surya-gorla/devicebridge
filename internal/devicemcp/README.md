# Authenticated enrolled-device MCP integration

`NewLocalHandler(Config)` connects `resourceauth.HTTPGuard` to the official MCP Go SDK and the existing `pairedlink.Server`. It exposes local integration functionality, not a public service or proof of launch readiness.

The constructor requires the existing guard, coordinator and relay. `Clock` is an optional deterministic test seam; ordinary runtime uses `time.Now`. The guard's resource must be a canonical HTTPS loopback URL ending in exactly `/mcp`. Mount the returned handler only on a real loopback listener. Forwarding public traffic through a loopback reverse proxy violates this boundary.

## Tools

| Tool | Account scope | Arguments | Result |
| --- | --- | --- | --- |
| `list_devices` | `devices:list` | Empty object | Owned device IDs, names and revocation flags |
| `read_text_file` | `files:read` | `device_id`, workspace-relative `path`, one-use signed `approval` | Bounded UTF-8 content and file byte count |
| `list_directory` | `files:read` | `device_id`, workspace-relative `path`, one-use signed `approval` | Bounded directory entries |
| `operation_status` | `files:read` | `device_id`, `operation_id` | Broker metadata only; offered only when recovery is configured |

Each request is authenticated independently. Tool inputs do not accept tenant, account, workspace identity, private key or a local root. The enrolled device separately enforces its owner-signed permission and approved workspace. Discovery advertises the guard's base scope without automatically advertising step-up scopes as default consent.

### Recovery configuration

Pass both an explicitly opened `*operationlog.Store` and a fixed `WorkspaceID` to enable recovery. The caller can then attach a random 128-bit lowercase hex `operation_id` to a read or list call. The first call returns transient content/entries plus an `operation` metadata object. Identical duplicates return `duplicate: true` and the metadata, with content/entries/file-byte fields omitted. A changed request cannot reuse the ID. Missing `operation_id` retains the ordinary one-use path; a failed tracked request never silently falls back to untracked execution.

For a service that must journal **every** read/list, also set `RequireDurableOperations: true`. The constructor then requires the journal and valid fixed workspace configuration. Both tool schemas require `operation_id`, and the handlers independently reject a missing or empty ID before dispatch. The server never generates an ID for the caller. The default remains `false` for existing callers that intentionally permit optional recovery; merely configuring the journal does not opt them into mandatory tracking.

The client must retain its operation ID and exact request before sending. After an ambiguous transport outcome, use `operation_status` or repeat that same ID and exact request to recover metadata; do not silently substitute a new ID or approval. A closed, unavailable or failed journal denies tracked work, including every read/list in required mode. It does not trigger untracked execution or create new storage.

Status requires a fresh valid token and current account/device authorization. It reads no device file and consumes no new file permission. It can report metadata while an enrolled device is offline. The metadata `outcome_bytes` describes the encoded outcome envelope used for hashing; it is not the file size. A `failed` or `unknown` status is not permission to retry execution automatically. New work requires a new operation ID and its separate owner approval.

The journal has a fixed record cap and stores no file content, path or signed grant. Capacity and storage failures deny tracked work. This is a bounded recovery component, not an eviction service, autonomous retry engine, billing ledger or long-running job scheduler.

## Executed local verification

### Required-mode verification (2026-11-18)

The initial SDK reproduction configured a real journal but omitted the operation ID: both read and list succeeded, each dispatching one enrolled-device frame and consuming one valid one-use grant. This established the optional-path behavior that required mode must disable. Empty IDs were already denied by the SDK's schema validator.

The dedicated `required_recovery_test.go` suite uses the official MCP SDK over loopback TLS, a signed test-account token, genuine enrolled device-key proof and a disposable file executor. It checks both schema and direct-handler rejection, no frame or grant consumption on invalid IDs, successful tracked read/list results, metadata-only status/duplicate recovery after journal close/open, denial without fallback on journal failure, and preserved optional-mode calls. Journal/MCP reopening is exercised while the device peer remains available, so accidental reexecution would be observable. This is not a physical-device reboot or production account-login test.

Toolchain: official Go 1.27.4, Linux. Focused required/optional compatibility suite: **PASS**, 0.868 seconds.

```sh
go test -count=1 -run 'TestRequiredDurable|TestOptionalRecoveryPreserves' ./internal/devicemcp -timeout=40s
go test -race -p=2 ./internal/devicemcp -count=1 -timeout=90s
go vet ./internal/devicemcp
GOOS=windows GOARCH=amd64 go test -c -o /workspace/scratch/89f109d9b55d/mcp-required-journal-windows.test.exe ./internal/devicemcp
```

The complete package race suite passed in **6.673 seconds**; vet and the Windows/amd64 cross-compilation passed. The cross-compiled test binary was not executed on Windows in this check. Independent source review of the handler delta and dedicated tests found no material objection. The composed service must explicitly enable required mode; these checks do not make the compatibility default mandatory.

### Earlier integration verification

Toolchain: official Go 1.25.14; Linux container. Environment for the commands below:

```sh
GOTOOLCHAIN=local
GOMAXPROCS=2
GOMEMLIMIT=512MiB
GOMODCACHE=/workspace/scratch/89f109d9b55d/toolchains/gomodcache
GOCACHE=/workspace/scratch/89f109d9b55d/toolchains/gocache
```

The real-signature JWT → loopback TLS MCP → enrolled WebSocket → disposable fixture suite, including the optional recovery path:

```sh
go test -race -p=2 ./internal/devicemcp -count=1 -timeout=60s
```

Result: **PASS**, 4.502 seconds, on 2026-11-18. This run used the other contributor's stable operationlog/pairedlink source while its commit was being finalized. Final committed-source integration verification is recorded below after integration.

After integrating the tested authentication seam and durable-operation commits:

```sh
go test -race -p=2 ./internal/devicemcp ./internal/resourceauth ./internal/pairedlink ./internal/operationlog -count=1 -timeout=90s
go vet ./internal/devicemcp
git diff --check
```

Results: **PASS** for all four packages (4.081, 2.709, 7.038 and 1.419 seconds respectively); vet and whitespace checks passed. The adapter suite contains 15 top-level tests, with additional table cases. Authentication and operationlog/relay contributors retain their own separate negative tests and review records.

No native Windows run, real IdP login, owner computer access, customer pilot, public deployment, payment or performance/cost claim is established by this suite. See [ADR 0017](../../docs/adr/0017-authenticated-device-mcp.md) for decisions, source/license review and remaining gates.
