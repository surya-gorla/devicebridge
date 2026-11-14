# DeviceBridge — signed owner-grant synthetic demo

**Status: tested only with disposable local files; no production computer access.**

## What this proves

A legitimate owner-authorized operation travels over MCP and a separately
connected device process, and the device itself verifies the authorization
before returning a file. The broker never has the owner's signing private key.

`text
Owner's local demo signer ──(signed 30s, one-use permit)──> MCP client
                                                         │
                                    2026-07-28 + MCP dev token
                                                         ▼
                                Go MCP broker (127.0.0.1:8092)
                                                         │
                                       outbound WebSocket + device dev token
                                                         ▼
                         Synthetic device + pinned owner PUBLIC key
                                                         │
                          verify device, workspace, path, operation, expiry
                          and one-use ID; deny on mismatch/replay/revocation
                                                         ▼
                         os.Root read-only TEMP/devicebridge-demo-* fixture
                                                         │
                                    text result back to official MCP client
`

## One-command smoke test (Mac, Linux or WSL2)

Install Go **1.25+**, OpenSSL and curl. From the repository root:

``sh
sh scripts/demo/approval-smoke.sh
``

The script generates **two different random development tokens**, a disposable
test folder, an Ed25519 owner keypair, and separate broker, device, and client
processes; cleans up created files/processes on exit. All network traffic
stays on loopback. It checks six outcomes:

1. Synthetic device connects even when started before the broker
2. Signed/approved text read returns 46 bytes
3. Reusing the same signed permission is denied
4. Changing the path covered by the permission is denied
5. Separately approved directory listing succeeds
6. Broker restart is followed by device reconnect and a newly approved read

Expect: `DEVICEBRIDGE_OWNER_APPROVAL_SYNTHETIC_SMOKE_PASS`.

The deeper test suite exercises cross-tenant, wrong-owner, wrong-device,
wrong-workspace, wrong-key, forgery, expiry, revocation, 24 parallel reads,
64-way single-grant replay, symlink escape attempts and malformed credentials:

``sh
go test -race -count=10 ./internal/opauth ./internal/demoowner ./internal/demorpc ./internal/demodevice ./internal/mcplocal
``

## Manual independent-process demo

Generate a disposable fixture and keypair (the returned paths are for the
operator, **not secrets to upload**):

``sh
go run ./cmd/demo-device -create-fixture
go run ./cmd/demo-owner -action init
``

In different local terminals, set the *same two* development test tokens
without printing them. Use **distinct** random values:

``sh
export DEVICEBRIDGE_DEMO_MCP_TOKEN="$(openssl rand -hex 32)"
export DEVICEBRIDGE_DEMO_DEVICE_TOKEN="$(openssl rand -hex 32)"
``

Start the broker, then start the device with the two disposable paths you
received (the device may start before the broker and reconnect automatically):

``sh
go run ./cmd/demo-bridge
go run ./cmd/demo-device -root /your/temp/devicebridge-demo-... -owner-dir /your/temp/devicebridge-demo-owner-...
``

Issue one explicit approval **from the separate owner CLI**. This stores a
short-lived signed JWT as a restricted temporary file and prints the *file
path*, not its contents:

``sh
go run ./cmd/demo-owner -action approve -owner-dir /your/temp/devicebridge-demo-owner-... -root /your/temp/devicebridge-demo-... -operation read -path hello.txt
``

Then the official MCP client can use that approved grant *exactly once*:

``sh
go run ./cmd/demo-client -mode read -path hello.txt -approval-file /your/temp/devicebridge-demo-owner-.../approvals/grant-....jwt
``

For a directory listing, issue a new grant for `-operation list -path .`
and use `-mode list -path .`. Never reuse an approval file.

## Windows notes

Go code for broker, device, owner signer, MCP client and local MCP gateway has
been cross-compiled for Windows/amd64; this **does not** establish runtime
compatibility. The complete shell smoke uses POSIX sh, curl and OpenSSL. On
Windows use WSL2, or run the Go tests natively in PowerShell. The temporary
owner key files and approvals are for **synthetic local demonstration only**.

## Security boundaries and remaining blockers

- The owner signer and user-approved key live outside the broker and outside
  the device's allowed test workspace. This is a CLI simulation, **not**
  customer authentication or a consent screen.
- Every device operation must contain a signature bound to one tenant, owner,
  demo device, unique workspace ID, operation and exact filename.
- Grants expire within 30 seconds in this demo, are one-use while the device
  process runs, and are checked *again by the device*. File reads remain
  confined by OS-rooted paths and output-size limits.
- **Replay tracking and revocation are not persistent.** Restarting the device
  process resets both. A previously captured, still-unexpired grant could be
  reused after a restart; production must address this before any real device
  is connected.
- Owner signing keys are temporary files, not OS keychain or hardware-backed
  credentials. The product still lacks secure device enrollment, real OAuth
  login, user approval UI, recovery, multi-tenant brokering, durable operations,
  audit logs, payment settlement and production hosting.
- No public listener, shell/write/delete tool, personal workspace or external
  network endpoint is enabled.
