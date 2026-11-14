# DeviceBridge — synthetic device with restart-safe authorization

**Scope:** disposable localhost test only. Not a customer-ready computer connection.

## What is now working

A separately running owner test program issues a signed, one-use file permission.
The official MCP client sends it through the Go gateway/broker. The synthetic
device verifies the permission and **commits the one-use record to its own
private local database before reading the file**.

```text
Owner test program          MCP client
  | signs one operation          |
  | for one exact file           | sends signed permission
  +------------------------------+
                                 |
                     Official MCP Go gateway
                                 |
                     Local broker (port 8092)
                                 |
                          outbound WebSocket
                                 |
                    Synthetic device process
                                 |
                         [owner public key]
                                 |
                 Verify owner + device + folder
                 + operation + path + expiry
                                 |
               [bbolt authorization database]
                 commit used ID / check revoke
                                 |
                       os.Root / temp fixture
                                 |
                      Approved read or denial
```

The private signing key is never given to the broker. No files outside
the synthetic test fixture are supported.

## One reproducible command

Install Go **1.25+**, `sh`, OpenSSL and curl. Run:

```sh
sh scripts/demo/approval-smoke.sh
```

The script uses separate temporary processes, private test files and
different random MCP/device handshake credentials. It now checks **10** outcomes:

1. Synthetic device connects after the broker starts.
2. One specifically approved read returns the 46-byte fixture.
3. Reusing that signed permission fails.
4. Using it for a different filename fails.
5. A separately approved directory list succeeds.
6. Restarting the broker allows device reconnection and a fresh approved read.
7. Restarting **the device process** rejects an already used permission and accepts a fresh one.
8. Owner revocation is committed, and the revoked device refuses to start.
9. Deleting the permission database does not silently create a clean replacement.
10. Corrupted permission storage is rejected without changing its contents.

Expected final marker: `DEVICEBRIDGE_DURABLE_PERMISSION_SMOKE_PASS`.

The script cleans up only its own disposable test directories and processes.

## Manual demo

Generate one owner keypair, one synthetic workspace and one separate
**durable state database** by running the following in a POSIX shell:

```sh
owner_dir=$(go run ./cmd/demo-owner -action init)
fixture=$(go run ./cmd/demo-device -create-fixture)
state_dir=$(go run ./cmd/demo-device -init-state -root "$fixture" -owner-dir "$owner_dir")
```

The owner keypair, fixture and state are under distinct private temporary
directories. They are never uploaded. Initialize the state **only once**.
Ordinary device startup refuses to create missing state.

Create two different random development credentials locally and propagate
the appropriate one to the matching broker, device and MCP client process:

```sh
export DEVICEBRIDGE_DEMO_MCP_TOKEN="$(openssl rand -hex 32)"
export DEVICEBRIDGE_DEMO_DEVICE_TOKEN="$(openssl rand -hex 32)"
```

Start these programs from separate terminals with those same test credentials:

```sh
go run ./cmd/demo-bridge
go run ./cmd/demo-device -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir"
```

Issue an owner approval:

```sh
grant_file=$(go run ./cmd/demo-owner -action approve -owner-dir "$owner_dir" -root "$fixture" -operation read -path hello.txt)
go run ./cmd/demo-client -mode read -path hello.txt -approval-file "$grant_file"
```

To revoke in the demo, **stop the device process first**, then run:

```sh
go run ./cmd/demo-device -revoke-state -root "$fixture" -owner-dir "$owner_dir" -state-dir "$state_dir"
```

A restarted device refuses previously revoked state. Attempting to revoke
while the database is locked by the active device fails, rather than
pretending that revocation succeeded.

## Test code

```sh
go test -race ./...
go test -race -count=10 ./internal/opauth ./internal/demorpc ./internal/demodevice
go vet ./...
```

The tests include concurrent use of one signed permission, state-file
corruption, a forced abrupt subprocess exit immediately after authorization,
clock rollback, wrong public key/device/folder, database file-lock conflicts,
missing state, and a full replay record cache.

## Windows and limited-memory notes

The Go command programs are cross-built for `windows/amd64` but must
still be executed on a real Windows installation. Go's race detector may
require additional Windows build prerequisites; normal Go tests do not.
Use WSL2 to run the Bash smoke workflow if necessary.

Do not equate these Mac filesystem durability tests with power-loss
guarantees on Windows, Linux or Agent37. The experiment did not use
customer files, paid cloud resources or external connections.

## Remaining launch blockers

- **Not real owner consent:** the owner program is a CLI simulation with
  temporary keys, not an authenticated user or a confirmation screen.
- **Not secure computer enrollment:** unique device credentials, public-key
  pinning lifecycle, OS credential storage, recovery and key rotation still
  need production implementations.
- **Not rollback-proof against a local OS administrator:** an attacker able
  to replace the complete database with an older valid copy could restore
  the old replay state. The database is transactional, not tamper-proof.
- **Revocation cannot yet be pushed live:** the demo requires stopping the
  process first. Production needs authenticated, durable immediate
  revocation and fail-closed disconnection handling.
- No customer OAuth, device installer, remote cloud network, tenant isolation,
  production audit ledger, real-user tests, or billing integration.
- No shell execution, writes, personal-document access or public listener.

Do not deploy this demo on real user computers.
